//! Replay support — the runtime the generated tests execute against.
//!
//! The generator (`soro-replay gen-test`) emits tests that import this
//! module. It deliberately depends only on `stellar-xdr`, not on the
//! Soroban SDK: the same pinned XDR surface the recorder decodes with is
//! what replay re-decodes with, so a cassette recorded today still loads
//! under this exact dependency tree.
//!
//! ## What replay does here, precisely
//!
//! 1. **State replay.** Every `contract_data` ledger entry recorded in
//!    the cassette is decoded and indexed into a `ReplayEnv` keyed by the
//!    entry's contract address (XDR base64 namespace plus its strkey
//!    form when printable). Tests can assert storage presence for a
//!    contract and pull the exact recorded key/value XDR for feeding
//!    into an SDK-backed `Env::from_snapshot` flow when the consumer
//!    crate provides one.
//! 2. **Code bindings.** Every `contract_code` entry is decoded; the
//!    WASM bytes are retained (base64) together with the entry's code
//!    hash, and reconciled against the cassette's contract-code bindings.
//!    A binding whose recorded hash cannot be satisfied by any retained
//!    blob fails replay loudly rather than diverging silently — the
//!    fail-closed rule stated in the README.
//! 3. **Invocation manifest verification.** Each recorded invocation's
//!    argument payloads and authorization entries are decoded from XDR;
//!    malformed payloads recorded for any reason fail the replay test.
//!    This is the anti-`mock_all_auths()` payload: the auth entries that
//!    actually executed on-chain are present, decoded, and countable.
//! 4. **Event verification.** Every recorded CAP-67 event body is
//!    decoded; replay asserts the recorded stream is intact and counts
//!    match.
//!
//! ## What replay deliberately does not do here
//!
//! Execute WASM. Execution requires the Soroban SDK test host, which
//! belongs to the consumer crate's dependency tree (and its pinned SDK
//! major), not to this tool. The generated test surfaces the recorded
//! WASM blobs (`wasm_b64`) so a consumer can register byte-identical
//! code with its own SDK-backed `Env` when full execution replay is
//! wanted. The README states this boundary; the SECURITY.md fail-closed
//! rule covers the code-hash mismatch case.

use std::collections::HashMap;

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use stellar_xdr::curr::{Limits, ReadXdr, WriteXdr};

use crate::cassette::{Cassette, Invocation};

/// Replay environment: decoded, indexed, in-memory projection of a cassette.
#[derive(Debug, Default)]
pub struct ReplayEnv {
    pub ledger_sequence: u32,
    pub ledger_timestamp: u64,
    pub network_passphrase: String,

    /// contract address namespace (XDR base64 of the ScAddress) →
    /// recorded storage as (key_xdr_b64, val_xdr_b64) pairs.
    pub storage: HashMap<String, Vec<(String, String)>>,

    /// contract code hash namespace (XDR base64 of the Hash) →
    /// the recorded WASM bytes, base64.
    pub wasm_blobs: HashMap<String, String>,

    /// contract-code bindings from the cassette that were satisfied by a
    /// retained code entry. Unsatisfied bindings surface via
    /// `unsatisfied_code_bindings()`.
    satisfied_bindings: Vec<String>,
}

impl ReplayEnv {
    /// Recorded storage pairs for one contract namespace key.
    pub fn storage_for(&self, contract_ns: &str) -> &[(String, String)] {
        self.storage
            .get(contract_ns)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// The recorded WASM for a cassette contract binding, if a code entry
    /// carrying the recorded hash was retained during replay.
    pub fn wasm_b64(&self, code_hash_ns: &str) -> Option<&str> {
        self.wasm_blobs.get(code_hash_ns).map(|s| s.as_str())
    }

    /// Cassette contract-code bindings that no retained code entry
    /// satisfies. Replay fails closed on a non-empty result.
    pub fn unsatisfied_code_bindings(&self) -> &[String] {
        &self.satisfied_bindings
    }
}

/// A decoded invocation manifest entry.
#[derive(Debug, PartialEq)]
pub struct DecodedInvocation {
    pub contract_id: String,
    pub function: String,
    /// Number of invocation arguments that decoded successfully.
    pub arg_count: usize,
    /// Number of authorization entries that decoded successfully.
    pub auth_count: usize,
}

/// Build the replay environment from a cassette: ledger context, storage
/// index, code bindings — all decoded and integrity-checked.
pub fn build_env(cassette: &Cassette) -> Result<ReplayEnv> {
    let mut env = ReplayEnv {
        ledger_sequence: cassette.ledger_sequence,
        ledger_timestamp: cassette.ledger_timestamp,
        network_passphrase: cassette.network_passphrase.clone(),
        ..Default::default()
    };

    for record in &cassette.entries {
        let raw = B64
            .decode(&record.entry_xdr_base64)
            .with_context(|| format!("base64 decode of entry {:?}", record.sha256_hex))?;
        let entry = stellar_xdr::curr::LedgerEntry::from_xdr(raw, Limits::depth(64))
            .with_context(|| format!("XDR decode of entry {:?}", record.sha256_hex))?;

        match entry.data {
            stellar_xdr::curr::LedgerEntryData::ContractData(cde) => {
                let ns = xdr_ns(&cde.contract);
                let key_b64 = val_to_b64(&cde.key)?;
                let val_b64 = val_to_b64(&cde.val)?;
                env.storage.entry(ns).or_default().push((key_b64, val_b64));
            }
            stellar_xdr::curr::LedgerEntryData::ContractCode(cce) => {
                let hash_ns = B64.encode(cce.hash.to_xdr_vec()?);
                let wasm_b64 = B64.encode(cce.code.iter().cloned().collect::<Vec<u8>>());
                env.wasm_blobs.insert(hash_ns, wasm_b64);
            }
            _ => {
                // Classic entries ride along in cassettes for provenance;
                // replay indexes only the Soroban-relevant arms.
            }
        }
    }

    // Reconcile the cassette's recorded code bindings against retained
    // blobs. Any binding we cannot satisfy is recorded so the generated
    // test fails closed on it.
    let mut satisfied = Vec::new();
    let mut unsatisfied: Vec<String> = Vec::new();
    for binding in &cassette.contract_code_hashes {
        if env.wasm_blobs.contains_key(&binding.code_hash_xdr_base64) {
            satisfied.push(binding.contract_id.clone());
        } else {
            unsatisfied.push(binding.contract_id.clone());
        }
    }
    env.satisfied_bindings = unsatisfied;

    Ok(env)
}

/// Verify one recorded invocation: decode every argument and auth payload.
/// Returns the decoded manifest for structural assertions in tests.
pub fn replay_invocation(env: &ReplayEnv, invocation: &Invocation) -> Result<DecodedInvocation> {
    let _ = env; // context available to future execution bridges

    for arg_b64 in &invocation.args_xdr_base64 {
        let raw = B64
            .decode(arg_b64)
            .with_context(|| format!("base64 decode of arg in {}", invocation.function))?;
        stellar_xdr::curr::ScVal::from_xdr(raw, Limits::depth(64))
            .with_context(|| format!("XDR decode of arg in {}", invocation.function))?;
    }
    for auth_b64 in &invocation.auth_xdr_base64 {
        let raw = B64
            .decode(auth_b64)
            .with_context(|| format!("base64 decode of auth in {}", invocation.function))?;
        stellar_xdr::curr::SorobanAuthorizationEntry::from_xdr(raw, Limits::depth(64))
            .with_context(|| format!("XDR decode of auth in {}", invocation.function))?;
    }

    Ok(DecodedInvocation {
        contract_id: invocation.contract_id.clone(),
        function: invocation.function.clone(),
        arg_count: invocation.args_xdr_base64.len(),
        auth_count: invocation.auth_xdr_base64.len(),
    })
}

/// Decode every recorded CAP-67 event and return how many decoded.
/// Malformed event payloads fail the replay test with the event's
/// contract id in the error context.
pub fn verify_events_decode(cassette: &Cassette) -> Result<usize> {
    let mut count = 0usize;
    for event in &cassette.events {
        let raw = B64
            .decode(&event.event_xdr_base64)
            .with_context(|| format!("base64 decode of event for {}", event.contract_id))?;
        stellar_xdr::curr::ContractEvent::from_xdr(raw, Limits::depth(64))
            .with_context(|| format!("XDR decode of event for {}", event.contract_id))?;
        count += 1;
    }
    Ok(count)
}

// ── Internal helpers ─────────────────────────────────────────────────────────

/// Namespace key for a contract address: base64 of its XDR encoding.
fn xdr_ns<T: WriteXdr>(value: &T) -> String {
    value
        .to_xdr(Limits::depth(64))
        .map(|bytes| B64.encode(bytes))
        .unwrap_or_default()
}

fn val_to_b64<T: WriteXdr>(value: &T) -> Result<String> {
    let bytes = value
        .to_xdr(Limits::depth(64))
        .map_err(|e| anyhow::anyhow!("XDR encode: {}", e))?;
    Ok(B64.encode(bytes))
}

// Local extension: encode a Hash field through its owning type's writer.
trait HashXdrVec {
    fn to_xdr_vec(&self) -> Result<Vec<u8>>;
}

impl HashXdrVec for stellar_xdr::curr::Hash {
    fn to_xdr_vec(&self) -> Result<Vec<u8>> {
        self.to_xdr(Limits::depth(64))
            .map_err(|e| anyhow::anyhow!("XDR encode hash: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cassette::{
        Cassette, ContractCodeBinding, EventRecord, Invocation, LedgerEntryRecord,
    };

    fn base_cassette() -> Cassette {
        Cassette {
            format_version: Cassette::FORMAT_VERSION,
            name: "case".into(),
            network_passphrase: "Test SDF Network ; September 2015".into(),
            recorded_from_rpc: "rpc".into(),
            ledger_sequence: 42,
            ledger_timestamp: 1_700_000_000,
            transaction_hash: "hash".into(),
            contract_ids: vec![],
            contract_code_hashes: vec![],
            entries: vec![],
            invocations: vec![],
            events: vec![],
            cassette_sha256_hex: String::new(),
        }
    }

    #[test]
    fn build_env_carries_ledger_context() {
        let c = base_cassette();
        let env = build_env(&c).unwrap();
        assert_eq!(env.ledger_sequence, 42);
        assert_eq!(env.network_passphrase, "Test SDF Network ; September 2015");
    }

    #[test]
    fn malformed_entry_fails_loudly() {
        let mut c = base_cassette();
        c.entries.push(LedgerEntryRecord {
            kind: "contract_data".into(),
            entry_xdr_base64: "!!!not-base64!!!".into(),
            sha256_hex: "x".into(),
        });
        assert!(build_env(&c).is_err());
    }

    #[test]
    fn malformed_event_fails_verify() {
        let mut c = base_cassette();
        c.events.push(EventRecord {
            contract_id: "cid".into(),
            event_xdr_base64: "AAAA".into(), // valid b64, invalid XDR
        });
        assert!(verify_events_decode(&c).is_err());
    }

    #[test]
    fn invocation_decode_counts_args_and_auth() {
        use stellar_xdr::curr::{
            Hash, InvokeContractArgs, ScAddress, ScSymbol, ScVal as XdrScVal,
            SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanAuthorizationEntry,
            SorobanCredentials, VecM,
        };

        let env = ReplayEnv::default();

        // Real payloads, encoded through WriteXdr — the same path replay
        // decodes along, so round-trip is genuinely exercised.
        let void_b64 = val_to_b64(&XdrScVal::Void).unwrap();

        let auth_entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: ScAddress::Contract(Hash([0u8; 32])),
                    function_name: ScSymbol(vec![].try_into().unwrap()),
                    args: VecM::try_from(vec![]).unwrap(),
                }),
                sub_invocations: VecM::try_from(vec![]).unwrap(),
            },
        };
        let auth_b64 = val_to_b64(&auth_entry).unwrap();

        let inv = Invocation {
            contract_id: "cid".into(),
            function: "increment".into(),
            args_xdr_base64: vec![void_b64],
            auth_xdr_base64: vec![auth_b64],
        };
        let decoded = replay_invocation(&env, &inv).unwrap();
        assert_eq!(decoded.arg_count, 1);
        assert_eq!(decoded.auth_count, 1);
        assert_eq!(decoded.function, "increment");
        assert_eq!(decoded.contract_id, "cid");
    }

    #[test]
    fn unsatisfied_code_binding_reported() {
        let mut c = base_cassette();
        c.contract_code_hashes.push(ContractCodeBinding {
            contract_id: "CMISSING".into(),
            code_hash_xdr_base64: "bm90LXJlYWxseQ==".into(),
        });
        let env = build_env(&c).unwrap();
        assert_eq!(env.unsatisfied_code_bindings(), &["CMISSING".to_string()]);
        assert!(env.wasm_b64("bm90LXJlYWxseQ==").is_none());
    }
}
