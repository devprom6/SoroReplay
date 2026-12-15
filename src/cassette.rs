//! Cassette format — the stable, versioned JSON document that captures
//! everything needed to replay one Soroban transaction deterministically.
//!
//! ## Design
//!
//! A cassette is self-contained and replay-safe:
//!
//! - `network_passphrase` and `ledger_sequence` pin the environment
//! - `contract_ids` maps contract addresses to their exact XDR contract
//!   code hashes so replay can register byte-identical WASM
//! - `entries` carries pre-transaction ledger entries in XDR base64
//!   (contract code + contract data), the exact format soroban-sdk's
//!   LedgerSnapshot consumes
//! - `invocations` captures every host-function invocation in order,
//!   including auth payloads — so replay reproduces the auth sequence
//!   that actually occurred on-chain instead of mock_all_auths()
//! - `events` captures the full CAP-67 event stream the transaction emitted
//!
//! ## Versioning
//!
//! `format_version: 1` is stable. Any breaking change bumps the major
//! version and keeps readers able to reject old formats loudly.

use serde::{Deserialize, Serialize};

/// A recorded invocation in the transaction envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Invocation {
    /// Soroban contract address this invocation targets.
    pub contract_id: String,
    /// Function symbol invoked.
    pub function: String,
    /// Base64-encoded XDR ScVals of the invocation args, in order.
    pub args_xdr_base64: Vec<String>,
    /// Base64-encoded XDR SorobanAuthorizationEntries, in order.
    /// Empty for invocations that required no auth.
    pub auth_xdr_base64: Vec<String>,
}

/// A pre-transaction ledger entry as raw XDR, base64-encoded.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LedgerEntryRecord {
    /// Entry type discriminant: "contract_code" | "contract_data".
    pub kind: String,
    /// Base64-encoded XDR LedgerEntry.
    pub entry_xdr_base64: String,
    /// SHA-256 of the XDR bytes, hex — integrity check on replay load.
    pub sha256_hex: String,
}

/// A CAP-67 contract event body emitted by the transaction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EventRecord {
    pub contract_id: String,
    /// Base64-encoded XDR ContractEvent.
    pub event_xdr_base64: String,
}

/// The cassette itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cassette {
    /// Stable format identifier. Bump on breaking change.
    pub format_version: u32,

    /// Human-readable name for the recorded scenario.
    pub name: String,

    /// Network passphrase of the source network (testnet/mainnet/local).
    pub network_passphrase: String,

    /// RPC endpoint the cassette was recorded from — provenance only,
    /// never contacted during replay.
    pub recorded_from_rpc: String,

    /// Ledger sequence at recording time.
    pub ledger_sequence: u32,

    /// Ledger close time at recording time (Unix seconds).
    pub ledger_timestamp: u64,

    /// The recorded transaction hash — provenance.
    pub transaction_hash: String,

    /// Contract addresses observed in the envelope and entry set.
    pub contract_ids: Vec<String>,

    /// contract_id → base64 XDR ContractCodeEntry hash, for
    /// byte-identical WASM registration during replay.
    pub contract_code_hashes: Vec<ContractCodeBinding>,

    /// All pre-transaction ledger entries relevant to the invocation.
    pub entries: Vec<LedgerEntryRecord>,

    /// Every host-function invocation in envelope order.
    pub invocations: Vec<Invocation>,

    /// Every CAP-67 event the transaction emitted, in emission order.
    pub events: Vec<EventRecord>,

    /// SHA-256 over the canonical serialisation of everything above —
    /// tamper-evidence for cassette files committed to repositories.
    pub cassette_sha256_hex: String,
}

/// Binding between a contract address and its exact WASM code hash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContractCodeBinding {
    pub contract_id: String,
    /// Base64-encoded XDR hash of the ContractCodeEntry.
    pub code_hash_xdr_base64: String,
}

impl Cassette {
    pub const FORMAT_VERSION: u32 = 1;

    /// Compute the integrity digest over the cassette's meaningful fields
    /// (everything except the digest field itself).
    pub fn compute_digest(&self) -> String {
        use sha2::{Digest, Sha256};

        let mut stripped = self.clone();
        stripped.cassette_sha256_hex = String::new();

        let canonical = serde_json::to_string(&stripped)
            .expect("cassette serialises to JSON");

        let digest = Sha256::digest(canonical.as_bytes());
        hex::encode(digest)
    }

    /// Validate that the stored digest matches a recomputation.
    /// Returns Err with a human message on mismatch or bad version.
    pub fn verify_integrity(&self) -> Result<(), String> {
        if self.format_version != Self::FORMAT_VERSION {
            return Err(format!(
                "cassette format_version {} is not supported (expected {})",
                self.format_version,
                Self::FORMAT_VERSION
            ));
        }
        let computed = self.compute_digest();
        if computed != self.cassette_sha256_hex {
            return Err(format!(
                "cassette digest mismatch: stored {} computed {} — file was modified or corrupted",
                self.cassette_sha256_hex, computed
            ));
        }
        Ok(())
    }

    /// Serialise to pretty JSON for writing to disk.
    pub fn to_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Parse from JSON, verifying the integrity digest on load.
    pub fn from_json_str(json: &str) -> anyhow::Result<Self> {
        let cassette: Cassette = serde_json::from_str(json)?;
        cassette.verify_integrity().map_err(anyhow::Error::msg)?;
        Ok(cassette)
    }

    /// Load from a file path, verifying integrity.
    pub fn from_path(path: &std::path::Path) -> anyhow::Result<Self> {
        let json = std::fs::read_to_string(path)?;
        Self::from_json_str(&json)
            .map_err(|e| anyhow::anyhow!("loading {}: {}", path.display(), e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cassette() -> Cassette {
        Cassette {
            format_version: Cassette::FORMAT_VERSION,
            name: "increment-bug-repro".into(),
            network_passphrase: "Test SDF Network ; September 2015".into(),
            recorded_from_rpc: "https://soroban-testnet.stellar.org".into(),
            ledger_sequence: 4521983,
            ledger_timestamp: 1797000000,
            transaction_hash: "abcdef1234".into(),
            contract_ids: vec!["CB5QC…ROBAN".into()],
            contract_code_hashes: vec![ContractCodeBinding {
                contract_id: "CB5QC…ROBAN".into(),
                code_hash_xdr_base64: "aGFzaA==".into(),
            }],
            entries: vec![LedgerEntryRecord {
                kind: "contract_data".into(),
                entry_xdr_base64: "ZW50cnk=".into(),
                sha256_hex: "deadbeef".into(),
            }],
            invocations: vec![Invocation {
                contract_id: "CB5QC…ROBAN".into(),
                function: "increment".into(),
                args_xdr_base64: vec![],
                auth_xdr_base64: vec![],
            }],
            events: vec![EventRecord {
                contract_id: "CB5QC…ROBAN".into(),
                event_xdr_base64: "ZXZlbnQ=".into(),
            }],
            cassette_sha256_hex: String::new(),
        }
    }

    #[test]
    fn round_trip_preserves_all_fields() {
        let mut c = sample_cassette();
        c.cassette_sha256_hex = c.compute_digest();

        let json = c.to_json().unwrap();
        let loaded = Cassette::from_json_str(&json).unwrap();

        assert_eq!(loaded.name, "increment-bug-repro");
        assert_eq!(loaded.invocations.len(), 1);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.events.len(), 1);
        assert_eq!(loaded.format_version, Cassette::FORMAT_VERSION);
    }

    #[test]
    fn tampered_cassette_rejected() {
        let mut c = sample_cassette();
        c.cassette_sha256_hex = c.compute_digest();

        // Tamper: change the ledger sequence without recomputing digest
        let tampered = Cassette {
            ledger_sequence: 99999,
            ..c
        };
        let json = tampered.to_json().unwrap();

        let err = Cassette::from_json_str(&json).unwrap_err();
        assert!(err.to_string().contains("digest mismatch"));
    }

    #[test]
    fn unsupported_version_rejected() {
        let mut c = sample_cassette();
        c.format_version = 99;
        c.cassette_sha256_hex = c.compute_digest();

        let json = c.to_json().unwrap();
        let err = Cassette::from_json_str(&json).unwrap_err();
        assert!(err.to_string().contains("format_version"));
    }

    #[test]
    fn digest_is_deterministic() {
        let a = sample_cassette().compute_digest();
        let b = sample_cassette().compute_digest();
        assert_eq!(a, b);
    }

    #[test]
    fn digest_changes_with_content() {
        let base = sample_cassette();
        let mut mutated = sample_cassette();
        mutated.invocations.push(Invocation {
            contract_id: "X".into(),
            function: "other".into(),
            args_xdr_base64: vec![],
            auth_xdr_base64: vec![],
        });
        assert_ne!(base.compute_digest(), mutated.compute_digest());
    }
}
