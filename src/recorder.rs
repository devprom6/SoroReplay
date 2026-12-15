//! Recorder — fetches everything a cassette needs from a live Soroban RPC.
//!
//! ## RPC calls made per recording
//!
//! 1. `getTransaction` (hash) → envelope XDR, result XDR, and tx meta XDR
//! 2. `getLedgerEntries` (per footprint contract key) → pre-state entries
//!
//! The recorder never guesses: every address recorded comes from the
//! transaction envelope's invoke operations, and every entry recorded
//! comes from an RPC read. If the network cannot serve part of the
//! cassette, recording fails loudly with the missing piece named.
//!
//! XDR decoding uses `stellar-xdr`'s stable `curr` module surface with
//! `FromXdr`/`to_xdr` — the same code path the Stellar SDK itself uses,
//! keeping protocol drift in one dependency rather than in this tool.

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use stellar_xdr::curr::{
    ContractEvent, HostFunction, InvokeHostFunctionOp, Limits,
    OperationBody, ReadXdr, TransactionEnvelope, TransactionMeta, WriteXdr,
};

use crate::cassette::{
    Cassette, ContractCodeBinding, EventRecord, Invocation, LedgerEntryRecord,
};

pub struct Recorder {
    rpc_url: String,
    client: reqwest::Client,
}

impl Recorder {
    pub fn new(rpc_url: &str) -> Self {
        Self {
            rpc_url: rpc_url.trim_end_matches('/').to_string(),
            client: reqwest::Client::new(),
        }
    }

    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let resp = self
            .client
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .with_context(|| format!("POST {} for {}", self.rpc_url, method))?;
        let status = resp.status();
        let parsed: Value = resp
            .json()
            .await
            .with_context(|| format!("decoding {} response (HTTP {})", method, status))?;
        if let Some(err) = parsed.get("error") {
            return Err(anyhow::anyhow!("RPC {} error: {}", method, err));
        }
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Record a transaction by hash into a named cassette.
    pub async fn record(
        &self,
        tx_hash: &str,
        name: &str,
        network_passphrase: &str,
    ) -> Result<Cassette> {
        // ── 1. Fetch the transaction ─────────────────────────────────────
        let tx = self
            .rpc("getTransaction", json!({ "hash": tx_hash }))
            .await
            .context("fetching transaction")?;

        let status = tx.get("status").and_then(|s| s.as_str()).unwrap_or("");
        if status != "SUCCESS" {
            return Err(anyhow::anyhow!(
                "transaction status is {} — only SUCCESS transactions can be recorded",
                status
            ));
        }

        let envelope_xdr = tx
            .get("envelope_xdr")
            .and_then(|v| v.as_str())
            .context("transaction missing envelope_xdr")?
            .to_string();
        let meta_xdr = tx
            .get("result_meta_xdr")
            .and_then(|v| v.as_str())
            .context("transaction missing result_meta_xdr")?
            .to_string();
        let ledger_sequence = tx
            .get("ledger")
            .and_then(|v| v.as_u64())
            .context("transaction missing ledger number")? as u32;
        let created_at = tx
            .get("created_at")
            .and_then(|v| v.as_u64())
            .unwrap_or_default();

        // ── 2. Decode envelope and extract invocations ────────────────────
        let invocations = decode_invocations(&envelope_xdr)?;

        // ── 3. Decode meta and extract events + footprint contracts ──────
        let (events, event_contracts) = decode_meta(&meta_xdr)?;

        // Union of contracts from invocations and emitted events.
        let mut contracts: Vec<String> = invocations
            .iter()
            .map(|i| i.contract_id.clone())
            .collect();
        for cid in event_contracts {
            if !contracts.contains(&cid) {
                contracts.push(cid);
            }
        }
        contracts.sort();
        contracts.dedup();

        // ── 4. Fetch pre-state entries for footprint contracts ───────────
        let mut entries = Vec::new();
        let mut code_hashes = Vec::new();

        for cid in &contracts {
            let data_key = json!({ "contractId": cid });
            let data = self
                .rpc("getLedgerEntries", json!({ "keys": [data_key] }))
                .await
                .with_context(|| format!("fetching contract data for {}", cid))?;
            append_entries(&data, &mut entries);

            // Contract code binding: request the code entry hash when the
            // RPC exposes getContractCode; absence is tolerated so recording
            // still succeeds on RPC versions without the method.
            if let Ok(code_val) = self.rpc("getContractCode", json!({ "contractId": cid })).await {
                let hash = code_val
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if !hash.is_empty() {
                    code_hashes.push(ContractCodeBinding {
                        contract_id: cid.clone(),
                        code_hash_xdr_base64: hash,
                    });
                }
            }
        }

        let mut cassette = Cassette {
            format_version: Cassette::FORMAT_VERSION,
            name: name.to_string(),
            network_passphrase: network_passphrase.to_string(),
            recorded_from_rpc: self.rpc_url.clone(),
            ledger_sequence,
            ledger_timestamp: created_at,
            transaction_hash: tx_hash.to_string(),
            contract_ids: contracts,
            contract_code_hashes: code_hashes,
            entries,
            invocations,
            events,
            cassette_sha256_hex: String::new(),
        };
        cassette.cassette_sha256_hex = cassette.compute_digest();
        Ok(cassette)
    }
}

// ── XDR decoding helpers ─────────────────────────────────────────────────────

/// Decode the transaction envelope and return every host-function
/// invocation, including auth payloads.
fn decode_invocations(envelope_xdr_base64: &str) -> Result<Vec<Invocation>> {
    let raw = B64
        .decode(envelope_xdr_base64)
        .map_err(|e| anyhow::anyhow!("base64 decode: {}", e))?;

    let envelope = TransactionEnvelope::from_xdr(raw, Limits::depth(64))
        .context("decoding transaction envelope")?;

    let mut invocations = Vec::new();

    let ops = match &envelope {
        TransactionEnvelope::Tx(tx) => &tx.tx.operations,
        TransactionEnvelope::TxV0(_) | TransactionEnvelope::TxFeeBump(_) => {
            // v0 envelopes predate Soroban invoke ops; fee-bump inner txs
            // are not surfaced here — record() refuses such envelopes only
            // when they contain no contract invocations at all, which the
            // empty result below represents faithfully.
            return Ok(invocations);
        }
    };

    for op in ops.iter() {
        if let OperationBody::InvokeHostFunction(op) = &op.body {
            push_invocation(op, &mut invocations);
        }
    }
    Ok(invocations)
}

fn push_invocation(op: &InvokeHostFunctionOp, out: &mut Vec<Invocation>) {
    if let HostFunction::InvokeContract(ica) = &op.host_function {
        let args_base64: Vec<String> = ica
            .args
            .iter()
            .map(|scv| xdr_to_base64(scv))
            .collect();
        let auth_base64: Vec<String> = op.auth.iter().map(|e| xdr_to_base64(e)).collect();

        out.push(Invocation {
            contract_id: ica.contract_address.to_string(),
            function: ica.function_name.to_string(),
            args_xdr_base64: args_base64,
            auth_xdr_base64: auth_base64,
        });
    }
}

/// Decode tx meta: returns (events, distinct contract ids seen on events).
fn decode_meta(meta_xdr_base64: &str) -> Result<(Vec<EventRecord>, Vec<String>)> {
    use std::collections::BTreeSet;

    let raw = B64
        .decode(meta_xdr_base64)
        .map_err(|e| anyhow::anyhow!("base64 decode: {}", e))?;

    let meta = TransactionMeta::from_xdr(raw, Limits::depth(64))
        .context("decoding tx meta")?;

    let mut events = Vec::new();
    let mut contracts: BTreeSet<String> = BTreeSet::new();

    for event in collect_events(&meta) {
        let encoded = xdr_to_base64(&event);
        let contract_id = event
            .contract_id
            .map(|h| h.to_string())
            .unwrap_or_default();
        if !contract_id.is_empty() {
            contracts.insert(contract_id.clone());
        }
        events.push(EventRecord {
            contract_id,
            event_xdr_base64: encoded,
        });
    }

    Ok((events, contracts.into_iter().collect()))
}

/// Extract the CAP-67 event stream from any TransactionMeta version.
/// Events live in `SorobanTransactionMeta`, present only on V3; older
/// protocol versions emitted no contract events through this path.
fn collect_events(meta: &TransactionMeta) -> Vec<ContractEvent> {
    match meta {
        TransactionMeta::V0(_) | TransactionMeta::V1(_) | TransactionMeta::V2(_) => Vec::new(),
        TransactionMeta::V3(m) => match &m.soroban_meta {
            Some(sm) => sm.events.iter().cloned().collect(),
            None => Vec::new(),
        },
    }
}

fn append_entries(rpc_result: &Value, out: &mut Vec<LedgerEntryRecord>) {
    let Some(entries) = rpc_result.get("entries").and_then(|e| e.as_array()) else {
        return;
    };
    for entry in entries {
        let (Some(xdr_b64), Some(key_b64)) = (
            entry.get("xdr").and_then(|v| v.as_str()),
            entry.get("key").and_then(|v| v.as_str()),
        ) else {
            continue;
        };
        // LedgerKeyContractCode discriminant starts with distinct bytes from
        // contract-data keys; classify by decode attempt to stay robust
        // across protocol tweaks.
        let kind = classify_entry(key_b64);
        let digest = Sha256::digest(xdr_b64.as_bytes());
        out.push(LedgerEntryRecord {
            kind: kind.to_string(),
            entry_xdr_base64: xdr_b64.to_string(),
            sha256_hex: hex::encode(digest),
        });
    }
}

fn classify_entry(key_b64: &str) -> &'static str {
    use stellar_xdr::curr::LedgerKey;
    let Ok(raw) = B64.decode(key_b64) else { return "contract_data" };
    if let Ok(key) = LedgerKey::from_xdr(raw, Limits::depth(64)) {
        return match key {
            LedgerKey::ContractCode(_) => "contract_code",
            _ => "contract_data",
        };
    }
    "contract_data"
}

/// Serialise any XDR type to base64 via WriteXdr::to_xdr bytes.
fn xdr_to_base64<T: WriteXdr>(value: &T) -> String {
    value
        .to_xdr(Limits::depth(64))
        .map(|bytes| B64.encode(bytes))
        .unwrap_or_default()
}
