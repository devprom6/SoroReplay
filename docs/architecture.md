# Architecture

## Module layout

```
src/
├── lib.rs           Public surface: cassette · recorder · generator · test_support
├── cassette.rs      Stable JSON format + SHA-256 integrity digest
├── recorder.rs      Live capture from Soroban RPC → cassette
├── generator.rs     Cassette → paste-ready #[test] emission
├── test_support.rs  Replay runtime the generated tests import
└── main.rs          CLI: record · gen-test · verify

tests/
└── integration_test.rs   Offline suite; real XDR payloads, tempdir cassettes

cassettes/           Committed replay fixtures (only .scratch/ ignored)
.github/workflows/   fmt + clippy(-D warnings) + tests + tamper smoke
```

## Data flow — record

```
soro-replay record <hash> --name <n>
        │
        ▼ Soroban RPC
getTransaction(hash)
  ├─ status gate: only SUCCESS recordable
  ├─ envelope_xdr ─► decode Tx ops ─► InvokeHostFunction ops
  │        └─► per-op: contract address · function · args XDR ·
  │             SorobanAuthorizationEntry list      (the auth sequence)
  ├─ result_meta_xdr ─► TransactionMeta::V3.soroban_meta
  │        └─► SorobanTransactionMeta.events ─► CAP-67 stream
  └─ ledger · created_at ─► ledger context
        │
        ▼ per footprint contract
getLedgerEntries / getContractCode
  └─► pre-state entries (XDR b64 + per-entry SHA-256) · code hash bindings
        │
        ▼
Cassette{ … , digest = SHA-256(canonical serialisation)}
  └─► cassettes/<name>.cassette.json
```

Decoding is pinned to `stellar-xdr` 22 `curr` through the committed
`Cargo.lock` — the exact traits and shapes verified this session
(`ReadXdr`/`WriteXdr`, `Limits::depth`, envelope variants `Tx/TxV0/
TxFeeBump`, events living solely in `V3.soroban_meta`). A later dependency
bump that drifts from this surface fails CI before shipping, because the
integration tests encode payloads through the very traits the recorder
decodes with.

## Data flow — replay

```
cassettes/<name>.cassette.json
        │  load: JSON parse → digest recompute → mismatch = reject
        ▼
Cassette
        │
        ├─► build_env
        │     ├─ ledger context (sequence · timestamp · passphrase)
        │     ├─ contract_data entries → storage index (ns → (key,val) XDR b64)
        │     ├─ contract_code entries → retained wasm blobs (hash ns → b64)
        │     └─ code-binding reconciliation → unsatisfied list (fail-closed)
        │
        ├─► replay_invocation ×N
        │     └─ decode every arg ScVal and every SorobanAuthorizationEntry
        │        (the anti-mock_all_auths payload)
        │
        └─► verify_events_decode
              └─ decode every recorded CAP-67 body
```

## Cassette integrity model

Two independent checks, both deterministic and offline:

1. **Load-time digest.** `cassette_sha256_hex` covers the canonical
   serialisation of every meaningful field. Any edit — including a CI-side
   reformat — changes the computed digest and the cassette refuses to load.
   Tamper rejection is exercised by a unit test and two integration tests.
2. **Per-entry hashes.** Every recorded ledger entry carries the SHA-256 of
   its own base64 payload, so a corrupted entry is identifiable in place,
   not merely as a digest mismatch somewhere in the file.

## Trust boundaries

| Guarantee | Enforced by |
|---|---|
| Cassette provenance (tx, network, RPC, ledger) | Recorded fields + digest |
| Storage state matches what replay reads | Entry decode in `build_env` |
| Recorded auth sequence is preserved verbatim | Auth payloads stored as XDR and decoded on replay |
| Code identity cannot silently drift | Binding reconciliation fails closed on missing wasm |
| Recorded events are intact | Full CAP-67 body decode on replay |

## What replay does not claim

- No WASM execution here — execution belongs to the consumer's pinned
  Soroban SDK; recorded wasm is exposed via `ReplayEnv::wasm_b64` for that.
- No fee/ledger-timing reproduction; network-budgeting failures are out of
  cassette scope.
- Pre-state only: unrelated contracts' concurrent writes are not captured;
  multi-transaction cassette series are the planned extension.
