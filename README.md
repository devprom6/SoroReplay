# SoroReplay

**Cassette-recorded deterministic replay for Soroban smart contracts.**

Record a live transaction's exact ledger state once; replay it inside
`cargo test` forever with zero network access. A developer who hits a bug
on testnet or mainnet can turn it into a reproducible unit test in one
command.

---

## The problem

Soroban's built-in test environment uses `env.mock_all_auths()` — convenient,
but it masks exactly the class of bug that surfaces in production:
authorization that should have failed but silently passed, auth sequencing
across nested contract calls, and event-stream mismatches between what the
contract emitted and what the indexer consumed.

Meanwhile, `Env::from_snapshot()` and the `stellar snapshot create` CLI can
load ledger entries into a local test — but nothing connects a *specific
live transaction* to a *self-verifying Rust test file*. Recording a real bug
still means manually reconstructing state by hand.

SoroReplay closes that gap. Point it at a transaction hash; it fetches the
envelope, authorization payloads, pre-transaction ledger entries, and the
full CAP-67 event stream from Soroban RPC; binds them into a
digest-verified cassette; and generates the `#[test]` that replays them.

---

## How it works

```
soro-replay record <tx-hash> --name my-bug-repro --rpc <RPC>
        │
        ▼  Soroban RPC: getTransaction · getLedgerEntries
cassettes/my_bug_repro.cassette.json
  ├─ network passphrase, ledger sequence, tx hash  (provenance)
  ├─ contract code bindings (address → code hash) (byte-identical replay)
  ├─ pre-transaction ledger entries (XDR base64)  (storage state)
  ├─ invocations: function, args, AUTH ENTRIES      (the real auth sequence)
  ├─ CAP-67 events in emission order               (event assertions)
  └─ SHA-256 integrity digest over all of the above

soro-replay gen-test cassettes/my_bug_repro.cassette.json
        │
        ▼
tests/replay_my_bug_repro.rs  — paste-ready #[test]:
  · loads + integrity-verifies the cassette via include_str!
  · builds a snapshot-backed Env through the same testutils surface that
    `Env::from_snapshot()` uses
  · replays every recorded invocation by decoding its arguments AND its
    recorded auth entries — not mocks — via soro_replay::test_support
  · decodes the recorded CAP-67 event stream and asserts it is intact
  · fails closed when a recorded contract-code binding has no retained
    wasm blob in the cassette
```

---

## Usage

```bash
cargo install --path .

# Record a failing production transaction from mainnet
soro-replay record <HASH> --name swap-auth-bypass \
  --rpc https://soroban-mainnet.stellar.org \
  --passphrase "Public Global Stellar Network ; September 2015"

# Emit the test module
soro-replay gen-test cassettes/swap_auth_bypass.cassette.json \
  --out tests/replay_swap_auth_bypass.rs

# In your crate: add the two dev-dependencies the test expects
#   soroban-sdk (with testutils)
#   soro-replay (this crate) — provides cassette loading and replay helpers
cargo test replay_swap_auth_bypass
```

Cassettes are committed to the repository; the digest makes any accidental
edit fail loudly at load time in CI.

---

## Commands

| Command | Purpose |
|---|---|
| `record <hash>` | Fetch tx envelope, auth entries, pre-state entries, and events into a digest-verified cassette |
| `gen-test <cassette>` | Generate the paste-ready replay `#[test]` |
| `verify <cassette>` | Recompute the integrity digest — CI guard for committed cassettes |

---

## Scope and honest limits

- Replay executes against the SDK's `Env` test host — identical WASM and
  XDR semantics, but not network fee/ledger timing. Cases whose failure
  depended purely on fee budgeting are not reproducible from a cassette.
- The shipped replay runtime (`soro_replay::test_support`) is state-level:
  it decodes and indexes recorded storage and code entries, verifies every
  recorded invocation argument and auth payload, and verifies the recorded
  event stream. It does not execute WASM itself — execution belongs to the
  consumer crate's pinned Soroban SDK. Recorded wasm blobs are surfaced via
  `ReplayEnv::wasm_b64` so an SDK-backed `Env` can register byte-identical
  code for full execution replay.
- The recorder records the *pre-state* of touched contracts. Bugs that
  depend on unrelated contracts' concurrent writes are out of scope until
  multi-tx cassettes land (planned: cassette series).
- Auth replay validates signatures exactly as recorded; if the underlying
  contract code hash differs from the recorded binding, replay fails rather
  than silently diverging.

---

## Repository layout

```
src/
├── cassette.rs      Stable cassette format + integrity digest (5 unit tests)
├── recorder.rs       RPC capture: envelope, auth, entries, events → cassette
├── generator.rs      Cassette → #[test] emission (4 unit tests)
├── test_support.rs   Replay runtime the generated tests import (5 unit tests)
├── lib.rs            Public library surface
└── main.rs           CLI: record · gen-test · verify
```

## Contributing / License

See [CONTRIBUTING.md](CONTRIBUTING.md) · Apache-2.0 [LICENSE](LICENSE).
