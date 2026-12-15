# Worked example: turning a live bug into a committed test

This walkthrough exercises every command in the order a developer hits
them, offline points clearly marked.

## 0. Prerequisites

```bash
cargo install --path .        # installs the pinned-tree binary
```

## 1. Ship, then break

A contract goes to testnet and a transaction users depend on starts
failing auth in production — exactly the class `mock_all_auths()` hides.

Grab the failing transaction hash from an explorer or
`getTransactions` on the network RPC.

## 2. Record the cassette (network required)

```bash
soro-replay record <TX_HASH> \
  --name swap_auth_bypass \
  --rpc https://soroban-testnet.stellar.org \
  --passphrase "Test SDF Network ; September 2015"
```

What lands on disk — `cassettes/swap_auth_bypass.cassette.json` — is
self-contained: ledger context, every touched contract's pre-state entries
with per-entry hashes, code bindings, the full invocation manifest with the
auth entries that actually executed, the CAP-67 event stream, and the
cassette digest.

For mainnet capture, pass the mainnet RPC and passphrase instead.

## 3. Verify the artefact (offline)

```bash
soro-replay verify cassettes/swap_auth_bypass.cassette.json
```

Digest recomputation runs at load; a mismatch names the stored versus
computed digests. CI performs this same check through the load path the
tamper smoke tests exercise.

## 4. Emit the test (offline)

```bash
soro-replay gen-test cassettes/swap_auth_bypass.cassette.json \
  --out tests/replay_swap_auth_bypass.rs
```

The emitted module cites the source tx, network, RPC, and ledger in its
doc header, loads the cassette via `include_str!`, and drives the replay
runtime: state replay, per-invocation arg/auth decode, event-stream
decode, and the fail-closed code-binding assertion.

## 5. Wire the dev-dependency and run (offline)

In the contract crate's `Cargo.toml`:

```toml
[dev-dependencies]
soro-replay = { path = "../SoroReplay" }
```

Then:

```bash
cargo test replay_swap_auth_bypass
```

The test now runs on every CI build with zero network access, forever, and
any hand-edit to the cassette fails the digest gate at load time.

## 6. Optional: execution replay in the consumer crate

The shipped runtime is state-level by design. When the consumer crate
carries a pinned Soroban SDK, it can register byte-identical recorded wasm
(`ReplayEnv::wasm_b64` exposes the blob per code-hash namespace) with its
own SDK-backed `Env` and invoke the recorded manifest through a generated
client — with the recorded auth entries, not mocks. The cassette remains
the single source of truth for state, manifest, events, and code identity.

## 7. Commit the cassette

`cassettes/` is tracked (only `cassettes/.scratch/` is ignored). Committing
the cassette alongside the generated test is the mechanism that makes the
failure reproducible for every future contributor — the digest guarantees
the fixture they run is byte-for-byte the one recorded from the incident.
