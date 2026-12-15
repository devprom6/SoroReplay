//! SoroReplay — deterministic test fixture replay for Soroban.
//!
//! Record a live testnet/mainnet transaction's exact ledger state —
//! storage entries, authorization sequence, emitted events, invocation
//! arguments — into a portable cassette, and replay it forever inside
//! `cargo test` with zero network access.
//!
//! Two entry points:
//! - Library: `soro_replay::cassette` for reading and replay
//! - CLI: `soro-replay record`, `soro-replay gen-test`, `soro-replay verify`

pub mod cassette;
pub mod generator;
pub mod recorder;
pub mod test_support;
