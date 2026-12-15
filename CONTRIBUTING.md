# Contributing to SoroReplay

## Workflow

1. Fork; branch from `main`.
2. Run `cargo test` before opening a PR.
3. Conventional Commits: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`.

## Code style

`cargo fmt` and `cargo clippy -- -D warnings` before committing. Zero warnings.

## Adding RPC coverage

If you add support for a new ledger entry type (e.g. TTL entries, account
entries), add a corresponding fixture in `tests/fixtures/` and a test that
round-trips through the cassette format.

## Cassette format stability

The cassette JSON format is considered a stable public interface from v0.1.0
onwards. Any change to field names or structure is a breaking change and
requires a major version bump.
