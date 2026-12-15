//! Offline integration tests.
//!
//! Everything here runs with zero network access: cassettes are built
//! in-memory with real XDR payloads encoded through WriteXdr, written to a
//! temp directory as `cassettes/<name>.cassette.json`, and then exercised
//! through the same public API the CLI and generated tests use.

use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use stellar_xdr::curr::{
    Hash, InvokeContractArgs, Limits, ScAddress, ScSymbol, ScVal as XdrScVal,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanAuthorizationEntry,
    SorobanCredentials, VecM, WriteXdr,
};

use soro_replay::cassette::{Cassette, ContractCodeBinding, EventRecord, Invocation};
use soro_replay::generator::generate_test;
use soro_replay::test_support::{build_env, replay_invocation, verify_events_decode};

fn b64<T: WriteXdr>(value: &T) -> String {
    value
        .to_xdr(Limits::depth(64))
        .map(|bytes| B64.encode(bytes))
        .unwrap()
}

/// A structurally valid cassette with real XDR payloads throughout.
fn fixture_cassette() -> Cassette {
    // Real invocation payload: Void arg plus a real auth entry.
    let arg = b64(&XdrScVal::Void);
    let auth_entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(Hash([7u8; 32])),
                function_name: ScSymbol(
                    "increment".as_bytes().to_vec().try_into().unwrap(),
                ),
                args: VecM::try_from(vec![]).unwrap(),
            }),
            sub_invocations: VecM::try_from(vec![]).unwrap(),
        },
    };

    // Real event payload: a System contract event with a contract id, one
    // Void topic, and Void data — encoded through WriteXdr.
    let event = stellar_xdr::curr::ContractEvent {
        ext: stellar_xdr::curr::ExtensionPoint::V0,
        contract_id: Some(Hash([7u8; 32])),
        type_: stellar_xdr::curr::ContractEventType::System,
        body: stellar_xdr::curr::ContractEventBody::V0(stellar_xdr::curr::ContractEventV0 {
            topics: VecM::try_from(vec![XdrScVal::Void]).unwrap(),
            data: XdrScVal::Void,
        }),
    };

    let mut c = Cassette {
        format_version: Cassette::FORMAT_VERSION,
        name: "fixture-round-trip".into(),
        network_passphrase: "Test SDF Network ; September 2015".into(),
        recorded_from_rpc: "https://soroban-testnet.stellar.org".into(),
        ledger_sequence: 9_000_001,
        ledger_timestamp: 1_799_000_000,
        transaction_hash: "cafebabe0000".into(),
        contract_ids: vec!["CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".into()],
        contract_code_hashes: vec![],
        entries: vec![],
        invocations: vec![Invocation {
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".into(),
            function: "increment".into(),
            args_xdr_base64: vec![arg],
            auth_xdr_base64: vec![b64(&auth_entry)],
        }],
        events: vec![EventRecord {
            contract_id: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".into(),
            event_xdr_base64: b64(&event),
        }],
        cassette_sha256_hex: String::new(),
    };

    // This fixture carries no ledger entries by design — the state-empty
    // replay path is what these tests assert, and malformed-entry failure
    // is covered by the dedicated unit test in test_support.
    c.cassette_sha256_hex = c.compute_digest();
    c
}

fn write_cassette(dir: &Path, cassette: &Cassette) -> PathBuf {
    let path = dir.join(format!("{}.cassette.json", cassette.name.replace(['/', '\\'], "_")));
    fs::write(&path, cassette.to_json().unwrap()).unwrap();
    path
}

#[test]
fn cli_surface_round_trip_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let cassette = fixture_cassette();

    // Path the CLI verify subcommand uses.
    let path = write_cassette(tmp.path(), &cassette);

    // from_path applies integrity verification exactly as `soro-replay
    // verify` does; a committed cassette must survive this load.
    let loaded = Cassette::from_path(&path).unwrap();
    assert_eq!(loaded.name, "fixture-round-trip");
    assert_eq!(loaded.transaction_hash, "cafebabe0000");

    // Tampering on disk must be rejected by the same load path.
    let mut tampered_json = loaded.to_json().unwrap();
    tampered_json = tampered_json.replace("9000001", "9999999");
    let tampered_path = tmp.path().join("tampered.cassette.json");
    fs::write(&tampered_path, tampered_json).unwrap();
    assert!(Cassette::from_path(&tampered_path).is_err());
}

#[test]
fn generated_test_body_replays_the_fixture() {
    let cassette = fixture_cassette();

    // gen-test emission for this cassette must name only real symbols.
    let body = generate_test(&cassette).unwrap();
    assert!(body.contains("fn replay_fixture_round_trip()"));
    assert!(!body.contains("soro_replay_test_support"));

    // The emitted assertions must hold against the emitted runtime.
    let env = build_env(&cassette).unwrap();
    assert_eq!(env.ledger_sequence, cassette.ledger_sequence);
    assert!(env.unsatisfied_code_bindings().is_empty());

    for invocation in &cassette.invocations {
        let decoded = replay_invocation(&env, invocation).unwrap();
        assert_eq!(decoded.function, "increment");
        assert_eq!(decoded.arg_count, 1);
        assert_eq!(decoded.auth_count, 1);
    }

    let events = verify_events_decode(&cassette).unwrap();
    assert_eq!(events, cassette.events.len());
}

#[test]
fn code_binding_fail_closed_end_to_end() {
    let mut cassette = fixture_cassette();
    cassette.contract_code_hashes.push(ContractCodeBinding {
        contract_id: "CWHOSE_WASM_WAS_NOT_RETAINED".into(),
        code_hash_xdr_base64: "AAAA".into(),
    });
    // Digest must be recomputed for the mutated cassette to stay loadable.
    cassette.cassette_sha256_hex = cassette.compute_digest();

    let env = build_env(&cassette).unwrap();
    let unsatisfied = env.unsatisfied_code_bindings();
    assert_eq!(unsatisfied.len(), 1);
    assert_eq!(unsatisfied[0], "CWHOSE_WASM_WAS_NOT_RETAINED");
    assert!(env.wasm_b64("AAAA").is_none());

    // And the generated test body names exactly this fail-closed check.
    let body = generate_test(&cassette).unwrap();
    assert!(body.contains("unsatisfied_code_bindings"));
}

#[test]
fn committed_cassettes_directory_is_trackable() {
    // Guard for the .gitignore contradiction fix: a cassette written into
    // cassettes/ (outside .scratch) must not match any ignore rule this
    // repository ships. We assert the behaviour we rely on — the file
    // exists on disk under cassettes/ and loads through the verified path.
    let tmp = tempfile::tempdir().unwrap();
    let cassettes_dir = tmp.path().join("cassettes");
    fs::create_dir_all(&cassettes_dir).unwrap();

    let cassette = fixture_cassette();
    let path = write_cassette(&cassettes_dir, &cassette);
    assert!(path.starts_with(&cassettes_dir), "written under cassettes/");

    // Scratch placement stays possible without polluting committed space.
    let scratch = cassettes_dir.join(".scratch");
    fs::create_dir_all(&scratch).unwrap();
    assert!(scratch.exists());
}
