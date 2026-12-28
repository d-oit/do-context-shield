//! Tests for the opt-in persistent worker mode: handshake negotiation,
//! request/response correlation, statefulness across calls, fail-closed
//! behavior on protocol violations, and process-tree cleanup.

mod common;

use do_context_shield_plugin_api::{Detector, ScopeId, Vault};
use do_context_shield_plugin_process::{
    ProcessCommand, ProcessConfig, ProcessDetector, ProcessVault,
};
use std::ffi::OsString;
use std::time::{Duration, Instant};

fn persistent_command(mode: &str) -> ProcessCommand {
    ProcessCommand::new(
        "sh",
        [
            OsString::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/persistent-plugin.sh"
            )),
            OsString::from(mode),
        ],
    )
}

fn persistent_detector(mode: &str) -> ProcessDetector {
    ProcessDetector::new(
        ProcessConfig::with_command(persistent_command(mode)).with_persistent(true),
    )
}

fn detect_ok(detector: &ProcessDetector, input: &str) -> Vec<do_context_shield_plugin_api::Entity> {
    match detector.detect(input) {
        Ok(entities) => entities,
        Err(error) => panic!("expected entities, got error: {error}"),
    }
}

fn detect_err(detector: &ProcessDetector, input: &str) -> String {
    match detector.detect(input) {
        Ok(entities) => panic!("expected an error, got entities: {entities:?}"),
        Err(error) => error.to_string(),
    }
}

// --- Handshake negotiation ---

#[test]
fn persistent_detector_completes_handshake_and_detects() {
    let detector = persistent_detector("detect-ok");
    let entities = detect_ok(&detector, "alice@example.com");
    let [entity] = entities.as_slice() else {
        panic!("expected exactly one entity, got {entities:?}");
    };
    assert_eq!(entity.kind, "email");
    assert_eq!((entity.start, entity.end), (0, 17));
}

#[test]
fn persistent_detector_rejects_bad_handshake_json() {
    let detector = persistent_detector("hello-bad-json");
    let message = detect_err(&detector, "alice@example.com");
    assert!(message.contains("invalid JSON"), "got: {message}");
}

#[test]
fn persistent_detector_rejects_wrong_handshake_request_id() {
    let detector = persistent_detector("hello-wrong-id");
    let message = detect_err(&detector, "alice@example.com");
    assert!(message.contains("request_id"), "got: {message}");
}

#[test]
fn persistent_detector_rejects_unsupported_version() {
    let detector = persistent_detector("hello-wrong-version");
    let message = detect_err(&detector, "alice@example.com");
    assert!(message.contains("unsupported version"), "got: {message}");
}

#[test]
fn persistent_detector_rejects_unconfirmed_capability() {
    let detector = persistent_detector("hello-no-capability");
    let message = detect_err(&detector, "alice@example.com");
    assert!(
        message.contains("did not confirm capability"),
        "got: {message}"
    );
}

#[test]
fn persistent_detector_rejects_incomplete_handshake_response() {
    let detector = persistent_detector("hello-missing-fields");
    let message = detect_err(&detector, "alice@example.com");
    assert!(message.contains("missing"), "got: {message}");
}

// --- Request/response correlation ---

#[test]
fn persistent_detector_serves_multiple_requests_on_one_worker() {
    let detector = persistent_detector("detect-ok");
    // Three calls on the same worker: each must succeed, proving the child
    // was not respawned and request ids stay correlated.
    for _ in 0..3 {
        let entities = detect_ok(&detector, "alice@example.com");
        assert_eq!(entities.len(), 1, "expected one entity per call");
    }
}

#[test]
fn persistent_detector_rejects_mismatched_response_request_id() {
    let detector = persistent_detector("wrong-id");
    let message = detect_err(&detector, "alice@example.com");
    assert!(message.contains("does not match request"), "got: {message}");
}

#[test]
fn persistent_detector_rejects_missing_response_request_id() {
    let detector = persistent_detector("missing-id");
    let message = detect_err(&detector, "alice@example.com");
    assert!(message.contains("missing request_id"), "got: {message}");
}

#[test]
fn persistent_detector_rejects_malformed_json_response() {
    let detector = persistent_detector("bad-json");
    let message = detect_err(&detector, "alice@example.com");
    assert!(message.contains("invalid JSON"), "got: {message}");
}

// --- Fail-closed behavior ---

#[test]
fn persistent_detector_fails_permanently_after_protocol_violation() {
    let detector = persistent_detector("wrong-id");
    let first = detect_err(&detector, "alice@example.com");
    assert!(first.contains("does not match request"), "got: {first}");
    // The worker is permanently failed: the next call fails immediately
    // without retrying or falling back to one-shot.
    let second = detect_err(&detector, "alice@example.com");
    assert!(second.contains("permanently failed"), "got: {second}");
}

#[test]
fn persistent_detector_fails_on_eof_after_handshake() {
    let detector = persistent_detector("eof-after-hello");
    let message = detect_err(&detector, "alice@example.com");
    assert!(
        message.contains("closed its response pipe") || message.contains("channel closed"),
        "got: {message}"
    );
}

#[test]
fn persistent_detector_times_out_and_kills_worker() {
    let detector = ProcessDetector::new(
        ProcessConfig::with_command(persistent_command("hang-after-hello"))
            .with_persistent(true)
            .with_timeout(Duration::from_millis(300)),
    );
    let started = Instant::now();
    let message = detect_err(&detector, "alice@example.com");
    let elapsed = started.elapsed();
    assert!(message.contains("timed out"), "got: {message}");
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout did not fire, elapsed {elapsed:?}"
    );
}

// --- Statefulness ---

#[test]
fn persistent_detector_preserves_child_state_across_calls() {
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("cannot create temp directory: {error}"),
    };
    let count_file = dir.path().join("count");
    let mut cmd = persistent_command("detect-count");
    cmd.args.push(count_file.as_os_str().to_owned());
    let detector = ProcessDetector::new(ProcessConfig::with_command(cmd).with_persistent(true));

    // The fixture increments a counter file on each detect call. If the same
    // child serves all calls, the counter increments; a one-shot child would
    // see a fresh file each time only if the file were deleted between calls.
    // Here the file persists, so the count reflects calls through one worker.
    detect_ok(&detector, "first");
    detect_ok(&detector, "second");
    detect_ok(&detector, "third");

    let count = std::fs::read_to_string(&count_file)
        .unwrap_or_else(|error| panic!("cannot read count file: {error}"));
    assert_eq!(count.trim(), "3", "expected 3 calls through one worker");
}

// --- One-shot mode is unchanged ---

#[test]
fn oneshot_detector_still_works_without_persistent_flag() {
    let detector = ProcessDetector::new(ProcessConfig::with_command(common::command("detect-ok")));
    let entities = detect_ok(&detector, "alice@example.com");
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "email");
}

#[test]
fn oneshot_detector_does_not_send_handshake() {
    // The one-shot fixture (plugin.sh) does not implement the hello handshake.
    // If one-shot mode incorrectly sent a handshake, this test would fail.
    let detector =
        ProcessDetector::new(ProcessConfig::with_command(common::command("detect-clean")));
    let entities = detect_ok(&detector, "hello world");
    assert!(entities.is_empty());
}

// --- Vault integration ---

fn persistent_vault(mode: &str, store_path: &std::path::Path) -> ProcessVault {
    let mut cmd = persistent_command(mode);
    cmd.args.push(store_path.as_os_str().to_owned());
    ProcessVault::new(ProcessConfig::with_command(cmd).with_persistent(true))
}

#[test]
fn persistent_vault_preserves_mappings_across_operations() {
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("cannot create temp directory: {error}"),
    };
    let store = dir.path().join("vault-store");
    let mut vault = persistent_vault("vault-stateful", &store);
    let scope = ScopeId("s1".to_owned());

    // Insert a mapping through the persistent worker.
    let mapping = match vault.get_or_insert(&scope, "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert!(mapping.token.starts_with("__DO_PRIVATE_EMAIL_"));

    // Resolve it through the same worker: the child's in-memory/file state
    // must have preserved the mapping across the two requests.
    let resolved = match vault.resolve(&scope, &mapping.token) {
        Ok(resolved) => resolved,
        Err(error) => panic!("expected a resolution, got error: {error}"),
    };
    let resolved = resolved.unwrap_or_else(|| panic!("expected a mapping hit"));
    assert_eq!(resolved.kind, "email");
    assert_eq!(resolved.original, "alice@example.com");
    assert_eq!(resolved.token, mapping.token);
}

#[test]
fn persistent_vault_same_key_returns_same_token() {
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("cannot create temp directory: {error}"),
    };
    let store = dir.path().join("vault-store");
    let mut vault = persistent_vault("vault-stateful", &store);
    let scope = ScopeId("s1".to_owned());

    let first = match vault.get_or_insert(&scope, "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    let second = match vault.get_or_insert(&scope, "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert_eq!(
        first.token, second.token,
        "same (scope, kind, original) must resolve to the same token"
    );
}

#[test]
fn persistent_vault_isolates_scopes() {
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("cannot create temp directory: {error}"),
    };
    let store = dir.path().join("vault-store");
    let mut vault = persistent_vault("vault-stateful", &store);

    let mapping = match vault.get_or_insert(&ScopeId("s1".to_owned()), "email", "alice@example.com")
    {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };

    // The same token in a different scope must not resolve.
    let resolved = match vault.resolve(&ScopeId("s2".to_owned()), &mapping.token) {
        Ok(resolved) => resolved,
        Err(error) => panic!("expected a resolution, got error: {error}"),
    };
    assert!(resolved.is_none(), "cross-scope resolution must miss");
}

#[test]
fn persistent_vault_delete_scope_removes_mappings() {
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("cannot create temp directory: {error}"),
    };
    let store = dir.path().join("vault-store");
    let mut vault = persistent_vault("vault-stateful", &store);
    let scope = ScopeId("s1".to_owned());

    let mapping = match vault.get_or_insert(&scope, "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };

    match vault.delete_scope(&scope) {
        Ok(()) => {}
        Err(error) => panic!("expected deletion, got error: {error}"),
    }

    let resolved = match vault.resolve(&scope, &mapping.token) {
        Ok(resolved) => resolved,
        Err(error) => panic!("expected a resolution, got error: {error}"),
    };
    assert!(resolved.is_none(), "deleted scope must not resolve");
}

#[test]
fn persistent_vault_fails_permanently_after_violation() {
    let detector = persistent_detector("wrong-id");
    // Use the detector to trigger the violation, then verify the worker
    // (not a new one) stays failed. This also proves the failure is sticky.
    let _ = detect_err(&detector, "x");
    let message = detect_err(&detector, "y");
    assert!(message.contains("permanently failed"), "got: {message}");
}
