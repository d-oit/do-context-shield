//! Vault protocol tests: tokens, resolution, and fail-closed validation.

mod common;

use common::command;
use do_context_shield_plugin_api::{ScopeId, Vault, is_compact_placeholder_token};
use do_context_shield_plugin_process::{ProcessConfig, ProcessVault};
use do_context_shield_vault_memory::MemoryVault;

const TOKEN: &str = "__DO_PRIVATE_EMAIL_1__";
const COMPACT_TOKEN: &str = "__DO_PRIVATE_0123456789ABCDEF__";
const LEGACY_MINTED_TOKEN: &str = "__DO_PRIVATE_EMAIL_1_0123456789ABCDEF__";

fn vault(mode: &str) -> ProcessVault {
    ProcessVault::new(ProcessConfig::with_command(command(mode)))
}

fn scope(name: &str) -> ScopeId {
    ScopeId(name.to_owned())
}

#[test]
fn get_or_insert_returns_a_placeholder_token() {
    let mut vault = vault("vault-ok");
    let mapping = match vault.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert_eq!(mapping.token, TOKEN);
    assert_eq!(mapping.kind, "email");
    assert_eq!(mapping.original, "alice@example.com");
}

#[test]
fn resolve_returns_the_stored_mapping() {
    let vault = vault("vault-ok");
    let resolved = match vault.resolve(&scope("s1"), TOKEN) {
        Ok(resolved) => resolved,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert_eq!(
        resolved.map(|mapping| (mapping.kind, mapping.original)),
        Some(("email".to_owned(), "alice@example.com".to_owned()))
    );
}

#[test]
fn resolve_returns_none_for_an_unknown_token() {
    let vault = vault("vault-ok");
    let resolved = match vault.resolve(&scope("s2"), TOKEN) {
        Ok(resolved) => resolved,
        Err(error) => panic!("expected a miss, got error: {error}"),
    };
    assert_eq!(resolved, None);
}

#[test]
fn resolve_returns_none_on_an_explicit_miss() {
    let vault = vault("vault-miss");
    let resolved = match vault.resolve(&scope("s1"), TOKEN) {
        Ok(resolved) => resolved,
        Err(error) => panic!("expected a miss, got error: {error}"),
    };
    assert_eq!(resolved, None);
}

#[test]
fn rejects_a_token_restore_cannot_resolve() {
    let mut vault = vault("vault-bad-token");
    let message = match vault.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(mapping) => panic!("expected an error, got mapping: {mapping:?}"),
        Err(error) => error.to_string(),
    };
    assert!(
        message.contains("that `restore` cannot resolve"),
        "got: {message}"
    );
}

#[test]
fn rejects_a_well_shaped_token_that_cannot_be_resolved() {
    let mut vault = vault("vault-unresolvable");
    let message = match vault.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(_) => panic!("expected an error, got a mapping"),
        Err(error) => error.to_string(),
    };
    assert!(message.contains("could not be resolved"), "got: {message}");
}

#[test]
fn rejects_a_token_resolved_to_a_different_mapping() {
    let mut vault = vault("vault-wrong-mapping");
    let message = match vault.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(_) => panic!("expected an error, got a mapping"),
        Err(error) => error.to_string(),
    };
    assert!(message.contains("different mapping"), "got: {message}");
}

#[test]
fn rejects_a_token_echo_mismatch() {
    let vault = vault("vault-wrong-token");
    let message = match vault.resolve(&scope("s1"), TOKEN) {
        Ok(resolved) => panic!("expected an error, got mapping: {resolved:?}"),
        Err(error) => error.to_string(),
    };
    assert!(message.contains("different token"), "got: {message}");
}

#[test]
fn delete_scope_is_confirmed_by_the_child() {
    let mut vault = vault("vault-ok");
    match vault.delete_scope(&scope("s1")) {
        Ok(()) => {}
        Err(error) => panic!("expected a deletion, got error: {error}"),
    }
}

#[test]
fn rejects_an_unconfirmed_deletion() {
    let mut vault = vault("vault-delete-refused");
    let message = match vault.delete_scope(&scope("s1")) {
        Ok(()) => panic!("expected an error, got a successful deletion"),
        Err(error) => error.to_string(),
    };
    assert!(message.contains("did not confirm"), "got: {message}");
}

#[test]
fn errors_without_command() {
    let mut vault = ProcessVault::default();
    let message = match vault.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(mapping) => panic!("expected an error, got mapping: {mapping:?}"),
        Err(error) => error.to_string(),
    };
    assert!(
        message.contains("no executable configured"),
        "got: {message}"
    );
    assert!(message.contains("--vault-program"), "got: {message}");
}

#[test]
fn compact_opt_in_requests_and_accepts_a_compact_token() {
    let mut vault = vault("vault-compact").with_compact(true);
    let mapping = match vault.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert_eq!(mapping.token, COMPACT_TOKEN);
    assert!(is_compact_placeholder_token(&mapping.token));
    assert_eq!(mapping.kind, "email");
    assert_eq!(mapping.original, "alice@example.com");
}

#[test]
fn compact_tokens_resolve_through_the_same_vault() {
    let vault = vault("vault-compact").with_compact(true);
    let resolved = match vault.resolve(&scope("s1"), COMPACT_TOKEN) {
        Ok(resolved) => resolved,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert_eq!(
        resolved.map(|mapping| (mapping.kind, mapping.original)),
        Some(("email".to_owned(), "alice@example.com".to_owned()))
    );
}

#[test]
fn default_requests_stay_on_the_legacy_token_family() {
    // Without the opt-in the request omits token_format entirely, so the
    // child keeps minting its usual kind-tagged format.
    let mut vault = vault("vault-compact");
    let mapping = match vault.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert_eq!(mapping.token, LEGACY_MINTED_TOKEN);
}

#[test]
fn a_child_that_ignores_the_token_format_request_still_works() {
    // `vault-ok` never looks at token_format and keeps returning its legacy
    // token: an old child behind a new opt-in host must not break, because
    // the child owns token policy and the host verifies shape plus the
    // resolve round-trip either way.
    let mut vault = vault("vault-ok").with_compact(true);
    let mapping = match vault.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert_eq!(mapping.token, TOKEN);
}

#[test]
fn compact_batch_insert_honors_the_token_family() {
    let mut vault = vault("vault-compact")
        .with_batch_insert(true)
        .with_compact(true);
    let mappings = match vault.get_or_insert_many(&scope("s1"), &[("email", "alice@example.com")]) {
        Ok(mappings) => mappings,
        Err(error) => panic!("expected mappings, got error: {error}"),
    };
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].token, COMPACT_TOKEN);
}

#[test]
fn compact_process_tokens_match_the_local_vault_format() {
    // Parity with the local vaults: the same compact family and length.
    let mut local = MemoryVault::with_compact(true);
    let local_mapping = match local.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    let mut process = vault("vault-compact").with_compact(true);
    let process_mapping = match process.get_or_insert(&scope("s1"), "email", "alice@example.com") {
        Ok(mapping) => mapping,
        Err(error) => panic!("expected a mapping, got error: {error}"),
    };
    assert!(is_compact_placeholder_token(&local_mapping.token));
    assert!(is_compact_placeholder_token(&process_mapping.token));
    assert_eq!(local_mapping.token.len(), process_mapping.token.len());
}
