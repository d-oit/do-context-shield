//! Tests for the in-memory session-scoped vault.

use super::*;

fn scope(name: &str) -> ScopeId {
    ScopeId(name.to_owned())
}

fn stored(vault: &mut MemoryVault, scope: &ScopeId, kind: &str, original: &str) -> Mapping {
    match vault.get_or_insert(scope, kind, original) {
        Ok(mapping) => mapping,
        Err(error) => panic!("unexpected error: {error}"),
    }
}

fn resolved(vault: &MemoryVault, scope: &ScopeId, token: &str) -> Option<Mapping> {
    match vault.resolve(scope, token) {
        Ok(mapping) => mapping,
        Err(error) => panic!("unexpected error: {error}"),
    }
}

/// Assert `token` is a minted placeholder for `kind`/`counter`.
fn assert_token(token: &str, kind: &str, counter: u64) {
    let prefix = format!("__DO_PRIVATE_{kind}_{counter}_");
    assert!(
        token.starts_with(&prefix),
        "`{token}` does not start with `{prefix}`"
    );
}

#[test]
fn counters_increment_per_distinct_mapping() {
    let mut vault = MemoryVault::default();
    let scope = scope("s");
    let first = stored(&mut vault, &scope, "email", "alice@example.com");
    let second = stored(&mut vault, &scope, "email", "bob@example.com");
    assert_token(&first.token, "EMAIL", 1);
    assert_token(&second.token, "EMAIL", 2);
}

#[test]
fn expire_purges_elapsed_mappings_and_keeps_fresh_ones() {
    let mut elapsed = MemoryVault::with_ttl(Duration::ZERO);
    stored(&mut elapsed, &scope("s"), "email", "alice@example.com");
    match elapsed.expire() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    assert_eq!(elapsed.mappings.len(), 0, "elapsed mappings must be purged");

    let mut fresh = MemoryVault::with_ttl(Duration::from_secs(3600));
    stored(&mut fresh, &scope("s"), "email", "alice@example.com");
    match fresh.expire() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    assert_eq!(
        fresh.mappings.len(),
        1,
        "fresh mappings must survive expire"
    );
}

#[test]
fn ttl_boundary_is_already_expired() {
    let ttl = Duration::from_secs(60);
    assert!(!MemoryVault::live(Some(ttl), ttl));
    assert!(MemoryVault::live(Some(ttl), ttl - Duration::from_nanos(1)));
    assert!(MemoryVault::live(None, ttl));
}

#[test]
fn same_value_under_different_kinds_gets_distinct_tokens() {
    let mut vault = MemoryVault::default();
    let scope = scope("s");
    let email = stored(&mut vault, &scope, "email", "alice@example.com");
    let person = stored(&mut vault, &scope, "person", "alice@example.com");
    assert!(email.token.contains("EMAIL"));
    assert!(person.token.contains("PERSON"));
    assert_ne!(email.token, person.token);
}

#[test]
fn repeated_inserts_are_stable_within_scope_and_kind() {
    let mut vault = MemoryVault::default();
    let scope = scope("s");
    let first = stored(&mut vault, &scope, "email", "alice@example.com");
    let second = stored(&mut vault, &scope, "email", "alice@example.com");
    assert_eq!(first.token, second.token);
}

#[test]
fn scopes_are_isolated() {
    let mut vault = MemoryVault::default();
    let email = stored(&mut vault, &scope("one"), "email", "alice@example.com");
    let person = stored(&mut vault, &scope("two"), "person", "alice@example.com");
    for (scope, token) in [
        (&scope("two"), &email.token),
        (&scope("one"), &person.token),
    ] {
        assert_eq!(resolved(&vault, scope, token), None);
    }
    assert_eq!(resolved(&vault, &scope("one"), &email.token), Some(email));
}

#[test]
fn delete_scope_removes_mappings() {
    let mut vault = MemoryVault::default();
    let doomed = scope("doomed");
    let kept = scope("kept");
    let gone = stored(&mut vault, &doomed, "email", "alice@example.com");
    let kept_mapping = stored(&mut vault, &kept, "email", "bob@example.com");
    match vault.delete_scope(&doomed) {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    assert_eq!(resolved(&vault, &doomed, &gone.token), None);
    assert_eq!(
        resolved(&vault, &kept, &kept_mapping.token),
        Some(kept_mapping)
    );
    let recreated = stored(&mut vault, &doomed, "email", "alice@example.com");
    assert_token(&recreated.token, "EMAIL", 1);
    assert_ne!(gone.token, recreated.token, "fresh entropy after deletion");
}

#[test]
fn fabricated_tokens_do_not_resolve() {
    let mut vault = MemoryVault::default();
    let session = scope("s");
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    assert_eq!(resolved(&vault, &session, "__DO_PRIVATE_EMAIL_1__"), None);
    assert_eq!(
        resolved(&vault, &session, "__DO_PRIVATE_EMAIL_1_0000000000000000__"),
        None
    );
    assert_eq!(
        resolved(&vault, &session, &mapping.token),
        Some(mapping.clone())
    );
    let second = stored(&mut vault, &scope("other"), "email", "alice@example.com");
    assert_ne!(mapping.token, second.token);
}

#[test]
fn ttl_expires_old_mappings() {
    let mut vault = MemoryVault::with_ttl(Duration::from_millis(1));
    let scope = scope("s");
    let mapping = stored(&mut vault, &scope, "email", "alice@example.com");
    std::thread::sleep(Duration::from_millis(5));
    match vault.expire() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    assert_eq!(resolved(&vault, &scope, &mapping.token), None);
}

#[test]
fn ttl_expires_without_an_expire_tick() {
    let mut vault = MemoryVault::with_ttl(Duration::from_millis(1));
    let scope = scope("s");
    let stale = stored(&mut vault, &scope, "email", "alice@example.com");
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(resolved(&vault, &scope, &stale.token), None);
    let reissued = stored(&mut vault, &scope, "email", "alice@example.com");
    assert_eq!(resolved(&vault, &scope, &reissued.token), Some(reissued));
}

#[test]
fn ttl_preserves_fresh_mappings() {
    let mut vault = MemoryVault::with_ttl(Duration::from_secs(60));
    let scope = scope("s");
    let mapping = stored(&mut vault, &scope, "email", "alice@example.com");
    assert_eq!(resolved(&vault, &scope, &mapping.token), Some(mapping));
}

#[test]
fn resolve_many_is_aligned_and_keeps_misses_none() {
    let mut vault = MemoryVault::default();
    let session = scope("s");
    let first = stored(&mut vault, &session, "email", "alice@example.com");
    let second = stored(&mut vault, &session, "email", "bob@example.com");
    let unknown = "__DO_PRIVATE_EMAIL_9_0000000000000000__";
    let tokens = [second.token.as_str(), unknown, first.token.as_str()];
    let batch = match vault.resolve_many(&session, &tokens) {
        Ok(batch) => batch,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(batch, vec![Some(second.clone()), None, Some(first.clone())]);
    match vault.resolve_many(&scope("other"), &tokens) {
        Ok(batch) => assert_eq!(batch, vec![None, None, None]),
        Err(error) => panic!("unexpected error: {error}"),
    }
}

#[test]
fn resolve_many_does_not_resurrect_expired_mappings() {
    let mut vault = MemoryVault::with_ttl(Duration::from_millis(1));
    let session = scope("s");
    let stale = stored(&mut vault, &session, "email", "alice@example.com");
    std::thread::sleep(Duration::from_millis(5));
    let tokens = [stale.token.as_str()];
    match vault.resolve_many(&session, &tokens) {
        Ok(batch) => assert_eq!(batch, vec![None]),
        Err(error) => panic!("unexpected error: {error}"),
    }
}

#[test]
fn compact_tokens_are_shorter_and_resolve() {
    let mut vault = MemoryVault::with_compact(true);
    let session = scope("s");
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    assert_eq!(mapping.token.len(), 31, "token: {}", mapping.token);
    assert!(mapping.token.starts_with("__DO_PRIVATE_"));
    assert!(mapping.token.ends_with("__"));
    assert!(!mapping.token.contains("EMAIL"));
    let resolved = resolved(&vault, &session, &mapping.token);
    assert_eq!(resolved, Some(mapping.clone()));
    assert_eq!(resolved.map(|m| m.kind), Some("email".to_owned()));
}

#[test]
fn compact_tokens_are_stable_for_same_input() {
    let mut vault = MemoryVault::with_compact(true);
    let session = scope("s");
    let first = stored(&mut vault, &session, "email", "alice@example.com");
    let second = stored(&mut vault, &session, "email", "alice@example.com");
    assert_eq!(first.token, second.token, "same input must give same token");
}

#[test]
fn compact_tokens_differ_for_different_inputs() {
    let mut vault = MemoryVault::with_compact(true);
    let session = scope("s");
    let first = stored(&mut vault, &session, "email", "alice@example.com");
    let second = stored(&mut vault, &session, "email", "bob@example.com");
    assert_ne!(first.token, second.token);
}

#[test]
fn compact_tokens_are_scope_isolated() {
    let mut vault = MemoryVault::with_compact(true);
    let mapping = stored(&mut vault, &scope("one"), "email", "alice@example.com");
    assert_eq!(resolved(&vault, &scope("two"), &mapping.token), None);
    assert_eq!(
        resolved(&vault, &scope("one"), &mapping.token),
        Some(mapping)
    );
}

#[test]
fn compact_and_legacy_tokens_coexist() {
    let mut legacy = MemoryVault::default();
    let mut compact = MemoryVault::with_compact(true);
    let session = scope("s");

    let legacy_mapping = stored(&mut legacy, &session, "email", "alice@example.com");
    let compact_mapping = stored(&mut compact, &session, "email", "bob@example.com");

    assert!(legacy_mapping.token.contains("EMAIL"));
    assert!(!compact_mapping.token.contains("EMAIL"));

    assert_eq!(
        resolved(&legacy, &session, &legacy_mapping.token),
        Some(legacy_mapping)
    );
    assert_eq!(
        resolved(&compact, &session, &compact_mapping.token),
        Some(compact_mapping)
    );
}

#[test]
fn compact_delete_scope_removes_mappings() {
    let mut vault = MemoryVault::with_compact(true);
    let session = scope("s");
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    match vault.delete_scope(&session) {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    assert_eq!(resolved(&vault, &session, &mapping.token), None);
}

#[test]
fn compact_ttl_expires_mappings() {
    let mut vault = MemoryVault::with_ttl_and_compact(Duration::from_millis(1), true);
    let session = scope("s");
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(resolved(&vault, &session, &mapping.token), None);
}

#[test]
fn compact_collision_retries_with_fresh_entropy() {
    // A deterministic minter that collides on the first candidate, then
    // succeeds: the retry loop must ask for a fresh candidate and accept it.
    let mut vault = MemoryVault::with_compact(true);
    let session = scope("s");
    let existing = stored(&mut vault, &session, "email", "alice@example.com");

    let colliding = existing.token.clone();
    let fresh = do_context_shield_plugin_api::compact_placeholder_from_entropy(0xDEAD_BEEF);
    let mut candidates = vec![colliding, fresh.clone()].into_iter();
    let minted = match vault.mint_compact_unique(|| {
        candidates
            .next()
            .ok_or_else(|| VaultError::Message("test entropy exhausted".to_owned()))
    }) {
        Ok(token) => token,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(
        minted, fresh,
        "retry must return the non-colliding candidate"
    );
}

#[test]
fn compact_collision_retry_limit_is_bounded() {
    // A minter that always collides must hit the retry limit instead of
    // looping forever.
    let mut vault = MemoryVault::with_compact(true);
    let session = scope("s");
    let existing = stored(&mut vault, &session, "email", "alice@example.com");

    let colliding = existing.token.clone();
    let result = vault.mint_compact_unique(|| Ok(colliding.clone()));
    match result {
        Err(VaultError::Message(message)) => {
            assert!(
                message.contains("collision retry limit"),
                "unexpected error: {message}"
            );
        }
        other => panic!("expected collision limit error, got {other:?}"),
    }
}

#[test]
fn batch_supports_transactions() {
    let vault = MemoryVault::default();
    assert!(vault.supports_batch());
}

#[test]
fn batch_commit_preserves_inserts() {
    let mut vault = MemoryVault::default();
    let session = scope("s");
    match vault.begin_batch() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    match vault.commit_batch() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    assert_eq!(resolved(&vault, &session, &mapping.token), Some(mapping));
}

#[test]
fn batch_abort_discards_inserts() {
    let mut vault = MemoryVault::default();
    let session = scope("s");
    match vault.begin_batch() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    let mapping = stored(&mut vault, &session, "email", "alice@example.com");
    match vault.abort_batch() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    assert_eq!(resolved(&vault, &session, &mapping.token), None);
}

#[test]
fn batch_abort_preserves_pre_existing_mappings() {
    let mut vault = MemoryVault::default();
    let session = scope("s");
    // Insert a mapping before the batch.
    let existing = stored(&mut vault, &session, "email", "existing@example.com");

    match vault.begin_batch() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    let batched = stored(&mut vault, &session, "email", "batched@example.com");
    match vault.abort_batch() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }

    // Pre-existing mapping survives; batched mapping is gone.
    assert_eq!(resolved(&vault, &session, &existing.token), Some(existing));
    assert_eq!(resolved(&vault, &session, &batched.token), None);
}

#[test]
fn batch_double_begin_fails() {
    let mut vault = MemoryVault::default();
    match vault.begin_batch() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
    match vault.begin_batch() {
        Ok(()) => panic!("expected an error for double begin"),
        Err(error) => assert!(error.to_string().contains("already in progress")),
    }
    // Cleanup.
    match vault.abort_batch() {
        Ok(()) => {}
        Err(error) => panic!("unexpected error: {error}"),
    }
}

#[test]
fn batch_commit_without_begin_fails() {
    let mut vault = MemoryVault::default();
    match vault.commit_batch() {
        Ok(()) => panic!("expected an error for commit without begin"),
        Err(error) => assert!(error.to_string().contains("no batch in progress")),
    }
}

#[test]
fn batch_abort_without_begin_fails() {
    let mut vault = MemoryVault::default();
    match vault.abort_batch() {
        Ok(()) => panic!("expected an error for abort without begin"),
        Err(error) => assert!(error.to_string().contains("no batch in progress")),
    }
}
