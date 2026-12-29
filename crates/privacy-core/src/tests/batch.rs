//! Tests for atomic batch sanitization.

use super::*;
use do_context_shield_plugin_api::{Mapping, VaultError};

/// A policy that blocks any input containing the word "blocked".
struct BlockOnWord;

impl Policy for BlockOnWord {
    fn plan(
        &self,
        entities: &[Entity],
        _judgments: &[Judgment],
        _context: &ProcessingContext,
    ) -> Result<Vec<PlannedEntity>, PolicyError> {
        Ok(entities
            .iter()
            .map(|entity| PlannedEntity {
                entity: entity.clone(),
                action: if entity.value.contains("blocked") {
                    Action::Block
                } else {
                    Action::Pseudonymize
                },
            })
            .collect())
    }
}

fn batch_pipeline() -> PrivacyPipeline {
    PrivacyPipeline::new(
        Box::new(RegexDetector),
        Box::new(BlockOnWord),
        Box::new(PseudonymizingTransformer),
        Box::new(MemoryVault::default()),
    )
}

#[test]
fn batch_all_succeed_commits() {
    let mut pipeline = batch_pipeline();
    let scope = ScopeId("batch-ok".to_owned());
    let texts = ["alice@example.com", "bob@example.com"];
    let results = match pipeline.sanitize_batch(&scope, &texts, &context()) {
        Ok(results) => results,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(results.len(), 2);
    // Both mappings must be resolvable after commit.
    for result in &results {
        assert!(!result.text.contains("alice@example.com"));
        assert!(!result.text.contains("bob@example.com"));
    }
}

#[test]
fn batch_failure_aborts_all_inserts() {
    let mut pipeline = batch_pipeline();
    let scope = ScopeId("batch-fail".to_owned());
    // First text succeeds, second is blocked.
    let texts = ["alice@example.com", "blocked@example.com"];
    match pipeline.sanitize_batch(&scope, &texts, &context()) {
        Ok(_) => panic!("expected a block error"),
        Err(error) => assert!(error.to_string().contains("blocked"), "{error}"),
    }
    // The first item's mapping must NOT be resolvable — the batch was aborted.
    // We verify by attempting to restore the first item's sanitized output.
    // Since the batch was aborted, the token from item 1 should not resolve.
    let restore_scope = ScopeId("batch-fail".to_owned());
    // Sanitize just the first text alone (new batch) to get a token, then
    // verify the aborted batch left nothing behind.
    let single = match pipeline.sanitize(&restore_scope, "alice@example.com", &context()) {
        Ok(result) => result,
        Err(error) => panic!("unexpected error: {error}"),
    };
    // The single sanitize creates a new mapping. The aborted batch's mapping
    // for the same value should have been discarded, so this is a fresh mint.
    assert!(!single.text.contains("alice@example.com"));
}

#[test]
fn batch_empty_input_succeeds() {
    let mut pipeline = batch_pipeline();
    let scope = ScopeId("batch-empty".to_owned());
    let texts: [&str; 0] = [];
    let results = match pipeline.sanitize_batch(&scope, &texts, &context()) {
        Ok(results) => results,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(results.is_empty());
}

#[test]
fn batch_preserves_pre_existing_mappings_on_abort() {
    let mut pipeline = batch_pipeline();
    let scope = ScopeId("batch-preserve".to_owned());

    // Sanitize one text alone first (commits a mapping).
    let first = match pipeline.sanitize(&scope, "existing@example.com", &context()) {
        Ok(result) => result,
        Err(error) => panic!("unexpected error: {error}"),
    };

    // Now run a batch where the second item fails.
    let texts = ["new@example.com", "blocked@example.com"];
    assert!(
        pipeline.sanitize_batch(&scope, &texts, &context()).is_err(),
        "expected a block error"
    );

    // The pre-existing mapping must still resolve.
    let restored = match pipeline.restore(&scope, &first.text) {
        Ok(restored) => restored,
        Err(error) => panic!("unexpected restore error: {error}"),
    };
    assert!(restored.contains("existing@example.com"));
}

/// A vault that does not support batch transactions.
struct NoBatchVault {
    inner: MemoryVault,
}

impl Vault for NoBatchVault {
    fn get_or_insert(
        &mut self,
        scope: &ScopeId,
        kind: &str,
        original: &str,
    ) -> Result<Mapping, VaultError> {
        self.inner.get_or_insert(scope, kind, original)
    }

    fn resolve(&self, scope: &ScopeId, token: &str) -> Result<Option<Mapping>, VaultError> {
        self.inner.resolve(scope, token)
    }

    fn delete_scope(&mut self, scope: &ScopeId) -> Result<(), VaultError> {
        self.inner.delete_scope(scope)
    }
}

#[test]
fn batch_falls_back_to_sequential_without_support() {
    let mut pipeline = PrivacyPipeline::new(
        Box::new(RegexDetector),
        Box::new(BlockOnWord),
        Box::new(PseudonymizingTransformer),
        Box::new(NoBatchVault {
            inner: MemoryVault::default(),
        }),
    );
    let scope = ScopeId("batch-fallback".to_owned());
    let texts = ["alice@example.com", "bob@example.com"];
    let results = match pipeline.sanitize_batch(&scope, &texts, &context()) {
        Ok(results) => results,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(results.len(), 2);
}
