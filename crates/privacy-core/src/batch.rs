//! Atomic batch sanitization with vault transaction support.
//!
//! [`PrivacyPipeline::sanitize_batch`] sanitizes multiple texts in one call.
//! When the configured vault supports batch transactions (see
//! [`Vault::supports_batch`]), all inserts are staged and only committed when
//! every item succeeds — a failure on any item aborts the batch and leaves no
//! resolvable mappings from that batch behind. Vaults without transaction
//! support fall back to sequential sanitization, which makes no atomicity
//! promise.

use crate::{PipelineError, PrivacyPipeline, SanitizeResult};
use do_context_shield_plugin_api::{ProcessingContext, ScopeId};

impl PrivacyPipeline {
    /// Sanitize multiple texts in one session scope.
    ///
    /// When the vault supports batch transactions, all inserts are staged via
    /// `begin_batch` and only committed via `commit_batch` when every item
    /// succeeds. A failure on any item calls `abort_batch`, discarding all
    /// mappings created during the batch. Mappings that existed before the
    /// batch remain intact.
    ///
    /// Vaults without transaction support fall back to sequential
    /// sanitization, which makes no atomicity promise: earlier items' mappings
    /// remain resolvable even when a later item fails.
    ///
    /// # Errors
    ///
    /// Returns the first [`PipelineError`] encountered. When the vault
    /// supports transactions, the batch is aborted before the error is
    /// returned.
    pub fn sanitize_batch(
        &mut self,
        scope: &ScopeId,
        texts: &[&str],
        context: &ProcessingContext,
    ) -> Result<Vec<SanitizeResult>, PipelineError> {
        if !self.vault.supports_batch() {
            return texts
                .iter()
                .map(|text| self.sanitize(scope, text, context))
                .collect();
        }

        self.vault.begin_batch()?;
        let mut results = Vec::with_capacity(texts.len());
        for text in texts {
            match self.sanitize(scope, text, context) {
                Ok(result) => results.push(result),
                Err(error) => {
                    // Best-effort abort: the original error takes precedence.
                    let _ = self.vault.abort_batch();
                    return Err(error);
                }
            }
        }
        self.vault.commit_batch()?;
        Ok(results)
    }
}
