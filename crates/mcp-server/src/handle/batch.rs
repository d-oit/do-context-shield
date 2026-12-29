//! Ordered, session-scoped sanitization for trusted adapter request batching.

use super::args::{processing_context, required_session};
use super::envelope::{response, tool_error};
use super::{PrivacyPipeline, ProcessingContext, Value, json};

/// A transport frame already bounds total input; this also bounds result count
/// and prevents unbounded fan-out after JSON array allocation.
pub(super) const MAX_BATCH_ITEMS: usize = 512;

/// Sanitize every item, sharing one pipeline and session.
///
/// Uses [`PrivacyPipeline::sanitize_batch`]: when the configured vault
/// supports batch transactions (e.g. `MemoryVault`), all inserts are staged
/// and only committed when every item succeeds — a failure on any item aborts
/// the batch and leaves no resolvable mappings from it behind. Vaults without
/// transaction support (e.g. `JsonVault`) fall back to sequential
/// sanitization with no atomicity promise. No item is returned unless every
/// item succeeds. Transport JSON-RPC batch arrays remain rejected; this is
/// one typed tool call.
pub(super) fn sanitize_batch(
    pipeline: &mut PrivacyPipeline,
    base: &ProcessingContext,
    id: Value,
    args: &Value,
) -> Result<Value, Box<dyn std::error::Error>> {
    let items = match args.get("texts").and_then(Value::as_array) {
        Some(items) if !items.is_empty() && items.len() <= MAX_BATCH_ITEMS => items,
        _ => {
            return Ok(tool_error(
                id,
                "context.sanitize_batch requires 1..=512 string `texts`",
            ));
        }
    };
    let Some(texts) = items
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<&str>>>()
    else {
        return Ok(tool_error(
            id,
            "every context.sanitize_batch text must be a string",
        ));
    };
    let session = match required_session(args, "context.sanitize_batch") {
        Ok(session) if !session.is_empty() => session,
        Ok(_) => {
            return Ok(tool_error(
                id,
                "context.sanitize_batch requires a non-empty explicit session",
            ));
        }
        Err(message) => return Ok(tool_error(id, &message)),
    };
    let context = match processing_context(args, base) {
        Ok(context) => context,
        Err(message) => return Ok(tool_error(id, &message)),
    };
    if let Err(error) = pipeline.expire_vault() {
        return Ok(tool_error(id, &error.to_string()));
    }
    let scope = do_context_shield_plugin_api::ScopeId(session);
    match pipeline.sanitize_batch(&scope, &texts, &context) {
        Ok(results) => {
            let sanitized: Vec<String> = results.into_iter().map(|result| result.text).collect();
            Ok(response(
                id,
                json!({"content":[{"type":"text","text":serde_json::to_string(&sanitized)?}]}),
            ))
        }
        Err(error) => Ok(tool_error(id, &error.to_string())),
    }
}
