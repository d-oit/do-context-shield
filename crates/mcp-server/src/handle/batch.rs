//! Ordered, session-scoped sanitization for trusted adapter request batching.

use super::args::{processing_context, required_session};
use super::envelope::{response, tool_error};
use super::{PrivacyPipeline, ProcessingContext, Value, json};

/// A transport frame already bounds total input; this also bounds result count
/// and prevents unbounded fan-out after JSON array allocation.
pub(super) const MAX_BATCH_ITEMS: usize = 512;

/// Sanitize every item sequentially, sharing one pipeline and session.
///
/// No item is returned unless every item succeeds. The sequential pipeline
/// preserves token counters and mappings across duplicate values. Transport
/// JSON-RPC batch arrays remain rejected; this is one typed tool call.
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
    let mut sanitized = Vec::with_capacity(texts.len());
    for text in texts {
        match pipeline.sanitize(&scope, text, &context) {
            Ok(result) => sanitized.push(result.text),
            Err(error) => return Ok(tool_error(id, &error.to_string())),
        }
    }
    Ok(response(
        id,
        json!({"content":[{"type":"text","text":serde_json::to_string(&sanitized)?}]}),
    ))
}
