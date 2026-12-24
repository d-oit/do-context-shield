//! Tool catalogue: `context.*` names, JSON schemas, and the `tools/list`
//! payload.

use serde_json::{Value, json};

use crate::{ToolName, ToolSet};

/// Tool catalogue. Only enabled tools are listed, in a fixed order so clients
/// can cache reliably; `cacheScope` follows the 2026-07-28 `CacheableResult`
/// vocabulary (`public`/`private`) because results are session-scoped.
pub(super) fn tools_list(tools: ToolSet) -> Value {
    let catalogue: Vec<Value> = ToolName::ALL
        .into_iter()
        .filter(|tool| tools.contains(*tool))
        .map(ToolName::schema)
        .collect();
    json!({
        "tools": catalogue,
        "ttlMs":300_000,
        "cacheScope":"private"
    })
}

impl ToolName {
    /// Full JSON-RPC tool name.
    const fn full(self) -> &'static str {
        match self {
            Self::Sanitize => "context.sanitize",
            Self::SanitizeBatch => "context.sanitize_batch",
            Self::Restore => "context.restore",
            Self::Inspect => "context.inspect",
            Self::Forget => "context.forget",
            Self::Verify => "context.verify",
        }
    }

    /// The tool a full `context.*` name selects, if any.
    pub(super) fn from_full(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|tool| tool.full() == name)
    }

    /// Catalogue entry: name, description, and input schema.
    fn schema(self) -> Value {
        let mut schema = match self {
            Self::Sanitize => {
                json!({"name":"context.sanitize","description":"Detect and sanitize sensitive coding context locally. Optional recipient/data_category/purpose/jurisdiction arguments select the enforcement context; unknown values are rejected. The built-in policy reads recipient and data_category, requires a declared jurisdiction for special-category data to a trusted recipient, and forwards purpose to policy plugins without letting it loosen a decision.","inputSchema":{"type":"object","properties":{"text":{"type":"string"},"session":{"type":"string"},"recipient":{"type":"string","enum":["local","trusted","external","unknown"],"default":"external"},"data_category":{"type":"string","enum":["non_personal","personal","special_category"],"default":"personal"},"purpose":{"type":"string"},"jurisdiction":{"type":"string","pattern":"^[A-Za-z]{2}$"}},"required":["text","session"]}})
            }
            Self::SanitizeBatch => {
                json!({"name":"context.sanitize_batch","description":"Sanitize an ordered list of texts in one pipeline and explicit session. The same processing context applies to every item; malformed items, an empty list, or a failure reject the response. Primarily for trusted context adapters that collect unique strings. Returns a JSON array of strings in the text content.","inputSchema":{"type":"object","properties":{"texts":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":512},"session":{"type":"string"},"recipient":{"type":"string","enum":["local","trusted","external","unknown"],"default":"external"},"data_category":{"type":"string","enum":["non_personal","personal","special_category"],"default":"personal"},"purpose":{"type":"string"},"jurisdiction":{"type":"string","pattern":"^[A-Za-z]{2}$"}},"required":["texts","session"]}})
            }
            Self::Restore => {
                json!({"name":"context.restore","description":"Restore locally stored placeholders in an explicit session. Requires `session`; there is no fallback scope for restore. Not exposed by default: results return to the calling model, so restore harness-side unless the boundary allows otherwise.","inputSchema":{"type":"object","properties":{"text":{"type":"string"},"session":{"type":"string"}},"required":["text","session"]}})
            }
            Self::Inspect => {
                json!({"name":"context.inspect","description":"Inspect detected sensitive entities (kind, byte span, confidence) without transforming them or returning the matched text.","inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}})
            }
            Self::Forget => {
                json!({"name":"context.forget","description":"Delete all locally stored placeholders for an explicit session. Requires `session`; there is no fallback scope.","inputSchema":{"type":"object","properties":{"session":{"type":"string"}},"required":["session"]}})
            }
            Self::Verify => {
                json!({"name":"context.verify","description":"Verify agent or model output against the detector chain (kind, byte span, confidence; never the matched text) and fail closed when the configured fail_on threshold is met: `secrets` (default) fails on credential-category findings, `any` on any finding, `none` never fails. A narrow sensitive-value check relevant to OWASP LLM05:2026 Improper Output Handling; it is not general output validation or execution safety.","inputSchema":{"type":"object","properties":{"text":{"type":"string"},"fail_on":{"type":"string","enum":["secrets","any","none"],"default":"secrets"}},"required":["text"]}})
            }
        };
        schema["annotations"] = match self {
            Self::Sanitize | Self::SanitizeBatch | Self::Restore => {
                json!({"readOnlyHint":false,"destructiveHint":false,"openWorldHint":false})
            }
            Self::Inspect | Self::Verify => json!({"readOnlyHint":true,"openWorldHint":false}),
            Self::Forget => {
                json!({"readOnlyHint":false,"destructiveHint":true,"openWorldHint":false})
            }
        };
        schema
    }
}
