//! JSON-RPC request handling for the MCP stdio adapter.
//!
//! Split by concern: [`envelope`] builds results and errors, [`protocol`]
//! validates the wire contract, [`tools`] owns the tool catalogue, [`args`]
//! parses `tools/call` arguments, and this module dispatches.

use do_context_shield_core::PrivacyPipeline;
use do_context_shield_plugin_api::{ProcessingContext, ScopeId};
use serde_json::{Value, json};

use crate::handle::args::{optional_string, processing_context, required_session, text_argument};
use crate::handle::envelope::{error_response, response, tool_error};
use crate::handle::protocol::{
    LEGACY_VERSION, MODERN_VERSION, Method, ValidRequest, validate_request,
};
use crate::handle::tools::tools_list;
use crate::{ToolName, ToolSet};

mod args;
mod batch;
mod envelope;
mod protocol;
mod tools;

pub(crate) fn handle_request(
    pipeline: &mut PrivacyPipeline,
    tools: ToolSet,
    default_context: &ProcessingContext,
    line: &str,
) -> Result<Option<Value>, Box<dyn std::error::Error>> {
    let line: Value = match serde_json::from_str(line.trim()) {
        Ok(value) => value,
        Err(error) => {
            return Ok(Some(error_response(
                Value::Null,
                -32700,
                &error.to_string(),
            )));
        }
    };
    let ValidRequest { id, method } = match validate_request(&line) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(None),
        Err(response) => return Ok(Some(response)),
    };

    let result = match method {
        // Modern MCP 2026-07-28: no initialize handshake; clients may discover first.
        Method::Discover => response(
            id,
            json!({
                "supportedVersions":[MODERN_VERSION, LEGACY_VERSION],
                "capabilities":{"tools":{}},
                "instructions":"Local privacy boundary. Sanitize sensitive coding context before external model/tool calls; use the same explicit session value when restoring placeholders.",
                "ttlMs":300_000,
                "cacheScope":"private"
            }),
        ),
        // Legacy clients can still negotiate the 2025-era handshake.
        Method::Initialize => response(
            id,
            json!({
                "protocolVersion":LEGACY_VERSION,
                "capabilities":{"tools":{}},
                "serverInfo":{"name":"do-context-shield","version":env!("CARGO_PKG_VERSION")},
                "instructions":"Local privacy boundary for coding agents."
            }),
        ),
        Method::ToolsList => response(id, tools_list(tools)),
        Method::ToolsCall { name, arguments } => {
            tool_call(pipeline, tools, default_context, id, name, arguments)?
        }
        Method::Unknown => error_response(id, -32601, "unknown method"),
    };
    Ok(Some(result))
}

/// Dispatch one `tools/call`. A tool disabled by the server's [`ToolSet`] is
/// rejected before any argument handling with a JSON-RPC error, as is an
/// unknown tool name. The method-parameter schema (`name` string, object
/// `arguments`) is already validated in [`protocol`], so rejected requests
/// never reach this function. Everything inside a known tool — argument
/// validation, vault expiry, and pipeline failures — is reported as a
/// [`tool_error`] result so the caller sees a tool execution failure, not a
/// transport failure.
/// Sanitize still falls back to the `default` scope for older clients; restore
/// and forget never do, because they resolve or delete raw values and must name
/// their session explicitly.
fn tool_call(
    pipeline: &mut PrivacyPipeline,
    tools: ToolSet,
    default_context: &ProcessingContext,
    id: Value,
    name: &str,
    arguments: Option<&Value>,
) -> Result<Value, Box<dyn std::error::Error>> {
    // A missing `arguments` member behaves like `{}`: every lookup below reads
    // through `Value::get`, which yields `None` for `Null`.
    let args = arguments.unwrap_or(&Value::Null);
    if let Some(tool) = ToolName::from_full(name) {
        if !tools.contains(tool) {
            return Ok(error_response(
                id,
                -32601,
                &format!(
                    "{name} is not enabled on this server (allow it with `--tools {}` or `--tools all`)",
                    tool.short()
                ),
            ));
        }
    }
    Ok(match name {
        "context.sanitize" => {
            let text = match text_argument(args, "context.sanitize") {
                Ok(text) => text,
                Err(message) => return Ok(tool_error(id, &message)),
            };
            let session = match optional_string(args, "session") {
                Ok(session) => session,
                Err(message) => return Ok(tool_error(id, &message)),
            };
            let context = match processing_context(args, default_context) {
                Ok(context) => context,
                Err(message) => return Ok(tool_error(id, &message)),
            };
            // Long-running servers drop expired in-process mappings before
            // each mutation; vaults without a TTL no-op.
            if let Err(error) = pipeline.expire_vault() {
                return Ok(tool_error(id, &error.to_string()));
            }
            let scope = ScopeId(session.unwrap_or_else(|| "default".to_owned()));
            match pipeline.sanitize(&scope, &text, &context) {
                Ok(result) => response(id, json!({"content":[{"type":"text","text":result.text}]})),
                Err(error) => tool_error(id, &error.to_string()),
            }
        }
        "context.sanitize_batch" => batch::sanitize_batch(pipeline, default_context, id, args)?,
        "context.restore" => {
            let text = match text_argument(args, "context.restore") {
                Ok(text) => text,
                Err(message) => return Ok(tool_error(id, &message)),
            };
            let session = match required_session(args, "context.restore") {
                Ok(session) => session,
                Err(message) => return Ok(tool_error(id, &message)),
            };
            match pipeline.restore(&ScopeId(session), &text) {
                Ok(result) => response(id, json!({"content":[{"type":"text","text":result}]})),
                Err(error) => tool_error(id, &error.to_string()),
            }
        }
        "context.inspect" => {
            let text = match text_argument(args, "context.inspect") {
                Ok(text) => text,
                Err(message) => return Ok(tool_error(id, &message)),
            };
            match pipeline.inspect(&text) {
                Ok(result) => response(
                    id,
                    json!({"content":[{"type":"text","text":serde_json::to_string(&result)?}]}),
                ),
                Err(error) => tool_error(id, &error.to_string()),
            }
        }
        "context.verify" => verify_call(pipeline, id, args),
        "context.forget" => {
            let session = match required_session(args, "context.forget") {
                Ok(session) => session,
                Err(message) => return Ok(tool_error(id, &message)),
            };
            match pipeline.forget(&ScopeId(session.clone())) {
                Ok(()) => response(
                    id,
                    json!({"content":[{"type":"text","text":json!({"session":session,"forgotten":true}).to_string()}]}),
                ),
                Err(error) => tool_error(id, &error.to_string()),
            }
        }
        _ => error_response(id, -32601, "unknown tool"),
    })
}

/// One `context.verify` call: inspect the output text, report findings without
/// values, and fail closed (`isError` result) when the configured threshold is
/// met. `secrets` fails on credential-category kinds, `any` on any finding,
/// `none` never fails.
fn verify_call(pipeline: &mut PrivacyPipeline, id: Value, args: &Value) -> Value {
    let text = match text_argument(args, "context.verify") {
        Ok(text) => text,
        Err(message) => return tool_error(id, &message),
    };
    let fail_on = match optional_string(args, "fail_on") {
        Ok(fail_on) => fail_on,
        Err(message) => return tool_error(id, &message),
    };
    let fail_on = match fail_on.as_deref() {
        None | Some("secrets") => "secrets",
        Some("any") => "any",
        Some("none") => "none",
        Some(other) => {
            return tool_error(
                id,
                &format!(
                    "context.verify: unknown fail_on `{other}` (accepted: secrets, any, none)"
                ),
            );
        }
    };
    match pipeline.inspect(&text) {
        Ok(entities) => {
            let secrets_present = entities
                .iter()
                .any(|entity| do_context_shield_plugin_api::is_secret_kind(&entity.kind));
            let failed = match fail_on {
                "any" => !entities.is_empty(),
                "none" => false,
                _ => secrets_present,
            };
            let report = json!({
                "entities": entities,
                "secrets_present": secrets_present,
                "fail_on": fail_on,
                "failed": failed,
            });
            if failed {
                tool_error(
                    id,
                    &format!(
                        "context.verify: {} finding(s), secrets_present={secrets_present} (fail_on: {fail_on}); the output was not verified clean",
                        entities.len()
                    ),
                )
            } else {
                response(
                    id,
                    json!({"content":[{"type":"text","text":report.to_string()}]}),
                )
            }
        }
        Err(error) => tool_error(id, &error.to_string()),
    }
}

/// The JSON-RPC error for a frame the transport could not turn into a request.
///
/// The id is always `null`: an unparseable frame has no id the server can
/// safely recover, and the message never echoes frame bytes.
pub(crate) fn unusable_frame_response(code: i32, message: &str) -> Value {
    error_response(Value::Null, code, message)
}

#[cfg(test)]
mod tests;
