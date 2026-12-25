//! Ordered batch sanitization, within the existing `sanitize` capability.
//!
//! Inputs are synthetic. Every batch item is processed sequentially in the
//! caller-provided session, just as `context.sanitize` would process it alone.

use super::*;

fn invalid_inputs(value: &Value) -> bool {
    if value
        .pointer("/error/code")
        .and_then(Value::as_i64)
        .is_some()
    {
        return true;
    }
    value.pointer("/result/isError").and_then(Value::as_bool) == Some(true)
        && value
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .is_some_and(|text| {
                text.starts_with("context.sanitize_batch")
                    || text.starts_with("every context.sanitize_batch")
            })
}

fn batch_request(texts: &Value, session: &str) -> String {
    json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "context.sanitize_batch", "arguments": {
            "texts": texts, "session": session,
            "recipient": "external", "dataCategory": "technical"
        }}
    })
    .to_string()
}

fn redacted_texts(value: &Value) -> Vec<String> {
    serde_json::from_str::<Value>(
        value
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("missing text result in {value}")),
    )
    .ok()
    .and_then(|value| serde_json::from_value::<Vec<String>>(value).ok())
    .unwrap_or_else(|| panic!("missing ordered texts in {value}"))
}

#[test]
fn batch_preserves_order_and_stable_scope_mappings() {
    let mut pipeline = pipeline();
    let scope = "batch-canonical";
    let canary = "batch-canary@example.test";
    let value = request(
        &mut pipeline,
        &batch_request(
            &json!([
                format!("{canary} unchanged-and-protect"),
                format!("{canary} trailing")
            ]),
            scope,
        ),
    )
    .unwrap_or_else(|| panic!("missing batch response"));
    let texts = redacted_texts(&value);
    assert_eq!(texts.len(), 2);
    assert!(texts.iter().all(|text| !text.contains(canary)));
    assert!(texts[0].contains("unchanged-and-protect"));
    assert!(texts[1].contains("trailing"));
    let first: String = texts[0].replace("unchanged-and-protect", "");
    let second: String = texts[1].replace("trailing", "");
    assert_eq!(first, second, "one input must reuse the same mapping");

    let repeated = request(
        &mut pipeline,
        &batch_request(
            &json!([format!("{canary} first"), "short text repeated"]),
            scope,
        ),
    )
    .unwrap_or_else(|| panic!("missing second batch response"));
    let texts = redacted_texts(&repeated);
    assert!(texts[0].starts_with("__DO_PRIVATE_EMAIL_"));
    assert!(texts[0].ends_with(" first"));
    assert_eq!(texts[1], "short text repeated");
}

#[test]
fn batch_requires_an_array_and_rejects_malformed_inputs_whole() {
    let mut pipeline = pipeline();
    let value = request(
        &mut pipeline,
        &batch_request(&json!("ordinary text"), "batch-shape"),
    )
    .unwrap_or_else(|| panic!("missing type response"));
    assert!(invalid_inputs(&value));
    let value = request(
        &mut pipeline,
        &batch_request(
            &json!(["ordinary first", "ordinary second", 42]),
            "batch-invalid-item",
        ),
    )
    .unwrap_or_else(|| panic!("missing element response"));
    assert!(invalid_inputs(&value));
    assert_eq!(value.pointer("/result/texts"), None);
    let value = request(
        &mut pipeline,
        &batch_request(&json!(["ordinary text"]), "batch-duplicate"),
    )
    .unwrap_or_else(|| panic!("missing sequential response"));
    assert_eq!(redacted_texts(&value), ["ordinary text"]);
}

#[test]
fn batch_resource_limit_rejects_513strings_before_detection() {
    let mut pipeline = pipeline();
    let texts: Vec<String> = (0..513).map(|index| format!("string {index}")).collect();
    let value = request(&mut pipeline, &batch_request(&json!(texts), "batch-limit"))
        .unwrap_or_else(|| panic!("missing limit response"));
    assert!(invalid_inputs(&value), "{value}");
}
