//! The `context.verify` tool: output-side verification that fails closed.

use super::*;

#[test]
fn verify_is_hidden_from_the_model_facing_default() {
    let mut pipeline = pipeline();
    let response = request_with(
        &mut pipeline,
        ToolSet::model_facing(),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"context.verify","arguments":{"text":"plain text"}}}"#,
    );
    let Some(value) = response else {
        panic!("expected a response");
    };
    assert_eq!(
        value.pointer("/error/code").and_then(Value::as_i64),
        Some(-32601),
        "the default surface must reject context.verify: {value}"
    );
    let message = value
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    assert!(
        message.contains("`--tools verify`"),
        "the error must point at the opt-in flag: {message}"
    );
}

#[test]
fn verify_reports_clean_output_without_values() {
    let mut pipeline = pipeline();
    let response = request(
        &mut pipeline,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"context.verify","arguments":{"text":"nothing unusual in this reply"}}}"#,
    );
    let text = content_text(response);
    let report: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => panic!("expected a JSON report: {error} in {text}"),
    };
    let entities = report
        .pointer("/entities")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing entities in {report}"));
    assert!(entities.is_empty(), "{report}");
    assert_eq!(
        report.pointer("/secrets_present").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        report.pointer("/fail_on").and_then(Value::as_str),
        Some("secrets")
    );
    assert_eq!(
        report.pointer("/failed").and_then(Value::as_bool),
        Some(false)
    );
}

#[test]
fn verify_fails_closed_on_secret_findings() {
    let mut pipeline = pipeline();
    // Synthetic fixture, allowed literal shape (judge-heuristics precedent).
    let key = format!("sk-test-{}", "0123456789abcdef");
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"context.verify","arguments":{{"text":"here is the key {key} inline"}}}}}}"#
    );
    let response = request(&mut pipeline, &body);
    let Some(value) = response else {
        panic!("expected a response");
    };
    assert_eq!(
        value.pointer("/result/isError").and_then(Value::as_bool),
        Some(true),
        "a secret finding must fail closed: {value}"
    );
    let message = value
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    assert!(
        message.contains("secrets_present=true") && message.contains("fail_on: secrets"),
        "the failure must name the gate: {message}"
    );
    assert!(
        !message.contains(&key),
        "the failure must not echo the value"
    );
}

#[test]
fn verify_fail_on_any_gates_personal_findings() {
    let mut pipeline = pipeline();
    let response = request(
        &mut pipeline,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"context.verify","arguments":{"text":"contact alice@example.com","fail_on":"any"}}}"#,
    );
    let Some(value) = response else {
        panic!("expected a response");
    };
    assert_eq!(
        value.pointer("/result/isError").and_then(Value::as_bool),
        Some(true),
        "fail_on any must gate an email finding: {value}"
    );
    // The same finding passes under the secrets default: an email is not a
    // credential category.
    let response = request(
        &mut pipeline,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"context.verify","arguments":{"text":"contact alice@example.com"}}}"#,
    );
    let text = content_text(response);
    let report: Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => panic!("expected a JSON report: {error} in {text}"),
    };
    assert_eq!(
        report.pointer("/failed").and_then(Value::as_bool),
        Some(false)
    );
}

#[test]
fn verify_rejects_unknown_fail_on() {
    let mut pipeline = pipeline();
    let response = request(
        &mut pipeline,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"context.verify","arguments":{"text":"plain","fail_on":"sometimes"}}}"#,
    );
    let Some(value) = response else {
        panic!("expected a response");
    };
    assert_eq!(
        value.pointer("/result/isError").and_then(Value::as_bool),
        Some(true),
        "an unknown fail_on must be a tool error: {value}"
    );
}
