use super::*;
use do_context_shield_plugin_api::is_secret_kind;

/// Runs the detector and returns its single entity; any other count fails.
fn detect_one(input: &str) -> Entity {
    let entities = match RegexDetector.detect(input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    match entities.as_slice() {
        [entity] => entity.clone(),
        other => panic!("expected exactly one detector entity, got {}", other.len()),
    }
}

// Synthetic fixtures are built programmatically so no credential literal is committed.

#[test]
fn detects_anthropic_key_as_its_own_kind() {
    let key = format!("sk-ant-api03-{}", "0123456789abcdefABCDEFghij".repeat(4));
    let entity = detect_one(&format!("Use {key}."));
    assert_eq!(entity.kind, "anthropic_key");
    assert!(
        entity.value == key,
        "detector should capture the full Anthropic key span without its trailing period"
    );
    assert!(is_secret_kind(&entity.kind));
}

#[test]
fn anthropic_key_below_floor_falls_back_to_api_key() {
    let short = "sk-ant-api03-0123456789abcdefABCDEF".to_owned();
    assert_eq!(detect_one(&short).kind, "api_key");
}

#[test]
fn detects_openai_project_and_service_account_keys() {
    let tail = "0123456789abcdefABCDEFghijKLMNOP".repeat(2);
    for prefix in ["sk-proj-", "sk-svcacct-"] {
        let key = format!("{prefix}{tail}");
        let entity = detect_one(&key);
        assert_eq!(entity.kind, "openai_project_key");
        assert!(
            entity.value == key,
            "detector should capture the full OpenAI key span"
        );
    }
}

#[test]
fn detects_azure_storage_connection_string_including_padding() {
    // 64-character base64 key ending in `==` padding: the padding is part of the secret.
    let account_key = format!("{}ab==", "ab12".repeat(15));
    let connection = format!(
        "DefaultEndpointsProtocol=https;AccountName=devstoreacct1;AccountKey={account_key};EndpointSuffix=core.windows.net"
    );
    let entity = detect_one(&format!("conn={connection} end"));
    assert_eq!(entity.kind, "azure_storage_credential");
    assert!(
        entity.value == connection,
        "detector should capture the full Azure connection-string span"
    );
    assert!(is_secret_kind(&entity.kind));
}

#[test]
fn detects_supabase_secret_key() {
    let key = format!("sb_secret_{}", "0123456789abcdefABCDEFghij".repeat(2));
    let entity = detect_one(&format!("SUPABASE_SECRET_KEY={key}"));
    assert_eq!(entity.kind, "supabase_key");
    assert!(
        entity.value == key,
        "detector should capture the full Supabase secret-key span"
    );
    assert!(is_secret_kind(&entity.kind));
}

#[test]
fn supabase_publishable_key_is_not_flagged() {
    let key = format!("sb_publishable_{}", "0123456789abcdefABCDEFghij".repeat(2));
    let entities = match RegexDetector.detect(&format!("NEXT_PUBLIC_KEY={key}")) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(
        entities.iter().all(|entity| entity.kind != "supabase_key"),
        "publishable keys are public identifiers, not secrets: {entities:?}"
    );
}

#[test]
fn detects_linear_api_key() {
    let key = format!("lin_api_{}", "0123456789abcdefABCDEFghijKLMN".repeat(2));
    let entity = detect_one(&format!("linear key: {key}"));
    assert_eq!(entity.kind, "linear_token");
    assert!(
        entity.value == key,
        "detector should capture the full Linear key span"
    );
    assert!(is_secret_kind(&entity.kind));
}

#[test]
fn linear_key_too_short_is_not_flagged() {
    let key = format!("lin_api_{}", "0123456789abcdefABCDEFghij");
    let entities = match RegexDetector.detect(&key) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(
        entities.iter().all(|entity| entity.kind != "linear_token"),
        "a below-floor Linear-shaped run must not be reported: {entities:?}"
    );
}

#[test]
fn detects_tailscale_key() {
    let key = format!(
        "tskey-auth-k1234567890abcdef-{}",
        "0123456789abcdef".repeat(3)
    );
    let entity = detect_one(&format!("authkey {key} done"));
    assert_eq!(entity.kind, "tailscale_key");
    assert!(
        entity.value == key,
        "detector should capture the full Tailscale key span"
    );
    assert!(is_secret_kind(&entity.kind));
}

#[test]
fn detects_clickhouse_connection_string() {
    let uri = "clickhouse://default:secretword@db.example.com:9000/mydb";
    let entity = detect_one(&format!("url is {uri} here"));
    assert_eq!(entity.kind, "db_credential");
    assert!(
        entity.value == uri,
        "detector should capture the full ClickHouse connection-string span"
    );
    assert!(is_secret_kind(&entity.kind));
}
