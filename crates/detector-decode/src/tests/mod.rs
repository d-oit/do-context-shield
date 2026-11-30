use super::*;
use do_context_shield_detector_regex::RegexDetector;
use do_context_shield_plugin_api::is_secret_kind;

fn detector() -> DecodeDetector {
    DecodeDetector::new(Box::new(RegexDetector))
}

/// Minimal standard-alphabet Base64 encoder for synthetic test fixtures.
fn encode_base64(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(ALPHABET[(triple >> 18) as usize % 64] as char);
        out.push(ALPHABET[(triple >> 12) as usize % 64] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(triple >> 6) as usize % 64] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[triple as usize % 64] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in data {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn entities_of(input: &str) -> Vec<Entity> {
    match detector().detect(input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    }
}

#[test]
fn base64_encoded_email_maps_back_to_the_encoded_span() {
    let encoded = encode_base64(b"alice@example.com");
    let input = format!("blob {encoded} blob");
    let entities = entities_of(&input);
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "email");
    assert_eq!(entities[0].value, encoded);
    assert_eq!(entities[0].end - entities[0].start, encoded.len());
}

#[test]
fn base64_encoded_aws_key_keeps_its_secret_kind() {
    let key = format!("AKIA{}", "0123456789ABCDEF");
    let encoded = encode_base64(key.as_bytes());
    let entities = entities_of(&format!("inline {encoded} inline"));
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "aws_access_key");
    assert!(is_secret_kind(&entities[0].kind));
}

#[test]
fn hex_encoded_email_is_detected() {
    let encoded = encode_hex(b"bob@example.com");
    let entities = entities_of(&format!("x {encoded} x"));
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "email");
    assert_eq!(entities[0].value, encoded);
}

#[test]
fn percent_encoded_password_is_detected() {
    let raw = "password=hunter2secret";
    let mut encoded = String::new();
    for byte in raw.bytes() {
        use std::fmt::Write;
        let _ = write!(encoded, "%{byte:02X}");
    }
    let entities = entities_of(&encoded);
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "generic_secret");
}

#[test]
fn raw_detection_takes_precedence_over_encoded_candidate() {
    let raw = "alice@example.com";
    let encoded = encode_base64(b"nothing sensitive here");
    let input = format!("{raw} {encoded}");
    let entities = entities_of(&input);
    assert!(
        entities
            .iter()
            .all(|entity| entity.kind != "generic_secret")
    );
    assert!(
        entities
            .iter()
            .any(|entity| entity.kind == "email" && entity.value == raw)
    );
}

#[test]
fn benign_prose_and_short_runs_are_not_decoded_into_findings() {
    let input = "the internalization of the documentation follows the standard pattern";
    assert!(entities_of(input).is_empty());
    let short = encode_base64(b"plain note");
    assert!(entities_of(&format!("a {short} b")).is_empty());
}

#[test]
fn binary_decodes_never_reach_the_wrapped_detector() {
    // Bytes 0x00..=0x1f hex-encoded: decodes fine but is control garbage.
    let encoded = encode_hex(&(0..0x20u8).collect::<Vec<u8>>());
    assert!(entities_of(&format!("data {encoded} data")).is_empty());
}

#[test]
fn placeholder_tokens_are_never_decoded_candidates() {
    let placeholder = "__DO_PRIVATE_EMAIL_1_9F3A2C7B5D1E4F08__";
    let entities = entities_of(&format!("vault_key_file = {placeholder}"));
    assert!(
        entities.iter().all(|entity| entity.value != placeholder),
        "the placeholder span must never be reported: {entities:?}"
    );
}

#[test]
fn base64_decode_round_trips_the_standard_and_url_safe_alphabets() {
    let data = b"alice@example.com and 0123456789";
    let standard = encode_base64(data);
    let url_safe = standard.replace('+', "-").replace('/', "_");
    for run in [standard.as_bytes(), url_safe.as_bytes()] {
        let decoded = decode_base64(run).unwrap_or_default();
        assert_eq!(decoded, data.to_vec());
    }
}

#[test]
fn base64_rejects_invalid_shapes() {
    assert!(decode_base64(b"Q").is_none());
    let mid_padding: &[u8] = b"QUJD=REVG";
    assert!(decode_base64(mid_padding).is_none());
    let triple_padding: &[u8] = b"QUJDREVG===";
    assert!(decode_base64(triple_padding).is_none());
}

#[test]
fn nested_encoding_is_decoded_only_one_level() {
    // Base64 of the hex-encoded email: one decode level yields hex text, which
    // the regex detector does not report. The nested layer stays bounded.
    let encoded = encode_base64(encode_hex(b"carol@example.com").as_bytes());
    let entities = entities_of(&format!("nested {encoded} nested"));
    assert!(entities.iter().all(|entity| entity.value != encoded) || entities.is_empty());
}
