#![no_main]

use do_context_shield_core::canary::MIN_KEY_BYTES;
use do_context_shield_core::canary_v2::Segment;
use do_context_shield_core::canary_v2::verify_canary_v2;
use do_context_shield_core::canary_v2_bound::verify_segments_v2_bound;
use do_context_shield_plugin_api::ScopeId;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < MIN_KEY_BYTES + 1 {
        return;
    }

    // Use the first MIN_KEY_BYTES as the key, rest as fuzz input.
    let (key_bytes, rest) = data.split_at(MIN_KEY_BYTES);
    let key: &[u8] = key_bytes;

    // Use one byte to select the scope and request id.
    if rest.is_empty() {
        return;
    }
    let (selector, text_bytes) = rest.split_at(1);
    let scope_name = match selector[0] & 0b11 {
        0 => "fuzz-scope-a",
        1 => "fuzz-scope-b",
        2 => "fuzz-scope-c",
        _ => "fuzz-scope-d",
    };
    let request_id = match (selector[0] >> 2) & 0b11 {
        0 => "fuzz-req-1",
        1 => "fuzz-req-2",
        2 => "fuzz-req-3",
        _ => "fuzz-req-4",
    };

    let lossy_text;
    let text: &str = match std::str::from_utf8(text_bytes) {
        Ok(valid) => valid,
        Err(_) => {
            lossy_text = String::from_utf8_lossy(text_bytes);
            &lossy_text
        }
    };

    let scope = ScopeId(scope_name.to_owned());

    // Scan-based verification must never panic and must always terminate.
    // The result is either Ok(SegmentedVerification) or Err(CanaryError).
    let _ = verify_canary_v2(key, &scope, request_id, text);

    // Partition-based verification: split the text into chunks and verify.
    // This exercises the content-bound path with adversarial segment data.
    let chunk_size = 64;
    let mut owned: Vec<String> = Vec::new();
    let mut index = 0usize;
    let mut offset = 0usize;
    while offset < text.len() && index < 512 {
        let end = (offset + chunk_size).min(text.len());
        // Ensure we split on a char boundary.
        let mut boundary = end;
        while boundary > offset && !text.is_char_boundary(boundary) {
            boundary -= 1;
        }
        if boundary == offset {
            break;
        }
        owned.push(text[offset..boundary].to_owned());
        offset = boundary;
        index += 1;
    }

    if !owned.is_empty() {
        let segments: Vec<Segment<'_>> = owned
            .iter()
            .enumerate()
            .map(|(i, content)| Segment { index: i, content })
            .collect();
        let _ = verify_segments_v2_bound(key, &scope, request_id, &segments);
    }
});
