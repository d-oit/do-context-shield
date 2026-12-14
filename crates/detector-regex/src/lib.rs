//! Regex-based detector plugin.

mod patterns;

use do_context_shield_plugin_api::{Detector, DetectorError, Entity, resolve_overlaps};
use patterns::compiled;

/// Regex detector for common sensitive values.
#[derive(Default)]
pub struct RegexDetector;

impl Detector for RegexDetector {
    fn detect(&self, input: &str) -> Result<Vec<Entity>, DetectorError> {
        let mut entities = Vec::new();
        for spec in compiled()? {
            for found in spec.regex.find_iter(input) {
                entities.push(Entity {
                    kind: spec.kind.clone(),
                    start: found.start(),
                    end: found.end(),
                    value: found.as_str().to_owned(),
                    confidence: spec.confidence,
                });
            }
        }

        // A long digit run is only a card candidate until its checksum
        // passes, a 9-digit run is only a routing candidate until the ABA
        // checksum passes, a dotted quad only after every octet fits a byte,
        // an IBAN-shaped string only after the ISO 13616 mod-97 check, a
        // separated digit run only when it has a phone-number shape, and a
        // passport-shaped code only next to a passport label; the loose
        // matchers cannot express any of these.
        entities.retain(|entity| {
            (entity.kind != "credit_card" || card_valid(&entity.value))
                && (entity.kind != "us_bank_routing" || aba_valid(&entity.value))
                && (entity.kind != "ipv4" || ipv4_valid(&entity.value))
                && (entity.kind != "iban" || iban_valid(&entity.value))
                && (entity.kind != "phone" || phone_valid(&entity.value))
                && (entity.kind != "passport"
                    || labelled(input, entity.start, entity.end, &PASSPORT_LABELS))
                && (entity.kind != "date_of_birth"
                    || labelled(input, entity.start, entity.end, &BIRTH_LABELS))
        });

        // Longest-span-wins via the shared rule: equal-length ties keep the
        // SPECS order the entities were pushed in.
        Ok(resolve_overlaps(entities))
    }
}

/// Whether `value` is a plausible payment-card number.
///
/// Luhn passes for any single repeated digit (all zeros included), so the
/// placeholder and padding runs that appear in identifiers and IBAN digit
/// groups would otherwise be reported as cards. A card needs a Luhn-valid
/// digit run that contains at least two distinct digits.
fn card_valid(value: &str) -> bool {
    if !luhn_valid(value) {
        return false;
    }
    let mut digits = value.bytes().filter(u8::is_ascii_digit);
    let Some(first) = digits.next() else {
        return false;
    };
    digits.any(|digit| digit != first)
}

/// Whether `value` is a digit run (spaces and hyphens ignored) with a valid
/// Luhn checksum.
///
/// Returns `false` for any other character, so only card-shaped values reach
/// the checksum.
fn luhn_valid(value: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for byte in value.bytes().rev() {
        if byte == b' ' || byte == b'-' {
            continue;
        }
        if !byte.is_ascii_digit() {
            return false;
        }
        let mut digit = u32::from(byte - b'0');
        if double {
            digit *= 2;
            if digit > 9 {
                digit -= 9;
            }
        }
        sum += digit;
        double = !double;
    }
    sum % 10 == 0
}

/// Whether `value` is a 9-digit run with a valid ABA routing checksum
/// (weights `3, 7, 1, 3, 7, 1, 3, 7, 1`).
///
/// Unlike [`luhn_valid`], the source pattern admits no separators, so the
/// length check is exact and any other character rejects the value.
fn aba_valid(value: &str) -> bool {
    const WEIGHTS: [u32; 9] = [3, 7, 1, 3, 7, 1, 3, 7, 1];
    let bytes = value.as_bytes();
    if bytes.len() != WEIGHTS.len() || !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let sum = bytes
        .iter()
        .zip(WEIGHTS)
        .map(|(&byte, weight)| u32::from(byte - b'0') * weight)
        .sum::<u32>();
    sum % 10 == 0
}

/// Bytes of input examined on each side of a candidate for a context label.
const CONTEXT_WINDOW: usize = 48;

/// Labels that make a passport-shaped code a passport number.
const PASSPORT_LABELS: [&str; 5] = [
    "passport",
    "pass no",
    "reisepass",
    "reisedokument",
    "travel document",
];

/// Labels that make a date a date of birth.
///
/// `MM/DD/YYYY` is every date, not only a birth date, so the label is what
/// separates a birthday from a release date, an invoice date, or a log entry.
const BIRTH_LABELS: [&str; 7] = [
    "dob",
    "date of birth",
    "birth date",
    "birthdate",
    "born",
    "geburtsdatum",
    "geboren",
];

/// Whether any of `labels` appears in the [`CONTEXT_WINDOW`] bytes around the
/// candidate `input[start..end]`.
///
/// A labelled value has a property its bare shape lacks: a passport code needs
/// a passport label, and a date needs a birth label. Without the label the
/// value stays unreported. The window works on bytes, so a multi-byte character
/// next to the span cannot cause a slice panic.
fn labelled(input: &str, start: usize, end: usize, labels: &[&str]) -> bool {
    let bytes = input.as_bytes();
    let from = start.saturating_sub(CONTEXT_WINDOW);
    let to = end.saturating_add(CONTEXT_WINDOW).min(bytes.len());
    let Some(window) = bytes.get(from..to) else {
        return false;
    };
    labels
        .iter()
        .any(|label| contains_ignore_ascii_case(window, label.as_bytes()))
}

/// Whether `haystack` contains `needle`, ignoring ASCII case.
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

/// Whether `value` has a phone-number shape.
///
/// The source pattern also covers tax identifiers, order references, and the
/// digit groups of an invalid IBAN, so a candidate is accepted only when it
/// carries a phone-number form: 9 to 15 digits (the E.164 maximum) plus either
/// a leading `+` country code or a separator between digit groups. A bare
/// digit run is an identifier, not a phone number: the same digits without a
/// separator are indistinguishable from an account or document number.
fn phone_valid(value: &str) -> bool {
    let digits = value.bytes().filter(u8::is_ascii_digit).count();
    if !(9..=15).contains(&digits) {
        return false;
    }
    value.starts_with('+')
        || value
            .bytes()
            .any(|byte| byte == b' ' || byte == b'-' || byte == b'.')
}

/// Whether `value` is four dot-separated decimal octets, each in `0..=255`.
///
/// The source pattern bounds each group only to 1-3 digits, so a quad such as
/// `999.999.999.999` is a candidate until this check rejects it.
fn ipv4_valid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u8>().is_ok()
        })
}

/// Whether `value` is a checksum-valid IBAN (ISO 13616).
///
/// The checksum rearranges the string, moves the first four characters to the
/// end, expands each letter to its two-digit value (`A` = 10 … `Z` = 35), and
/// requires the resulting decimal number to be congruent to 1 modulo 97. The
/// remainder is computed digit by digit so the value never needs big-integer
/// arithmetic.
fn iban_valid(value: &str) -> bool {
    let compact: Vec<u8> = value.bytes().filter(|byte| *byte != b' ').collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let mut remainder = 0u32;
    for &byte in compact[4..].iter().chain(&compact[..4]) {
        match byte {
            b'0'..=b'9' => remainder = (remainder * 10 + u32::from(byte - b'0')) % 97,
            b'A'..=b'Z' => {
                let expanded = u32::from(byte - b'A') + 10;
                remainder = (remainder * 100 + expanded) % 97;
            }
            _ => return false,
        }
    }
    remainder == 1
}

#[cfg(test)]
mod tests;
