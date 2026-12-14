mod credentials;
mod german_secrets;
mod modern_credentials;

use super::*;

#[test]
fn detects_email_and_key() {
    let detector = RegexDetector;
    // Synthetic fixture built programmatically so no secret-like literal is committed.
    let api_key = format!("sk-test-{}", "0123456789abcdef");
    let input = format!("alice@example.com {api_key}");
    let entities = match detector.detect(&input) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 2);
    assert_eq!(entities[0].kind, "email");
    assert_eq!(entities[1].kind, "api_key");
}

#[test]
fn api_key_is_not_double_counted_as_phone() {
    let detector = RegexDetector;
    let api_key = format!("sk-test-{}", "0123456789abcdef");
    let entities = match detector.detect(&api_key) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    // Longest-span-wins: the api_key match suppresses any phone overlap.
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "api_key");
}

#[test]
fn repeated_detection_reuses_compiled_patterns() {
    let detector = RegexDetector;
    for _ in 0..3 {
        match detector.detect("call +1 555 010 1234 today") {
            Ok(_) => {}
            Err(error) => panic!("unexpected error: {error}"),
        }
    }
}

#[test]
fn detects_credit_card_with_luhn() {
    let detector = RegexDetector;
    let entities = match detector.detect("card 4111 1111 1111 1111 on file") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "credit_card");
    assert_eq!(entities[0].value, "4111 1111 1111 1111");
}

#[test]
fn rejects_repeated_digit_card_runs() {
    let detector = RegexDetector;
    // Luhn passes for a repeated digit; padding runs in identifiers are not
    // card numbers, so a placeholder run reports nothing.
    let entities = match detector.detect("ref 0000 0000 0000 0000 on file") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(entities.is_empty(), "{entities:?}");
    assert!(card_valid("4111 1111 1111 1111"), "issued test number");
    assert!(!card_valid("0000 0000 0000 0000"), "single repeated digit");
}

#[test]
fn rejects_invalid_luhn() {
    let detector = RegexDetector;
    let entities = match detector.detect("4111 1111 1111 1112") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(
        !entities.iter().any(|entity| entity.kind == "credit_card"),
        "{entities:?}"
    );
}

#[test]
fn detects_phone_shapes() {
    let detector = RegexDetector;
    for input in [
        "call +14155550123 today",
        "call (415) 555-0123 today",
        "call 415-555-0123 today",
        "Rufnummer: 000-00000000.",
    ] {
        let entities = match detector.detect(input) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert_eq!(entities.len(), 1, "{input}: {entities:?}");
        assert_eq!(entities[0].kind, "phone", "{input}: {entities:?}");
    }
}

#[test]
fn rejects_bare_digit_runs_as_phones() {
    let detector = RegexDetector;
    // A tax identifier, an invalid routing number, and a long reference have
    // no phone-number shape (no `+` prefix and no separator), so they are not
    // reported; the same digits with separators stay reportable.
    for input in [
        "Steuer-ID (synthetic): 00000000000",
        "routing 021000022 on file",
        "reference 20261214000123456789 on file",
    ] {
        let entities = match detector.detect(input) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(
            !entities.iter().any(|entity| entity.kind == "phone"),
            "{input}: {entities:?}"
        );
    }
}

#[test]
fn phone_gate_rejects_identifier_shapes() {
    assert!(phone_valid("+14155550123"), "E.164 with prefix");
    assert!(phone_valid("415-555-0123"), "grouped digits");
    assert!(phone_valid("000-00000000"), "German-style groups");
    assert!(!phone_valid("00000000000"), "bare digit run");
    assert!(!phone_valid("1234567890123456"), "16 digits exceed E.164");
    assert!(!phone_valid("+1415555"), "fewer than 9 digits");
}

#[test]
fn detects_ssn() {
    let detector = RegexDetector;
    let entities = match detector.detect("SSN is 123-45-6789") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "ssn");
}

#[test]
fn detects_ipv6() {
    let detector = RegexDetector;
    let entities = match detector.detect("host 2001:0db8:85a3::8a2e:0370:7334 up") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "ipv6");
    assert_eq!(entities[0].value, "2001:0db8:85a3::8a2e:0370:7334");
}

#[test]
fn detects_ipv4() {
    let detector = RegexDetector;
    let entities = match detector.detect("host 192.168.1.1 up") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1, "{entities:?}");
    assert_eq!(entities[0].kind, "ipv4");
    assert_eq!(entities[0].value, "192.168.1.1");
    assert_eq!((entities[0].start, entities[0].end), (5, 16));
}

#[test]
fn detects_iban() {
    let detector = RegexDetector;
    let entities = match detector.detect("IBAN DE89 3704 0044 0532 0130 00 today") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    // The IBAN span is reported; its digit groups carry no phone-number shape,
    // so the looser `phone` matcher contributes nothing.
    assert_eq!(entities.len(), 1, "{entities:?}");
    assert_eq!(entities[0].kind, "iban");
    assert_eq!(entities[0].value, "DE89 3704 0044 0532 0130 00");
    assert_eq!((entities[0].start, entities[0].end), (5, 32));
}

#[test]
fn rejects_out_of_range_ipv4_octets() {
    let detector = RegexDetector;
    for input in ["host 999.999.999.999 up", "host 256.100.100.100 up"] {
        let entities = match detector.detect(input) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(
            !entities.iter().any(|entity| entity.kind == "ipv4"),
            "{input}: {entities:?}"
        );
    }
}

#[test]
fn accepts_boundary_ipv4_octets() {
    let detector = RegexDetector;
    for input in ["0.0.0.0", "255.255.255.255"] {
        let entities = match detector.detect(input) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert_eq!(entities.len(), 1, "{input}: {entities:?}");
        assert_eq!(entities[0].kind, "ipv4");
        assert_eq!(entities[0].value, input);
    }
}

#[test]
fn rejects_iban_with_a_bad_checksum() {
    let detector = RegexDetector;
    let entities = match detector.detect("IBAN DE89 3704 0044 0532 0130 01 today") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    // The invalid account number must not be reported as an IBAN, and its
    // digit groups must not fall back to the looser `phone` shape.
    assert!(entities.is_empty(), "{entities:?}");
}

#[test]
fn detects_aws_key() {
    let detector = RegexDetector;
    // Synthetic fixture built programmatically so no credential literal is committed.
    let aws_key = format!("AKIA{}", "0123456789ABCDEF");
    let entities = match detector.detect(&aws_key) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "aws_access_key");
}

#[test]
fn detects_jwt() {
    let detector = RegexDetector;
    // Synthetic fixture built programmatically so no token literal is committed.
    let jwt = format!(
        "eyJ{}.eyJ{}.{}",
        "hbGciOiJIUzI1NiJ9", "zdWIiOiIxIn0", "signature0123456789"
    );
    let entities = match detector.detect(&jwt) {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "jwt");
}

#[test]
fn credit_card_vs_phone_overlap() {
    let detector = RegexDetector;
    // A 16-digit card run exceeds the phone digit bound, so only the card
    // survives.
    let entities = match detector.detect("pay 4111 1111 1111 1111 now") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "credit_card");
}

#[test]
fn luhn_gate_rejects_invalid_card_numbers() {
    // The gate, not the pattern, is what makes "regex owns cards" true: the
    // digit run is accepted only when the checksum passes.
    assert!(luhn_valid("4111111111111111"), "valid Visa test number");
    assert!(luhn_valid("4111 1111 1111 1111"), "spaces are ignored");
    assert!(luhn_valid("4111-1111-1111-1111"), "hyphens are ignored");
    assert!(!luhn_valid("4111111111111112"), "wrong check digit");
    assert!(!luhn_valid("1234567890123456"), "digit run that fails Luhn");
    assert!(!luhn_valid("4111x11111111111"), "non-digit is not a card");
}

#[test]
fn aba_gate_rejects_invalid_routing_numbers() {
    assert!(aba_valid("111000025"), "ABA checksum passes");
    assert!(
        !aba_valid("123456789"),
        "digits whose weighted sum is not 0 mod 10"
    );
    assert!(!aba_valid("11100002"), "eight digits");
    assert!(!aba_valid("1110000255"), "ten digits");
    assert!(!aba_valid("11100A025"), "non-digit is not a routing number");
}

#[test]
fn detects_date_of_birth() {
    let detector = RegexDetector;
    let entities = match detector.detect("DOB 01/15/1990 recorded") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "date_of_birth");
    assert_eq!(entities[0].value, "01/15/1990");

    // Out-of-range months and out-of-window years are not dates.
    let invalid = match detector.detect("on 13/15/1990 and 01/15/1890") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(invalid.is_empty(), "{invalid:?}");
}

#[test]
fn rejects_unlabelled_dates_as_birth_dates() {
    let detector = RegexDetector;
    // Ordinary dates keep their meaning: a release date and a log timestamp
    // are not birth dates without a birth label.
    for input in [
        "Release 03/15/2024 shipped today.",
        "Logged 12/01/2025 in the audit trail.",
    ] {
        let entities = match detector.detect(input) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(
            !entities.iter().any(|entity| entity.kind == "date_of_birth"),
            "{input}: {entities:?}"
        );
    }
}

#[test]
fn detects_birth_dates_with_a_label_on_either_side() {
    let detector = RegexDetector;
    for input in [
        "DOB: 01/15/1990",
        "Geburtsdatum: 01/15/1990",
        "01/15/1990 (date of birth)",
    ] {
        let entities = match detector.detect(input) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert_eq!(entities.len(), 1, "{input}: {entities:?}");
        assert_eq!(entities[0].kind, "date_of_birth", "{input}: {entities:?}");
    }
}

#[test]
fn date_of_birth_and_ssn_coexist() {
    let detector = RegexDetector;
    let entities = match detector.detect("DOB 01/15/1990 SSN 123-45-6789") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 2);
    assert_eq!(entities[0].kind, "date_of_birth");
    assert_eq!(entities[1].kind, "ssn");
}

#[test]
fn detects_passport() {
    let detector = RegexDetector;
    let entities = match detector.detect("passport AB1234567 expires 2030") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "passport");
    assert_eq!(entities[0].value, "AB1234567");

    // A label on the other side of the code also admits it.
    let trailing = match detector.detect("AB1234567 (passport)") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(trailing.len(), 1, "{trailing:?}");
    assert_eq!(trailing[0].kind, "passport");

    // Passport numbers are uppercase-only.
    let lowercase = match detector.detect("passport ab1234567 expires") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(lowercase.is_empty(), "{lowercase:?}");
}

#[test]
fn rejects_unlabelled_passport_shaped_codes() {
    let detector = RegexDetector;
    // An order reference and a build tag share the passport shape but carry no
    // passport label, so neither is a passport number.
    for input in ["Order A1234567 shipped today.", "Build TS123456 merged"] {
        let entities = match detector.detect(input) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(
            !entities.iter().any(|entity| entity.kind == "passport"),
            "{input}: {entities:?}"
        );
    }
}

#[test]
fn passport_gate_needs_a_label_within_the_window() {
    let far_before = format!("passport{}AB1234567", " ".repeat(CONTEXT_WINDOW));
    assert!(!labelled(
        &far_before,
        far_before.len() - 9,
        far_before.len(),
        &PASSPORT_LABELS
    ));
    let near = "passport AB1234567";
    assert!(labelled(near, 9, near.len(), &PASSPORT_LABELS));
    assert!(labelled(
        "Reisedokument: AB1234567",
        14,
        23,
        &PASSPORT_LABELS
    ));
    assert!(!labelled("AB1234567", 0, 9, &PASSPORT_LABELS));
}

#[test]
fn detects_us_drivers_license() {
    let detector = RegexDetector;
    let entities = match detector.detect("license W1234-56789-01234 on file") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "us_drivers_license");
    assert_eq!(entities[0].value, "W1234-56789-01234");
}

#[test]
fn detects_us_bank_routing_with_aba_checksum() {
    let detector = RegexDetector;
    let entities = match detector.detect("routing 021000021 on file") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert_eq!(entities.len(), 1);
    assert_eq!(entities[0].kind, "us_bank_routing");
    assert_eq!(entities[0].value, "021000021");
}

#[test]
fn rejects_invalid_aba_checksum() {
    let detector = RegexDetector;
    let entities = match detector.detect("routing 021000022 on file") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(
        !entities
            .iter()
            .any(|entity| entity.kind == "us_bank_routing"),
        "{entities:?}"
    );
}
