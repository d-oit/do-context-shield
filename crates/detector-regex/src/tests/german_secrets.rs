use super::*;

#[test]
fn detects_german_secret_assignments() {
    let detector = RegexDetector;
    // German labels mark a secret assignment too. A compound such as
    // `Datenbankpasswort` has no word boundary before the label, so the German
    // alternatives match the label anywhere in a word.
    for input in [
        "Passwort=hunter2hunter2",
        "Kennwort: \"mein geheimes Kennwort\"",
        "Datenbankpasswort=abcd1234",
    ] {
        let entities = match detector.detect(input) {
            Ok(value) => value,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert_eq!(entities.len(), 1, "{input}: {entities:?}");
        assert_eq!(entities[0].kind, "generic_secret", "{input}: {entities:?}");
    }

    // A German label alone is a word, not a secret.
    let bare = match detector.detect("Passwort") {
        Ok(value) => value,
        Err(error) => panic!("unexpected error: {error}"),
    };
    assert!(bare.is_empty(), "{bare:?}");
}
