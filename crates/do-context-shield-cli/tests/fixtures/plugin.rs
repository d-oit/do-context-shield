use std::io::BufRead;

fn main() {
    // Test-only protocol parser: literals are supplied by the enclosing native test.
    let mut argv = std::env::args(); // nosemgrep: rust.lang.security.args.args
    argv.next();
    let Some(mode) = argv.next() else {
        std::process::exit(4);
    };
    let mut request = String::new();
    if std::io::stdin().lock().read_line(&mut request).is_err() {
        std::process::exit(4);
    }
    let response = match mode.as_str() {
        value if value == "detect-two" => {
            r#"{"entities":[{"kind":"phone","start":6,"end":17},{"kind":"email","start":0,"end":5}]}"#
        }
        value if value == "detect-clean" => r#"{"entities":[],"text":""}"#,
        value if value == "detect-zero" => r#"{"entities":[]}"#,
        value if value == "detect-argv" => {
            let args: Vec<_> = argv.collect();
            let expected = std::env::var("EXPECTED_PROCESS_LITERAL_ARG").unwrap_or_default();
            if args.len() != 4
                || args[0] != "with spaces"
                || args[1] != "λ"
                || args[2] != ""
                || args[3] != expected
            {
                std::process::exit(4);
            }
            r#"{"entities":[{"kind":"email","start":0,"end":17,"confidence":0.99}]}"#
        }
        value if value == "plan-two" => {
            r#"{"plan":[{"index":0,"action":"pseudonymize"},{"index":1,"action":"redact"}]}"#
        }
        value
            if value == "plan-context"
                && (request.contains(r#""recipient":"local""#)
                    || request.contains(r#""purpose":"legal-hold""#)
                    || request.contains(r#""jurisdiction":"DE""#)) =>
        {
            r#"{"plan":[{"index":0,"action":"keep"}]}"#
        }
        value if value == "plan-context" => {
            r#"{"plan":[{"index":0,"action":"redact"}]}"#
        }
        value if value == "transform-wrapped" => {
            r#"{"text":"<<__DO_PRIVATE_EMAIL_1__>>","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}]}"#
        }
        value if value == "transform-leak" => {
            r#"{"text":"alice@example.com __DO_PRIVATE_EMAIL_1__","mappings":[{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}]}"#
        }
        value if value == "vault-ok" && request.contains("vault_get_or_insert") => {
            r#"{"token":"__DO_PRIVATE_EMAIL_1__"}"#
        }
        value if value == "vault-ok" && request.contains("vault_delete_scope") => {
            r#"{"deleted":true}"#
        }
        value
            if value == "vault-ok"
                && request.contains(r#""scope":"s1""#)
                && request.contains(r#""token":"__DO_PRIVATE_EMAIL_1__""#) =>
        {
            r#"{"mapping":{"kind":"email","original":"alice@example.com","token":"__DO_PRIVATE_EMAIL_1__"}}"#
        }
        value if value == "vault-ok" => r#"{"mapping":null}"#,
        value if value == "junk" => "not json",
        _ => std::process::exit(4),
    };
    println!("{response}");
}
