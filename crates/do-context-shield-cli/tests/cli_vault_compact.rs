//! Black-box tests for the opt-in compact token format: `--vault-compact`,
//! the `vault_compact` configuration key, `DO_CONTEXT_SHIELD_VAULT_COMPACT`,
//! and the precedence between them.
//!
//! Every test spawns the compiled binary; no library function is called
//! directly. Compact tokens are `__DO_PRIVATE_<16 hex>__` (31 characters) and
//! carry the same 64-bit entropy as the legacy kind-tagged format, so the
//! assertions check the shape instead of a particular random suffix.

mod common;

use common::{cmd, temp_dir};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Vault file inside `dir`, shared by the processes of one test.
fn vault_path(dir: &Path) -> PathBuf {
    dir.join("vault.json")
}

/// Captured stdout as text.
fn stdout_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

/// `sanitize --session <session>` plus `args`, `input` on stdin.
fn sanitize(dir: &Path, session: &str, args: &[&str], input: &str) -> String {
    let assert = cmd(dir)
        .args(["sanitize", "--session", session])
        .args(args)
        .write_stdin(input)
        .assert()
        .success();
    stdout_of(&assert)
}

/// `restore --session <session>` plus `args`, `input` on stdin.
fn restore(dir: &Path, session: &str, args: &[&str], input: &str) -> String {
    let assert = cmd(dir)
        .args(["restore", "--session", session])
        .args(args)
        .write_stdin(input)
        .assert()
        .success();
    stdout_of(&assert)
}

/// Assert `text` is exactly one compact placeholder: `__DO_PRIVATE_<16 hex>__`.
fn assert_compact_token(text: &str) -> String {
    let Some(inner) = text
        .strip_prefix("__DO_PRIVATE_")
        .and_then(|rest| rest.strip_suffix("__"))
    else {
        panic!("`{text}` is not a placeholder token");
    };
    assert_eq!(inner.len(), 16, "unexpected compact token `{text}`");
    assert!(
        inner.chars().all(|chr| chr.is_ascii_hexdigit()),
        "unexpected compact token `{text}`"
    );
    assert_eq!(text.len(), 31, "compact tokens are 31 characters");
    text.to_owned()
}

/// The `sanitize` output for one email, with the compact flag only.
fn compact_sanitized(dir: &Path) -> String {
    sanitize(
        dir,
        "compact",
        &["--vault-file", &vault_path(dir).to_string_lossy()],
        "contact alice@example.com",
    )
}

#[test]
fn compact_flag_mints_a_compact_token_that_restores() {
    let dir = temp_dir();
    let vault = vault_path(dir.path());
    let vault_arg = vault.to_string_lossy().into_owned();
    let sanitized = sanitize(
        dir.path(),
        "compact",
        &["--vault-compact", "--vault-file", &vault_arg],
        "contact alice@example.com",
    );
    let token = assert_compact_token(sanitized.strip_prefix("contact ").unwrap_or(&sanitized));
    assert!(!sanitized.contains("alice@example.com"), "{sanitized}");
    // A second, separate process resolves the compact token from the file.
    let restored = restore(dir.path(), "compact", &["--vault-file", &vault_arg], &token);
    assert_eq!(restored, "alice@example.com");
}

#[test]
fn compact_flag_applies_to_the_memory_vault() {
    let dir = temp_dir();
    let sanitized = sanitize(
        dir.path(),
        "compact",
        &["--vault-compact"],
        "mail alice@example.com",
    );
    let token = assert_compact_token(sanitized.strip_prefix("mail ").unwrap_or(&sanitized));
    assert_eq!(token.len(), 31);
}

#[test]
fn without_the_flag_the_legacy_format_is_kept() {
    let dir = temp_dir();
    let sanitized = compact_sanitized(dir.path());
    common::assert_contains_placeholder(&sanitized, "EMAIL", 1);
    assert!(!sanitized.contains("__DO_PRIVATE_0123"), "{sanitized}");
}

#[test]
fn config_file_enables_compact_tokens() {
    let dir = temp_dir();
    common::write_config(
        &dir.path().join("do-context-shield.toml"),
        "[vault]\nvault_compact = true\n",
    );
    let sanitized = compact_sanitized(dir.path());
    let token = assert_compact_token(sanitized.strip_prefix("contact ").unwrap_or(&sanitized));
    assert_eq!(token.len(), 31);
}

#[test]
fn no_vault_compact_overrides_the_config_file() {
    let dir = temp_dir();
    common::write_config(
        &dir.path().join("do-context-shield.toml"),
        "[vault]\nvault_compact = true\n",
    );
    let sanitized = sanitize(
        dir.path(),
        "compact",
        &[
            "--no-vault-compact",
            "--vault-file",
            &vault_path(dir.path()).to_string_lossy(),
        ],
        "contact alice@example.com",
    );
    common::assert_contains_placeholder(&sanitized, "EMAIL", 1);
}

#[test]
fn environment_enables_compact_tokens() {
    let dir = temp_dir();
    let assert = cmd(dir.path())
        .env("DO_CONTEXT_SHIELD_VAULT_COMPACT", "1")
        .args(["sanitize", "--session", "compact"])
        .write_stdin("contact alice@example.com")
        .assert()
        .success();
    let sanitized = stdout_of(&assert);
    assert_compact_token(sanitized.strip_prefix("contact ").unwrap_or(&sanitized));
}

#[test]
fn command_line_wins_over_the_environment() {
    let dir = temp_dir();
    let assert = cmd(dir.path())
        .env("DO_CONTEXT_SHIELD_VAULT_COMPACT", "true")
        .args(["sanitize", "--session", "compact", "--no-vault-compact"])
        .write_stdin("contact alice@example.com")
        .assert()
        .success();
    common::assert_contains_placeholder(&stdout_of(&assert), "EMAIL", 1);
}

#[test]
fn invalid_environment_value_is_rejected() {
    let dir = temp_dir();
    let assert = cmd(dir.path())
        .env("DO_CONTEXT_SHIELD_VAULT_COMPACT", "sometimes")
        .args(["sanitize", "--session", "compact"])
        .write_stdin("contact alice@example.com")
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    assert!(
        stderr.contains("DO_CONTEXT_SHIELD_VAULT_COMPACT"),
        "{stderr}"
    );
}

/// The `config` report for one invocation, parsed as JSON.
fn explain(dir: &Path, args: &[&str]) -> Value {
    let assert = cmd(dir).arg("config").args(args).assert().success();
    match serde_json::from_slice(&assert.get_output().stdout) {
        Ok(value) => value,
        Err(error) => panic!("config output is not JSON: {error}"),
    }
}

#[test]
fn config_report_names_the_compact_layer() {
    let dir = temp_dir();
    let default = explain(dir.path(), &[]);
    assert_eq!(default["vault_compact"]["value"], false);
    assert_eq!(default["vault_compact"]["source"], "default");

    let cli = explain(dir.path(), &["--vault-compact"]);
    assert_eq!(cli["vault_compact"]["value"], true);
    assert_eq!(cli["vault_compact"]["source"], "cli");

    let disabled = explain(dir.path(), &["--vault-compact", "--no-vault-compact"]);
    assert_eq!(disabled["vault_compact"]["value"], false);
    assert_eq!(disabled["vault_compact"]["source"], "cli");

    common::write_config(
        &dir.path().join("do-context-shield.toml"),
        "[vault]\nvault_compact = true\n",
    );
    let file = explain(dir.path(), &[]);
    assert_eq!(file["vault_compact"]["value"], true);
    assert_eq!(file["vault_compact"]["source"], "file");

    let assert = cmd(dir.path())
        .env("DO_CONTEXT_SHIELD_VAULT_COMPACT", "false")
        .arg("config")
        .assert()
        .success();
    let environment: Value = serde_json::from_slice(&assert.get_output().stdout)
        .unwrap_or_else(|error| panic!("config output is not JSON: {error}"));
    assert_eq!(environment["vault_compact"]["value"], false);
    assert_eq!(environment["vault_compact"]["source"], "environment");
}
