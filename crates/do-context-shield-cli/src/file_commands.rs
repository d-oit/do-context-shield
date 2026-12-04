//! CLI commands that create, migrate, or verify local files.

use crate::cli::{CreateKeyArgs, EncryptVaultArgs, VerifyAuditArgs};
use std::io::{self, IsTerminal, Write};

/// Create a random key file with restrictive platform permissions.
///
/// With `--passphrase`, the file holds public Argon2id parameters instead of
/// raw key material; the key is derived from the passphrase at every use.
///
/// # Errors
///
/// Returns an error if secure creation or stdout flushing fails, or for a
/// passphrase-mode failure (empty passphrase, mismatched confirmation, or a
/// missing `DO_CONTEXT_SHIELD_VAULT_PASSPHRASE` in a non-interactive shell).
pub(crate) fn create_key(args: &CreateKeyArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.passphrase {
        let passphrase = creation_passphrase()?;
        do_context_shield_vault_json::create_kdf_key_file(&args.output, &passphrase)?;
    } else {
        do_context_shield_vault_json::create_key_file(&args.output)?;
    }
    println!("Created key file with restrictive permissions.");
    io::stdout().flush()?;
    Ok(())
}

/// The passphrase for `create-key --passphrase`.
///
/// `DO_CONTEXT_SHIELD_VAULT_PASSPHRASE` wins when set (scriptable, testable);
/// otherwise an interactive terminal gets an echo-disabled double prompt. A
/// non-interactive shell without the variable fails closed with a fixed
/// message naming it.
///
/// # Errors
///
/// Returns an error when the variable is set but empty, prompts fail, the
/// two prompt entries differ, or no passphrase source is available.
fn creation_passphrase() -> Result<String, Box<dyn std::error::Error>> {
    if let Ok(value) = std::env::var(do_context_shield_vault_json::PASSPHRASE_ENV) {
        if !value.is_empty() {
            return Ok(value);
        }
        return Err(format!(
            "{} is set but empty; unset it to be prompted, or set the passphrase",
            do_context_shield_vault_json::PASSPHRASE_ENV
        )
        .into());
    }
    if !io::stdin().is_terminal() {
        return Err(format!(
            "no passphrase available: set {} or run `create-key --passphrase` in a terminal",
            do_context_shield_vault_json::PASSPHRASE_ENV
        )
        .into());
    }
    let first = rpassword::prompt_password("Enter vault passphrase: ")?;
    if first.is_empty() {
        return Err("the vault passphrase must not be empty".into());
    }
    let second = rpassword::prompt_password("Confirm vault passphrase: ")?;
    if first != second {
        return Err("the two passphrase entries do not match; nothing was written".into());
    }
    Ok(first)
}

/// Rewrite an existing plaintext JSON vault in the encrypted format.
///
/// Both paths come from the command line, not the configuration: a migration
/// rewrites the vault in place, so an ambient file must not trigger it.
///
/// # Errors
///
/// Returns an error if the key or vault cannot be read, validated, or rewritten.
pub(crate) fn encrypt_vault(args: &EncryptVaultArgs) -> Result<(), Box<dyn std::error::Error>> {
    let key = do_context_shield_vault_json::VaultKey::from_file(&args.vault_key_file)?;
    do_context_shield_vault_json::JsonVault::encrypt_in_place(&args.vault_file, key)?;
    Ok(())
}

/// Verify a local audit chain and report only safe metadata.
///
/// Exits 0 for a verified, empty, or recognized legacy v1 file (which is never
/// upgraded), and 1 on an integrity failure.
///
/// # Errors
///
/// Returns an error when the report cannot be serialized, stdout cannot be
/// flushed, or the audit file cannot be read.
pub(crate) fn verify_audit(args: &VerifyAuditArgs) -> Result<(), Box<dyn std::error::Error>> {
    let report = do_context_shield_audit_file::verify_file(&args.audit_file)?;
    if args.format == "json" {
        println!(
            "{}",
            serde_json::json!({
                "format": report.format(),
                "records": report.records(),
                "record_index": report.record_index(),
                "category": report.category(),
                "ok": report.is_ok(),
            })
        );
    } else {
        println!("{report}");
    }
    io::stdout().flush()?;
    if !report.is_ok() {
        std::process::exit(1);
    }
    Ok(())
}
