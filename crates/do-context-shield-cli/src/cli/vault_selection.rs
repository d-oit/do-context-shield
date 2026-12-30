//! Vault plugin selection shared by sanitize, restore, and mcp-stdio.

use clap::Args;

/// Vault plugin selection shared by sanitize, restore, and mcp-stdio.
#[derive(Args, Default, Clone)]
pub(crate) struct VaultSelection {
    /// Vault plugin: `memory`, `json` (with `--vault-file`), or `process` (local executable).
    #[arg(long, value_parser = ["memory", "json", "process"])]
    pub(crate) vault: Option<String>,
    /// Mint compact restoration tokens (`__DO_PRIVATE_<16_HEX>__`) instead of
    /// the legacy kind-tagged format. Both formats keep resolving.
    #[arg(long, action = clap::ArgAction::SetTrue, overrides_with = "no_vault_compact")]
    pub(crate) vault_compact: bool,
    /// Keep the legacy kind-tagged token format, overriding a config file or
    /// environment value that enables compact tokens.
    #[arg(long = "no-vault-compact", action = clap::ArgAction::SetTrue, overrides_with = "vault_compact")]
    pub(crate) no_vault_compact: bool,
}

impl VaultSelection {
    /// The token-format selection this command line carries, if any.
    ///
    /// `--vault-compact` and `--no-vault-compact` override each other, so the
    /// command line supplies at most one of the two.
    pub(crate) fn compact(&self) -> Option<bool> {
        if self.no_vault_compact {
            Some(false)
        } else if self.vault_compact {
            Some(true)
        } else {
            None
        }
    }
}
