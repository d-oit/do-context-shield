//! Session scope and vault selection shared by sanitize, restore, and forget.

use super::VaultSelection;
use clap::Args;
use std::path::PathBuf;

/// Session scope and vault selection shared by sanitize, restore, and forget.
#[derive(Args)]
pub(crate) struct VaultArgs {
    /// Session scope for the vault mappings.
    ///
    /// Required on every command: an implicit default scope would let
    /// concurrent tasks resolve each other's placeholders, which explicit
    /// session scoping exists to prevent.
    #[arg(long)]
    pub(crate) session: String,
    /// Optional local file for persistence across separate CLI processes (JSON vault).
    #[arg(long)]
    pub(crate) vault_file: Option<PathBuf>,
    /// Optional 64-hex-character key file that encrypts the JSON vault at rest
    /// (requires `--vault-file`; on Unix the key file must be owner-only).
    #[arg(long)]
    pub(crate) vault_key_file: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) store: VaultSelection,
}
