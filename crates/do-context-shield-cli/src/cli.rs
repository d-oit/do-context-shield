//! CLI argument definitions.

use clap::{Args, Parser, Subcommand};
use do_context_shield_core::EntitySummary;
use do_context_shield_mcp_server::ToolSet;
use do_context_shield_plugin_api::is_valid_jurisdiction;
use serde::Serialize;
use std::path::PathBuf;
mod path;
mod process;
mod vault_args;
pub(crate) use path::{PathInputArgs, PathOutputArgs};
pub(crate) use process::ProcessArgs;
pub(crate) use vault_args::VaultArgs;

#[derive(Parser)]
#[command(
    name = "do-context-shield",
    version,
    about = "Local privacy boundary for coding agents"
)]
pub(crate) struct Cli {
    /// Path to a configuration file. One-shot data commands fall back to
    /// `./do-context-shield.toml`, then
    /// `$HOME/.config/do-context-shield/config.toml`; `create-key` does not
    /// read configuration, and `mcp-stdio` reads a file only when this flag
    /// names one.
    #[arg(long, global = true)]
    pub(crate) config: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    #[command(
        about = "Sanitize sensitive text from stdin",
        long_about = "Sanitize sensitive text from stdin.\n\nAuto-discovers `./do-context-shield.toml` or `$HOME/.config/do-context-shield/config.toml` unless `--config` pins an explicit file. The working-directory file's `[context]` section is ignored unless it is pinned with `--config`, so a repository cannot weaken the default recipient or data category."
    )]
    Sanitize(SanitizeArgs),
    #[command(
        about = "Restore placeholders from stdin within an explicit session",
        long_about = "Restore placeholders from stdin within an explicit session.\n\nAuto-discovers `./do-context-shield.toml` or `$HOME/.config/do-context-shield/config.toml` unless `--config` pins an explicit file."
    )]
    Restore(RestoreArgs),
    #[command(
        about = "Inspect sensitive entities from stdin without exposing their values",
        long_about = "Inspect sensitive entities from stdin without exposing their values.\n\nAuto-discovers `./do-context-shield.toml` or `$HOME/.config/do-context-shield/config.toml` unless `--config` pins an explicit file."
    )]
    Inspect(InspectArgs),
    #[command(
        about = "Verify agent output from stdin and fail closed on secret findings",
        long_about = "Verify agent or model output from stdin without exposing values.\n\nA narrow sensitive-value check relevant to OWASP LLM05:2026 Improper Output Handling. Reports entity kinds, byte spans, and confidence only, never the matched text, and applies the configured `--fail-on` threshold (`secrets` by default, `any`, or `none`).\n\nExit status: 0 when the scan completes below the threshold (including `--fail-on none`), 1 when the scan completes and meets the threshold, 2 for an invalid invocation or configuration, and 3 when the scan or its report could not complete. A report is written whenever the scan completes, so status 0 never means a skipped or failed scan. With `--path <file|dir>` it scans files and directories instead of stdin, reporting per-file counts, secret flags, and totals in sorted order; a skipped binary or oversized candidate is incomplete coverage, so the status is 3 even under `--fail-on none`. Symlinks are never followed. This is not general output validation or execution safety.\n\nAuto-discovers `./do-context-shield.toml` or `$HOME/.config/do-context-shield/config.toml` unless `--config` pins an explicit file."
    )]
    Verify(VerifyArgs),
    #[command(
        about = "Simulate policy decisions without sanitizing or writing state",
        long_about = "Simulate policy decisions over text from stdin. Reports entity kinds, byte spans, actions, and safe reason metadata only; it never sanitizes text, transforms values, writes vault mappings, or records audit events. This simulation is not proof of egress interception."
    )]
    ExplainPolicy(ExplainPolicyArgs),
    #[command(
        about = "Delete every mapping stored for a session scope",
        long_about = "Delete every mapping stored for a session scope.\n\nAuto-discovers `./do-context-shield.toml` or `$HOME/.config/do-context-shield/config.toml` unless `--config` pins an explicit file."
    )]
    Forget(ForgetArgs),
    #[command(
        about = "Serve the privacy tools over MCP JSON-RPC stdio",
        long_about = "Serve the privacy tools over MCP JSON-RPC stdio.\n\nReads a configuration file only when `--config <path>` explicitly names one (auto-discovery from working directory is disabled)."
    )]
    McpStdio(McpArgs),
    #[command(
        about = "Show the effective plugin selection and enforcement context with their source layer",
        long_about = "Show the effective plugin selection and enforcement context with their source layer.\n\nAuto-discovers `./do-context-shield.toml` or `$HOME/.config/do-context-shield/config.toml` unless `--config` pins an explicit file. A working-directory file's `[context]` section is reported as ignored (`default`/`none`) unless the file is pinned with `--config`."
    )]
    Config(ConfigArgs),
    #[command(
        about = "Report local detector readiness without scanning any text",
        long_about = "Report local detector readiness without scanning any text.\n\nChecks plugin availability, feature support, model layout, tokenizer/label metadata, ONNX Runtime loadability, and the effective token/thread limits. The probe is local-only: it never downloads a model or runtime, never prints model contents, and never falls back to regex. Exits 0 when the selected detector is ready and 1 when it is not; `--format json` emits one machine-readable object with a stable `reason_code`.\n\nAuto-discovers `./do-context-shield.toml` or `$HOME/.config/do-context-shield/config.toml` unless `--config` pins an explicit file."
    )]
    Doctor(DoctorArgs),
    #[command(
        about = "Create a new key file with restrictive permissions",
        long_about = "Create a random 32-byte key file with restrictive platform permissions. The destination must not already exist. This command does not read or auto-discover configuration files."
    )]
    CreateKey(CreateKeyArgs),
    #[command(about = "Rewrite an existing plaintext JSON vault in the encrypted format")]
    EncryptVault(EncryptVaultArgs),
    #[command(
        about = "Verify the integrity chain of a local audit file",
        long_about = "Verify the integrity chain of a local audit file.\n\nReports only the format marker, record count, and — on failure — a 1-based record index plus a safe category (`record_hash_mismatch`, `sequence_gap`, `truncated`, ...). Serialized events, paths, and parser diagnostics never appear in the report. Legacy v1 files are recognized as not chained; the command never rewrites or upgrades them."
    )]
    VerifyAudit(VerifyAuditArgs),
    #[command(about = "Check stdin for a canary marker issued by this shield for a session")]
    VerifyCanary(VerifyCanaryArgs),
}

impl Command {
    /// Process-plugin options accepted by this command, if any.
    pub(crate) fn process_args(&self) -> Option<&ProcessArgs> {
        match self {
            Self::Sanitize(args) => Some(&args.process),
            Self::Restore(args) => Some(&args.process),
            Self::Inspect(args) => Some(&args.process),
            Self::Verify(args) => Some(&args.process),
            Self::ExplainPolicy(args) => Some(&args.process),
            Self::Forget(args) => Some(&args.process),
            Self::McpStdio(args) => Some(&args.process),
            Self::Config(args) => Some(&args.process),
            Self::Doctor(args) => Some(&args.process),
            Self::CreateKey(_)
            | Self::EncryptVault(_)
            | Self::VerifyAudit(_)
            | Self::VerifyCanary(_) => None,
        }
    }
}

/// Explicit local append-only JSONL audit destination.
///
/// The field prefix is the documented flag family (`--audit-*`).
#[allow(clippy::struct_field_names)]
#[derive(Args, Default, Clone)]
pub(crate) struct AuditArgs {
    /// Record structure-only operation summaries in a private local file.
    #[arg(long)]
    pub(crate) audit_file: Option<PathBuf>,
    /// Rotate the audit file after this many records (opt-in; the default
    /// never rotates or deletes).
    #[arg(long, value_name = "RECORDS")]
    pub(crate) audit_max_records: Option<u64>,
    /// Rotate the audit file before it would exceed this many bytes (opt-in).
    #[arg(long, value_name = "BYTES")]
    pub(crate) audit_max_bytes: Option<u64>,
}
#[derive(Args)]
pub(crate) struct SanitizeArgs {
    #[command(flatten)]
    pub(crate) vault: VaultArgs,
    #[command(flatten)]
    pub(crate) detector: DetectorSelection,
    #[command(flatten)]
    pub(crate) pipeline: PipelineSelection,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    #[command(flatten)]
    pub(crate) context: ContextArgs,
    #[command(flatten)]
    pub(crate) audit: AuditArgs,
    /// Input file or directory and its walk bounds (instead of stdin).
    #[command(flatten)]
    pub(crate) path_input: PathInputArgs,
    /// Output destination and report modes for `--path` input.
    #[command(flatten)]
    pub(crate) path_output: PathOutputArgs,
    /// Append a keyed canary marker (HMAC-SHA256 over the session) to the output.
    /// The key is validated before any output or state change; the key must be
    /// owner-only on Unix or have a restrictive DACL on Windows. A streaming
    /// consumer must still check this command's exit status before trusting
    /// the output.
    #[arg(long, conflicts_with_all = ["output", "in_place", "check"])]
    pub(crate) canary_key_file: Option<PathBuf>,
    /// Omit file names from a `--path` run's check report and from its skip and
    /// input diagnostics: report entries keep only stable numeric ids, and skip
    /// diagnostics use those ids for output shared outside the workspace.
    #[arg(long, requires = "path")]
    pub(crate) redact_paths: bool,
}

#[derive(Args)]
pub(crate) struct RestoreArgs {
    #[command(flatten)]
    pub(crate) vault: VaultArgs,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    #[command(flatten)]
    pub(crate) audit: AuditArgs,
}

#[derive(Args)]
pub(crate) struct InspectArgs {
    #[command(flatten)]
    pub(crate) detector: DetectorSelection,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    /// Input file or directory and its walk bounds (instead of stdin).
    #[command(flatten)]
    pub(crate) path_input: PathInputArgs,
    /// Omit file names from a `--path` report and from its skip and input
    /// diagnostics: report entries keep only stable numeric ids, and skip
    /// diagnostics use those ids for output shared outside the workspace.
    #[arg(long, requires = "path")]
    pub(crate) redact_paths: bool,
}

#[derive(Args)]
pub(crate) struct VerifyArgs {
    #[command(flatten)]
    pub(crate) detector: DetectorSelection,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    /// Findings that fail the gate: `secrets` (credential-category kinds,
    /// the default), `any` (any finding), or `none` (report only; exits 0 only
    /// when the scan itself completes).
    #[arg(long, value_parser = ["secrets", "any", "none"], default_value = "secrets")]
    pub(crate) fail_on: String,
    /// Verify files and directories instead of stdin, with the same walk
    /// bounds as `sanitize --path`. A skipped binary or oversized candidate is
    /// incomplete coverage and exits 3; symlinks are never followed.
    #[command(flatten)]
    pub(crate) path_input: PathInputArgs,
    /// Omit file names from a `--path` report and from its warnings and
    /// errors: report entries keep only stable numeric ids, and skip
    /// diagnostics use those ids for a report shared outside the workspace.
    #[arg(long, requires = "path")]
    pub(crate) redact_paths: bool,
    /// Omit per-file records and skip entries from a `--path` report and emit
    /// only aggregate totals, coverage, threshold, and verdict. Keeps the
    /// report size bounded on large trees; rerun without `--summary` to see
    /// which documents failed or were skipped.
    #[arg(long, requires = "path")]
    pub(crate) summary: bool,
}

#[derive(Args)]
pub(crate) struct ExplainPolicyArgs {
    #[command(flatten)]
    pub(crate) detector: DetectorSelection,
    #[command(flatten)]
    pub(crate) policy: PolicySelection,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    #[command(flatten)]
    pub(crate) context: ContextArgs,
    /// `text` (default) or stable machine-readable `json`.
    #[arg(long, value_parser = ["text", "json"], default_value = "text")]
    pub(crate) format: String,
}

/// Delete every mapping stored for a session scope.
#[derive(Args)]
pub(crate) struct ForgetArgs {
    #[command(flatten)]
    pub(crate) vault: VaultArgs,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    #[command(flatten)]
    pub(crate) audit: AuditArgs,
}

#[derive(Args)]
pub(crate) struct McpArgs {
    /// Optional local file for persistence across MCP process restarts (JSON vault).
    #[arg(long)]
    pub(crate) vault_file: Option<PathBuf>,
    /// Optional 64-hex-character key file that encrypts the JSON vault at rest
    /// (requires `--vault-file`; on Unix the key file must be owner-only).
    #[arg(long)]
    pub(crate) vault_key_file: Option<PathBuf>,
    /// Lifetime in seconds after which vault mappings stop resolving (memory
    /// or JSON vault; a persisted JSON mapping stays expired across restarts).
    #[arg(long)]
    pub(crate) vault_ttl_seconds: Option<u64>,
    /// Comma-separated MCP tools to expose: `sanitize`, `restore`, `inspect`,
    /// `forget`, or `all`. Defaults to `sanitize,inspect`, or the configured
    /// `[plugins] tools` value: MCP tool results return to the calling model, so
    /// `restore` (which resolves raw values) stays off the model-facing surface
    /// unless a client opts in.
    #[arg(long, value_parser = parse_tools)]
    pub(crate) tools: Option<ToolSet>,
    #[command(flatten)]
    pub(crate) store: VaultSelection,
    #[command(flatten)]
    pub(crate) detector: DetectorSelection,
    #[command(flatten)]
    pub(crate) pipeline: PipelineSelection,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    #[command(flatten)]
    pub(crate) audit: AuditArgs,
}

/// Selection flags shared by `config` with the executing commands.
///
/// `config` accepts the same flags so the four-layer precedence
/// (CLI > environment > file > default) can be inspected with the exact
/// invocation it would diagnose; it never reads stdin and never builds a
/// plugin.
#[derive(Args, Default, Clone)]
pub(crate) struct ConfigArgs {
    #[command(flatten)]
    pub(crate) detector: DetectorSelection,
    #[command(flatten)]
    pub(crate) pipeline: PipelineSelection,
    #[command(flatten)]
    pub(crate) store: VaultSelection,
    /// Optional local file for persistence across separate CLI processes (JSON vault).
    #[arg(long)]
    pub(crate) vault_file: Option<PathBuf>,
    /// Optional 64-hex-character key file that encrypts the JSON vault at rest
    /// (requires `--vault-file`).
    #[arg(long)]
    pub(crate) vault_key_file: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) context: ContextArgs,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    #[command(flatten)]
    pub(crate) audit: AuditArgs,
}

/// Create a new platform-restricted key file without replacing an existing path.
#[derive(Args)]
pub(crate) struct CreateKeyArgs {
    /// Destination for the new key file.
    #[arg(long, value_name = "PATH")]
    pub(crate) output: PathBuf,
    /// Derive the vault key from a passphrase (Argon2id) instead of storing a
    /// raw random key. The file then holds public KDF parameters only; the
    /// passphrase is taken from `DO_CONTEXT_SHIELD_VAULT_PASSPHRASE`, or
    /// prompted twice with echo disabled when stdin is a terminal.
    #[arg(long)]
    pub(crate) passphrase: bool,
}

/// Rewrite an existing plaintext JSON vault in the encrypted format.
///
/// Both paths are explicit on purpose: a migration rewrites the vault in
/// place, so it must not be triggered by an ambient configuration file.
#[derive(Args)]
pub(crate) struct EncryptVaultArgs {
    /// Existing plaintext vault file to migrate.
    #[arg(long)]
    pub(crate) vault_file: PathBuf,
    /// 64-hex-character key file the vault is encrypted with
    /// (owner-only on Unix).
    #[arg(long)]
    pub(crate) vault_key_file: PathBuf,
}

/// Verify a canary marker on stdin for one session.
#[derive(Args)]
pub(crate) struct VerifyCanaryArgs {
    /// Session scope the marker was issued for.
    #[arg(long)]
    pub(crate) session: String,
    /// Canary key file (64 hex characters; owner-only on Unix, restrictive DACL on Windows).
    #[arg(long)]
    pub(crate) canary_key_file: PathBuf,
}

/// Detector readiness report (`doctor`).
#[derive(Args)]
pub(crate) struct DoctorArgs {
    #[command(flatten)]
    pub(crate) detector: DetectorSelection,
    #[command(flatten)]
    pub(crate) process: ProcessArgs,
    /// `text` (human-readable, default) or `json` (one object with a stable
    /// `reason_code` for scripts).
    #[arg(long, value_parser = ["text", "json"], default_value = "text")]
    pub(crate) format: String,
}

/// Verify a local audit chain (`verify-audit`).
#[derive(Args)]
pub(crate) struct VerifyAuditArgs {
    /// Audit file to verify.
    #[arg(long)]
    pub(crate) audit_file: PathBuf,
    /// `text` (human-readable, default) or `json` (machine-readable report).
    #[arg(long, value_parser = ["text", "json"], default_value = "text")]
    pub(crate) format: String,
}

/// Parse the `--tools` value into a [`ToolSet`].
fn parse_tools(value: &str) -> Result<ToolSet, String> {
    ToolSet::parse(value)
}

/// Parse the `--jurisdiction` value with the shared shape predicate.
///
/// A rejected value fails argument parsing (exit 2) before stdin is read, so a
/// malformed code can never satisfy the declared-jurisdiction policy
/// condition. The rejection message is fixed: it does not echo the rejected
/// text.
fn parse_jurisdiction(value: &str) -> Result<String, String> {
    if is_valid_jurisdiction(value) {
        Ok(value.to_owned())
    } else {
        Err("jurisdiction must be an ISO 3166-1 alpha-2 code".to_owned())
    }
}

/// Detector plugin selection shared by sanitize, inspect, and mcp-stdio.
#[derive(Args, Default, Clone)]
pub(crate) struct DetectorSelection {
    /// Detector plugin (default `regex`): `regex` (built-in), `entropy` (built-in high-entropy credential
    /// shapes), `decode` (built-in regex plus Base64/hex/percent decode-then-detect), `extended`
    /// (built-in regex, its encoded forms and high-entropy credential shapes in one pass), `gliner2`
    /// (local ONNX NER), `hybrid` (regex plus the local ONNX NER model), or `process` (local executable
    /// over newline-delimited JSON).
    #[arg(long, value_parser = ["regex", "entropy", "decode", "extended", "gliner2", "hybrid", "process"])]
    pub(crate) detector: Option<String>,
    /// Local directory holding the `GLiNER2` ONNX export; used with `--detector gliner2` and
    /// `--detector hybrid`.
    #[arg(long)]
    pub(crate) model_dir: Option<PathBuf>,
    /// Maximum tokens in one `GLiNER2` inference call; longer input is scanned
    /// in overlapping windows, never silently truncated. Default 512.
    #[arg(long, value_name = "TOKENS")]
    pub(crate) model_max_tokens: Option<usize>,
    /// ONNX Runtime intra-op threads for `GLiNER2`. Default 2; the detector
    /// never takes every core automatically.
    #[arg(long, value_name = "THREADS")]
    pub(crate) model_threads: Option<usize>,
}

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

/// Policy and optional judge selection for a policy-only simulation.
#[derive(Args, Default, Clone)]
pub(crate) struct PolicySelection {
    /// Optional semantic judge: `heuristics` or `process`.
    #[arg(long, value_parser = ["heuristics", "process"])]
    pub(crate) judge: Option<String>,
    /// Policy plugin: `default`, `matrix`, or `process`.
    #[arg(long, value_parser = ["default", "matrix", "process"])]
    pub(crate) policy: Option<String>,
}

/// Policy and transformer selection shared by sanitize and mcp-stdio.
#[derive(Args, Default, Clone)]
pub(crate) struct PipelineSelection {
    /// Optional semantic judge: `heuristics` (built-in rules) or `process` (local executable
    /// over newline-delimited JSON).
    #[arg(long, value_parser = ["heuristics", "process"])]
    pub(crate) judge: Option<String>,
    /// Policy plugin (default `default`): `default`, `matrix` (opt-in jurisdiction
    /// adequacy and purpose mapping from `[policy_matrix]`), or `process` (local
    /// executable over newline-delimited JSON).
    #[arg(long, value_parser = ["default", "matrix", "process"])]
    pub(crate) policy: Option<String>,
    /// Transformer plugin (default `pseudonymize`): `pseudonymize` (reversible
    /// vault-backed tokens), `generalize` (kind-only non-reversible tokens),
    /// `mask` (partial reveal, non-reversible), or `process` (local executable
    /// over newline-delimited JSON).
    #[arg(long, value_parser = ["pseudonymize", "generalize", "mask", "process"])]
    pub(crate) transformer: Option<String>,
}

/// Enforcement context for sanitize and explain-policy.
#[derive(Args, Default, Clone)]
pub(crate) struct ContextArgs {
    /// Recipient trust classification used by the policy (default `external`).
    #[arg(long, value_parser = ["local", "trusted", "external", "unknown"])]
    pub(crate) recipient: Option<String>,
    /// Data category of the input used by the policy (default `personal`).
    #[arg(long, value_parser = ["non_personal", "personal", "special_category"])]
    pub(crate) data_category: Option<String>,
    /// Purpose of the processing operation (free-form). Forwarded to policy
    /// plugins; the built-in default policy does not read it, and it never
    /// loosens a decision.
    #[arg(long)]
    pub(crate) purpose: Option<String>,
    /// Jurisdiction code (ISO 3166-1 alpha-2), if known. Unset counts as
    /// unknown, which blocks special-category data to any non-local recipient;
    /// a malformed value is an argument error instead of an implicit
    /// declaration.
    #[arg(long, value_parser = parse_jurisdiction)]
    pub(crate) jurisdiction: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct InspectOutput {
    pub(crate) entities: Vec<EntitySummary>,
}

#[derive(Serialize)]
pub(crate) struct VerifyOutput {
    pub(crate) entities: Vec<EntitySummary>,
    /// Whether any finding is a credential category (`is_secret_kind`).
    pub(crate) secrets_present: bool,
    /// The selected gate: `secrets`, `any`, or `none`.
    pub(crate) fail_on: String,
    /// Whether the gate failed; the process exits 1 when true and the scan
    /// completed.
    pub(crate) failed: bool,
}
