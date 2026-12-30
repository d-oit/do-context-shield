//! File-based configuration (`do-context-shield.toml`).
//!
//! Every field is optional: an omitted field keeps the built-in default, a
//! `DO_CONTEXT_SHIELD_*` environment variable (see [`env`]) overrides the file
//! value, and a CLI flag passed on the command line overrides both. Unknown
//! fields and unknown plugin names are rejected so that a typo cannot silently
//! change which plugin guards the privacy boundary.

use crate::cli::{ContextArgs, DetectorSelection, PipelineSelection, ProcessArgs, VaultSelection};
use do_context_shield_mcp_server::ToolSet;
use do_context_shield_plugin_api::{DataCategory, ProcessingContext, RecipientClass};
use do_context_shield_plugin_process::{DEFAULT_TIMEOUT_MS, ProcessCommand};
use process::{
    ProcessPluginConfig, ProcessPlugins, reject_legacy_process_commands, resolve_process_command,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub(crate) mod diag;
mod env;
mod process;
mod validation;
mod vault;

pub(crate) use validation::validate;

pub(crate) use vault::{VaultKind, json_vault_file, vault_kind};

/// File name auto-discovered in the working directory.
const CONFIG_FILE_NAME: &str = "do-context-shield.toml";

/// Detector plugin names accepted in the configuration file.
const DETECTORS: [&str; 7] = [
    "regex", "entropy", "decode", "extended", "gliner2", "hybrid", "process",
];
/// Policy plugin names accepted in the configuration file.
const POLICIES: [&str; 3] = ["default", "matrix", "process"];
/// Transformer plugin names accepted in the configuration file.
const TRANSFORMERS: [&str; 4] = ["pseudonymize", "generalize", "mask", "process"];
/// Judge plugin names accepted in the configuration file.
const JUDGES: [&str; 2] = ["heuristics", "process"];
/// Vault plugin names accepted in the configuration file.
const VAULTS: [&str; 3] = ["memory", "json", "process"];
/// Recipient classes accepted in the configuration file.
const RECIPIENTS: [&str; 4] = ["local", "trusted", "external", "unknown"];
/// Data categories accepted in the configuration file.
const DATA_CATEGORIES: [&str; 3] = ["non_personal", "personal", "special_category"];

/// Configuration loaded from `do-context-shield.toml`.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    #[serde(default)]
    pub(crate) plugins: Plugins,
    #[serde(default)]
    pub(crate) process_plugins: ProcessPlugins,
    #[serde(default)]
    pub(crate) vault: VaultConfig,
    #[serde(default)]
    pub(crate) audit: AuditConfig,
    #[serde(default)]
    pub(crate) policy_matrix: do_context_shield_policy_matrix::MatrixConfig,
    #[serde(default)]
    pub(crate) context: ContextConfig,
    #[serde(default)]
    pub(crate) process: ProcessConfig,
    /// Which settings the environment layer supplied, for [`diag`]; the file
    /// schema has no `env` key, so this is never read from or written to disk.
    #[serde(skip)]
    pub(crate) env: env::EnvSet,
    /// Where the file came from; [`ConfigSource::None`] when no file was read.
    ///
    /// Process plugin executables are only honoured from an explicit
    /// `--config <path>` file. The `[context]` section of a working-directory
    /// file is ignored as well: the repository controls that file, whereas the
    /// user-level home file is operator configuration.
    #[serde(skip)]
    pub(crate) source: ConfigSource,
}

impl Config {
    /// Whether the file was named explicitly with `--config <path>`.
    pub(crate) fn is_explicit(&self) -> bool {
        matches!(self.source, ConfigSource::Explicit)
    }

    /// Whether the file's `[context]` section may set the enforcement context.
    ///
    /// Only a working-directory auto-discovery candidate is repository-
    /// controlled; an explicit `--config`, the user-level home file, and an
    /// absent file are trusted. Environment overrides are applied separately
    /// and are always honoured.
    pub(crate) fn context_is_trusted(&self) -> bool {
        !matches!(self.source, ConfigSource::WorkingDir)
    }
}

/// Where a configuration file was loaded from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ConfigSource {
    /// No file was read; values come from CLI flags, the environment, or the
    /// built-in defaults.
    #[default]
    None,
    /// A file named with `--config <path>`.
    Explicit,
    /// `./do-context-shield.toml`, selected by auto-discovery.
    WorkingDir,
    /// `$HOME/.config/do-context-shield/config.toml`, selected by
    /// auto-discovery.
    UserHome,
}

/// Plugin selection; a value here overrides the built-in default and is
/// itself overridden by the matching CLI flag.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plugins {
    pub(crate) detector: Option<String>,
    pub(crate) policy: Option<String>,
    pub(crate) transformer: Option<String>,
    pub(crate) judge: Option<String>,
    pub(crate) tools: Option<String>,
    pub(crate) model_dir: Option<PathBuf>,
}

/// Vault selection and persistence.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultConfig {
    pub(crate) vault: Option<String>,
    pub(crate) vault_file: Option<PathBuf>,
    pub(crate) vault_ttl_seconds: Option<u64>,
    pub(crate) vault_key_file: Option<PathBuf>,
    pub(crate) vault_compact: Option<bool>,
}

/// Optional local audit-log destination.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuditConfig {
    pub(crate) audit_file: Option<PathBuf>,
}

/// Default enforcement context for `sanitize`.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContextConfig {
    pub(crate) recipient: Option<String>,
    pub(crate) data_category: Option<String>,
    pub(crate) purpose: Option<String>,
    pub(crate) jurisdiction: Option<String>,
}

/// Process-plugin tuning.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessConfig {
    pub(crate) timeout_ms: Option<u64>,
}

/// Load the configuration file, then apply environment overrides.
///
/// Search order: the explicit `--config <path>`, then `./do-context-shield.toml`,
/// then `$HOME/.config/do-context-shield/config.toml`. Without a file the
/// configuration is empty and every field keeps its built-in default. A
/// `DO_CONTEXT_SHIELD_*` environment variable (see [`env`]) overrides the file
/// value; a CLI flag still overrides both.
///
/// # Errors
///
/// Returns an error when a configuration file exists but cannot be read or
/// parsed, when an explicit path cannot be read, or when an environment
/// override is not a valid value. A missing explicit path is an error; a
/// candidate that does not exist is simply not selected.
pub(crate) fn load(explicit: Option<&Path>) -> Result<Config, Box<dyn std::error::Error>> {
    let config = match explicit {
        Some(path) => read(path, ConfigSource::Explicit)?,
        None => read_discovered()?,
    };
    apply_env(config)
}

/// Load the configuration for a command that must not read an ambient file:
/// only the explicit `--config <path>` is honoured; without it every field
/// keeps its built-in default.
///
/// `mcp-stdio` uses this loader. An MCP client spawns the server with the
/// project as its working directory, so auto-discovery would let a repository
/// file select process plugins, loosen `[context]`, or expose
/// `context.restore` merely by being the server's cwd. Trusted
/// `DO_CONTEXT_SHIELD_*` environment overrides still apply.
///
/// # Errors
///
/// Returns an error when the explicit path cannot be read or parsed, or when
/// an environment override is not a valid value. A missing explicit path is an
/// error, never a silent fallback to defaults.
pub(crate) fn load_explicit(explicit: Option<&Path>) -> Result<Config, Box<dyn std::error::Error>> {
    let config = match explicit {
        Some(path) => read(path, ConfigSource::Explicit)?,
        None => Config::default(),
    };
    apply_env(config)
}

/// Apply `DO_CONTEXT_SHIELD_*` overrides to a loaded configuration.
///
/// # Errors
///
/// Returns an error when an override is not a valid value.
fn apply_env(mut config: Config) -> Result<Config, Box<dyn std::error::Error>> {
    env::apply(&mut config)?;
    Ok(config)
}

/// The first existing auto-discovery candidate, else an empty configuration.
///
/// # Errors
///
/// Returns an error when a discovered file cannot be read or parsed.
fn read_discovered() -> Result<Config, Box<dyn std::error::Error>> {
    // Existence, not `is_file()`: a candidate that exists but is not a regular
    // file (a directory of that name, a dangling symlink) is a broken setup,
    // not an absent one, and must fail instead of falling through to the next
    // candidate.
    let cwd = Path::new(CONFIG_FILE_NAME);
    if cwd.symlink_metadata().is_ok() {
        return read(cwd, ConfigSource::WorkingDir);
    }
    if let Some(path) = home_config_path()
        && path.symlink_metadata().is_ok()
    {
        return read(&path, ConfigSource::UserHome);
    }
    Ok(Config::default())
}

/// Parse one configuration file.
///
/// # Errors
///
/// Returns an error when the file cannot be read or is not valid TOML for
/// [`Config`]. The message names the failure class only: the resolved path can
/// disclose a username or project name, and a TOML parser diagnostic quotes the
/// source line, which may hold a raw configured value (a key-file path, for
/// example), so neither is formatted into the error.
fn read(path: &Path, source: ConfigSource) -> Result<Config, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "cannot read config: the file does not exist; check `--config` or the discovered config location"
        } else {
            "cannot read config (inaccessible, a directory, or not valid UTF-8); check `--config` or the discovered config location"
        }
    })?;
    let value: toml::Value = toml::from_str(&text).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "cannot parse config as TOML; check `--config` or the discovered config location",
        )
    })?;
    reject_legacy_process_commands(&value)?;
    let mut config: Config = value.try_into().map_err(|error: toml::de::Error| {
        let message = error.message();
        if message.starts_with("unknown field") {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("cannot parse config: {message}"),
            )
        } else {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "cannot parse config; check the documented schema",
            )
        }
    })?;
    config.source = source;
    Ok(config)
}

/// `$HOME/.config/do-context-shield/config.toml`, if `HOME` is set.
fn home_config_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".config/do-context-shield/config.toml"))
}

/// CLI-side selections for one command, before merging with the config file.
#[derive(Clone, Default)]
pub(crate) struct CliSelection {
    pub(crate) detector: DetectorSelection,
    pub(crate) pipeline: PipelineSelection,
    pub(crate) vault: VaultSelection,
    pub(crate) vault_file: Option<PathBuf>,
    pub(crate) vault_key_file: Option<PathBuf>,
    pub(crate) audit_file: Option<PathBuf>,
    pub(crate) audit_max_records: Option<u64>,
    pub(crate) audit_max_bytes: Option<u64>,
    pub(crate) vault_ttl_seconds: Option<u64>,
    pub(crate) context: ContextArgs,
    pub(crate) process: ProcessArgs,
}

/// Fully resolved plugin selection and context: CLI flag, else config value,
/// else built-in default.
#[derive(Debug)]
pub(crate) struct Resolved {
    pub(crate) detector: String,
    pub(crate) model_dir: Option<PathBuf>,
    pub(crate) model_max_tokens: Option<usize>,
    pub(crate) model_threads: Option<usize>,
    pub(crate) detector_process: Option<ProcessCommand>,
    pub(crate) policy: String,
    pub(crate) policy_process: Option<ProcessCommand>,
    pub(crate) transformer: String,
    pub(crate) transformer_process: Option<ProcessCommand>,
    pub(crate) policy_matrix: do_context_shield_policy_matrix::MatrixConfig,
    pub(crate) judge: Option<String>,
    pub(crate) judge_process: Option<ProcessCommand>,
    pub(crate) vault: Option<String>,
    pub(crate) vault_file: Option<PathBuf>,
    pub(crate) vault_key_file: Option<PathBuf>,
    pub(crate) audit_file: Option<PathBuf>,
    pub(crate) audit_max_records: Option<u64>,
    pub(crate) audit_max_bytes: Option<u64>,
    pub(crate) vault_process: Option<ProcessCommand>,
    pub(crate) vault_ttl_seconds: Option<u64>,
    pub(crate) vault_compact: bool,
    pub(crate) recipient: String,
    pub(crate) data_category: String,
    pub(crate) purpose: Option<String>,
    pub(crate) jurisdiction: Option<String>,
    pub(crate) process_timeout_ms: u64,
}

impl Resolved {
    /// Build the pipeline enforcement context from the resolved values.
    ///
    /// [`validate`] already restricted the names a file can carry, so the
    /// parse fallback is only a fail-closed backstop (most-restrictive
    /// recipient and data category).
    pub(crate) fn to_context(&self) -> ProcessingContext {
        ProcessingContext {
            purpose: self.purpose.clone(),
            recipient: RecipientClass::parse(&self.recipient).unwrap_or_default(),
            jurisdiction: self.jurisdiction.clone(),
            data_category: DataCategory::parse(&self.data_category).unwrap_or_default(),
        }
    }
}

/// Merge one command's CLI options over the configuration file.
pub(crate) fn resolve(cli: &CliSelection, config: &Config) -> Resolved {
    let cli = cli.clone();
    let plugins = &config.plugins;
    let vault = &config.vault;
    let context = &config.context;
    let process_plugins = &config.process_plugins;
    // Read before the struct literal moves fields out of `cli`.
    let cli_vault_compact = cli.vault.compact();
    // A working-directory file is repository content: its `[context]` must not
    // weaken the conservative defaults. Environment overrides are applied over
    // the file, so a field the environment supplied is trusted regardless of
    // which file it replaced.
    let trusted_context = config.context_is_trusted();
    Resolved {
        detector: pick(cli.detector.detector, plugins.detector.as_deref(), "regex"),
        model_dir: cli.detector.model_dir.or_else(|| plugins.model_dir.clone()),
        model_max_tokens: cli.detector.model_max_tokens,
        model_threads: cli.detector.model_threads,
        detector_process: resolve_process_command(
            cli.process.detector_program,
            cli.process.detector_args,
            process_plugins.detector.as_ref(),
            config.is_explicit(),
        ),
        policy: pick(cli.pipeline.policy, plugins.policy.as_deref(), "default"),
        policy_process: resolve_process_command(
            cli.process.policy_program,
            cli.process.policy_args,
            process_plugins.policy.as_ref(),
            config.is_explicit(),
        ),
        transformer: pick(
            cli.pipeline.transformer,
            plugins.transformer.as_deref(),
            "pseudonymize",
        ),
        transformer_process: resolve_process_command(
            cli.process.transformer_program,
            cli.process.transformer_args,
            process_plugins.transformer.as_ref(),
            config.is_explicit(),
        ),
        policy_matrix: config.policy_matrix.clone(),
        judge: cli.pipeline.judge.or_else(|| plugins.judge.clone()),
        judge_process: resolve_process_command(
            cli.process.judge_program,
            cli.process.judge_args,
            process_plugins.judge.as_ref(),
            config.is_explicit(),
        ),
        vault: cli.vault.vault.or_else(|| vault.vault.clone()),
        vault_file: cli.vault_file.or_else(|| vault.vault_file.clone()),
        vault_key_file: cli.vault_key_file.or_else(|| vault.vault_key_file.clone()),
        audit_file: cli.audit_file.or_else(|| config.audit.audit_file.clone()),
        audit_max_records: cli.audit_max_records,
        audit_max_bytes: cli.audit_max_bytes,
        vault_process: resolve_process_command(
            cli.process.vault_program,
            cli.process.vault_args,
            process_plugins.vault.as_ref(),
            config.is_explicit(),
        ),
        vault_ttl_seconds: cli.vault_ttl_seconds.or(vault.vault_ttl_seconds),
        vault_compact: cli_vault_compact.or(vault.vault_compact).unwrap_or(false),
        recipient: pick(
            cli.context.recipient,
            trusted_file_value(
                trusted_context,
                context.recipient.as_deref(),
                config.env.recipient,
            ),
            "external",
        ),
        data_category: pick(
            cli.context.data_category,
            trusted_file_value(
                trusted_context,
                context.data_category.as_deref(),
                config.env.data_category,
            ),
            "personal",
        ),
        purpose: cli.context.purpose.or_else(|| {
            trusted_file_value(
                trusted_context,
                context.purpose.as_deref(),
                config.env.purpose,
            )
            .map(str::to_owned)
        }),
        jurisdiction: cli.context.jurisdiction.or_else(|| {
            trusted_file_value(
                trusted_context,
                context.jurisdiction.as_deref(),
                config.env.jurisdiction,
            )
            .map(str::to_owned)
        }),
        process_timeout_ms: cli
            .process
            .process_timeout_ms
            .or(config.process.timeout_ms)
            .unwrap_or(DEFAULT_TIMEOUT_MS),
    }
}

/// The file value when the file layer is trusted for this setting, or when the
/// environment supplied it (the environment value has already replaced the
/// file value by the time this runs).
fn trusted_file_value(trusted: bool, value: Option<&str>, from_env: bool) -> Option<&str> {
    if trusted || from_env { value } else { None }
}

/// First non-`None` of the CLI value, the config value, and the built-in
/// default.
fn pick(cli: Option<String>, file: Option<&str>, default: &str) -> String {
    cli.or_else(|| file.map(str::to_owned))
        .unwrap_or_else(|| default.to_owned())
}

/// MCP tool surface: the `--tools` flag, else the configured list, else the
/// model-facing default.
///
/// # Errors
///
/// Returns an error when the configured value is not a valid tool list. The
/// file and environment are validated at load time, so this fires only for a
/// configuration built in-process without validation.
pub(crate) fn resolve_tools(
    cli: Option<ToolSet>,
    config: &Config,
) -> Result<ToolSet, Box<dyn std::error::Error>> {
    match cli {
        Some(tools) => Ok(tools),
        None => match config.plugins.tools.as_deref() {
            Some(list) => Ok(ToolSet::parse(list)?),
            None => Ok(ToolSet::default()),
        },
    }
}

#[cfg(test)]
mod tests;
