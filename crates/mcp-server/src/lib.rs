//! MCP stdio adapter. The privacy engine itself remains transport-agnostic.

use do_context_shield_core::PrivacyPipeline;
use do_context_shield_plugin_api::ProcessingContext;
use do_context_shield_plugin_process::{
    DEFAULT_TIMEOUT_MS, ProcessCommand, ProcessDetector, ProcessJudge, ProcessPolicy,
    ProcessTransformer,
};
use std::io;
use std::path::PathBuf;
use std::time::Duration;

mod handle;
mod transport;
mod vault;

use crate::handle::handle_request;
use crate::vault::build_vault;

/// Maximum newline-delimited request frame accepted on stdio, in bytes
/// (excluding the framing newline).
///
/// This bounds the transport buffer, not the sanitized-context size: it is a
/// resource-exhaustion boundary for the long-lived stdio server, selected to
/// comfortably hold a large coding-context payload while capping growth. A
/// frame over the limit is answered with one `null`-id invalid-request error
/// and the session ends; the frame never reaches JSON parsing, a plugin, the
/// vault, or the audit sink. See [`transport`] for the full contract.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Internal entrypoint exported for fuzzing MCP request handling.
///
/// A `pub` wrapper over the crate-internal dispatcher so the fuzz targets can
/// drive the wire contract without spawning a process; not part of the
/// supported API surface.
///
/// # Errors
///
/// Returns an error only for internal failures that cannot be represented as a
/// JSON-RPC response (for example serializing an `context.inspect` payload).
/// Malformed JSON, protocol violations, and tool-call failures are `Ok` values
/// carrying a JSON-RPC error object, and notifications yield `Ok(None)`.
#[doc(hidden)]
pub fn handle_request_for_fuzzing(
    pipeline: &mut PrivacyPipeline,
    tools: ToolSet,
    default_context: &ProcessingContext,
    line: &str,
) -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
    handle_request(pipeline, tools, default_context, line)
}

/// One MCP tool, as accepted by `--tools` and offered in `tools/list`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolName {
    /// `context.sanitize`.
    Sanitize,
    /// `context.sanitize_batch`: ordered and always explicitly session-scoped.
    SanitizeBatch,
    /// `context.restore`.
    Restore,
    /// `context.inspect`.
    Inspect,
    /// `context.forget`.
    Forget,
    /// `context.verify`.
    Verify,
}

impl ToolName {
    /// Every tool, in catalogue order.
    /// [`ToolName::SanitizeBatch`] follows this permission rather than a
    /// separate flag, so enabling sanitizer access stays one capability.
    pub const ALL: [Self; 6] = [
        Self::Sanitize,
        Self::SanitizeBatch,
        Self::Restore,
        Self::Inspect,
        Self::Forget,
        Self::Verify,
    ];

    /// Short name accepted by `--tools`.
    #[must_use]
    pub const fn short(self) -> &'static str {
        match self {
            Self::Sanitize | Self::SanitizeBatch => "sanitize",
            Self::Restore => "restore",
            Self::Inspect => "inspect",
            Self::Forget => "forget",
            Self::Verify => "verify",
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Sanitize | Self::SanitizeBatch => 0b00_0001,
            Self::Restore => 0b0010,
            Self::Inspect => 0b0100,
            Self::Forget => 0b1000,
            Self::Verify => 0b1_0000,
        }
    }
}

/// Which MCP tools the server exposes.
///
/// The default is the model-safe surface — `context.sanitize` and
/// `context.inspect` — because MCP tool results are returned to the calling
/// model: exposing `context.restore` would let a prompt-injected model resolve
/// the raw values the boundary keeps away from it. `--tools` opts in when a
/// client genuinely needs the extra tools.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolSet {
    bits: u8,
}

impl ToolSet {
    /// Every tool.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            bits: ToolName::Sanitize.bit()
                | ToolName::SanitizeBatch.bit()
                | ToolName::Restore.bit()
                | ToolName::Inspect.bit()
                | ToolName::Forget.bit()
                | ToolName::Verify.bit(),
        }
    }

    /// The fail-closed default: both sanitize operations and `context.inspect`.
    #[must_use]
    pub const fn model_facing() -> Self {
        Self {
            bits: ToolName::Sanitize.bit()
                | ToolName::SanitizeBatch.bit()
                | ToolName::Inspect.bit(),
        }
    }

    /// Parse a comma-separated tool list; `all` selects every tool.
    ///
    /// # Errors
    ///
    /// Returns the accepted names when the list is empty or names an unknown tool.
    pub fn parse(list: &str) -> Result<Self, String> {
        let mut bits = 0u8;
        for name in list.split(',') {
            match name.trim() {
                "sanitize" => bits |= ToolName::Sanitize.bit(),
                "sanitize_batch" => bits |= ToolName::SanitizeBatch.bit(),
                "restore" => bits |= ToolName::Restore.bit(),
                "inspect" => bits |= ToolName::Inspect.bit(),
                "forget" => bits |= ToolName::Forget.bit(),
                "verify" => bits |= ToolName::Verify.bit(),
                "all" => bits = Self::all().bits,
                other => {
                    return Err(format!(
                        "unknown tool `{other}` (accepted: sanitize, sanitize_batch, restore, inspect, verify, forget, all)"
                    ));
                }
            }
        }
        if bits == 0 {
            return Err(
                "empty tool list (accepted: sanitize, sanitize_batch, restore, inspect, verify, forget, all)"
                    .to_owned(),
            );
        }
        Ok(Self { bits })
    }

    /// Whether `tool` is exposed.
    #[must_use]
    pub const fn contains(self, tool: ToolName) -> bool {
        self.bits & tool.bit() != 0
    }
}

impl Default for ToolSet {
    fn default() -> Self {
        Self::model_facing()
    }
}

/// Server configuration: persistence and plugin selection.
pub struct ServerConfig {
    /// Optional local file for persistence across MCP process restarts (JSON vault).
    pub vault_file: Option<PathBuf>,
    /// Optional 64-hex-character key file that encrypts the JSON vault at rest
    /// (requires `vault_file`; on Unix the key file must be owner-only).
    pub vault_key_file: Option<PathBuf>,
    /// Optional private local append-only JSONL audit destination.
    pub audit_file: Option<PathBuf>,
    /// Opt-in audit rotation bound: maximum records in the current file.
    pub audit_max_records: Option<u64>,
    /// Opt-in audit rotation bound: maximum bytes in the current file.
    pub audit_max_bytes: Option<u64>,
    /// Vault plugin: `memory` (default without `vault_file`), `json`, or `process`.
    pub vault: Option<String>,
    /// Executable and ordered arguments for the process vault.
    pub vault_process: Option<ProcessCommand>,
    /// Detector plugin name: `regex` (built-in), `gliner2` (local ONNX NER), or `process`
    /// (local executable over newline-delimited JSON).
    pub detector: String,
    /// Local directory holding the `GLiNER2` ONNX export; only used with `gliner2`.
    pub model_dir: Option<PathBuf>,
    /// Maximum tokens in one `GLiNER2` inference call (longer input is
    /// windowed, never truncated). `None` keeps the detector default.
    pub model_max_tokens: Option<usize>,
    /// ONNX Runtime intra-op threads for `GLiNER2`. `None` keeps the detector
    /// default.
    pub model_threads: Option<usize>,
    /// Executable and ordered arguments for the process detector.
    pub detector_process: Option<ProcessCommand>,
    /// Policy plugin name: `default` or `process`.
    pub policy: String,
    /// Executable and ordered arguments for the process policy.
    pub policy_process: Option<ProcessCommand>,
    /// Optional policy matrix configuration; used when `policy` is `matrix`.
    pub policy_matrix: do_context_shield_policy_matrix::MatrixConfig,
    /// Optional semantic judge: `heuristics` (built-in rules) or `process` (local executable
    /// over newline-delimited JSON).
    pub judge: Option<String>,
    /// Executable and ordered arguments for the process judge.
    pub judge_process: Option<ProcessCommand>,
    /// Transformer plugin name: `pseudonymize`, `generalize`, `mask`, or `process`.
    pub transformer: String,
    /// Executable and ordered arguments for the process transformer.
    pub transformer_process: Option<ProcessCommand>,
    /// Milliseconds to wait for one process-plugin response (detector, policy, transformer, vault).
    pub process_timeout_ms: u64,
    /// Lifetime in seconds after which in-process memory-vault mappings stop
    /// resolving. Only valid with the memory vault; `None` keeps mappings for
    /// the server's lifetime.
    pub vault_ttl_seconds: Option<u64>,
    /// Mint compact restoration tokens for new mappings instead of the legacy
    /// kind-tagged format. Both formats keep resolving.
    pub vault_compact: bool,
    /// MCP tools to expose. Defaults to [`ToolSet::model_facing`]: `restore`
    /// and `forget` stay off the model-facing surface unless opted in.
    pub tools: ToolSet,
    /// Enforcement context for `context.sanitize` calls that omit the context
    /// arguments, so a config file can pin them for a registration. Tool
    /// arguments override it field by field; the default is the most
    /// restrictive context (external recipient, personal data, no purpose or
    /// jurisdiction).
    pub context: ProcessingContext,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            vault_file: None,
            vault_key_file: None,
            audit_file: None,
            audit_max_records: None,
            audit_max_bytes: None,
            vault: None,
            vault_process: None,
            detector: "regex".to_owned(),
            model_dir: None,
            model_max_tokens: None,
            model_threads: None,
            detector_process: None,
            policy: "default".to_owned(),
            policy_process: None,
            judge: None,
            policy_matrix: do_context_shield_policy_matrix::MatrixConfig::default(),
            judge_process: None,
            transformer: "pseudonymize".to_owned(),
            transformer_process: None,
            process_timeout_ms: DEFAULT_TIMEOUT_MS,
            vault_ttl_seconds: None,
            vault_compact: false,
            tools: ToolSet::model_facing(),
            context: ProcessingContext::default(),
        }
    }
}

/// Run the MCP server over newline-delimited JSON-RPC on stdio.
///
/// # Errors
///
/// Returns an error when stdio I/O fails, a request cannot be answered, or a plugin cannot be constructed.
pub fn run_stdio(mut config: ServerConfig) -> Result<(), Box<dyn std::error::Error>> {
    let audit = match config.audit_file.as_deref() {
        Some(path) => {
            let retention = do_context_shield_audit_file::Retention {
                max_records: config.audit_max_records,
                max_bytes: config.audit_max_bytes,
            };
            Some(
                do_context_shield_plugin_registry::file_audit_sink_with_retention(
                    path,
                    config.vault_file.as_deref(),
                    config.vault_key_file.as_deref(),
                    retention,
                )?,
            )
        }
        None => None,
    };
    let timeout = Duration::from_millis(config.process_timeout_ms);
    let vault = build_vault(&mut config, timeout)?;
    let detector: Box<dyn do_context_shield_plugin_api::Detector> = match config.detector.as_str() {
        "gliner2" | "hybrid" => {
            use do_context_shield_detector_gliner2::{Gliner2Config, Gliner2Detector};
            let detector_config = match config.model_dir.take() {
                Some(dir) => Gliner2Config::with_model_dir(dir),
                None => Gliner2Config::default(),
            };
            let detector_config = match (config.model_max_tokens, config.model_threads) {
                (None, None) => detector_config,
                (max_tokens, threads) => {
                    let max_tokens = max_tokens.unwrap_or(detector_config.max_tokens);
                    let threads = threads.unwrap_or(detector_config.intra_threads);
                    detector_config.with_limits(max_tokens, threads)
                }
            };
            let gliner2 = Box::new(Gliner2Detector::new(detector_config));
            if config.detector == "hybrid" {
                Box::new(do_context_shield_detector_hybrid::HybridDetector::new(
                    do_context_shield_plugin_registry::detector("regex")?,
                    gliner2,
                ))
            } else {
                gliner2
            }
        }
        "process" => Box::new(ProcessDetector::from_selection(
            config.detector_process.as_ref(),
            timeout,
        )?),
        name => do_context_shield_plugin_registry::detector(name)?,
    };
    let policy: Box<dyn do_context_shield_plugin_api::Policy> = match config.policy.as_str() {
        "matrix" => do_context_shield_plugin_registry::matrix_policy(config.policy_matrix),
        "process" => Box::new(ProcessPolicy::from_selection(
            config.policy_process.as_ref(),
            timeout,
        )?),
        name => do_context_shield_plugin_registry::policy(name)?,
    };
    let transformer: Box<dyn do_context_shield_plugin_api::Transformer> =
        match config.transformer.as_str() {
            "process" => Box::new(ProcessTransformer::from_selection(
                config.transformer_process.as_ref(),
                timeout,
            )?),
            name => do_context_shield_plugin_registry::transformer(name)?,
        };
    let judge: Option<Box<dyn do_context_shield_plugin_api::SemanticJudge>> =
        match config.judge.as_deref() {
            Some("process") => Some(Box::new(ProcessJudge::from_selection(
                config.judge_process.as_ref(),
                timeout,
            )?)),
            Some(name) => Some(do_context_shield_plugin_registry::judge(name)?),
            None => None,
        };
    let pipeline = PrivacyPipeline::new(detector, policy, transformer, vault);
    let pipeline = match judge {
        Some(judge) => pipeline.with_judge(judge),
        None => pipeline,
    };
    let mut pipeline = match audit {
        Some(audit) => pipeline.with_audit_sink(audit),
        None => pipeline,
    };
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    transport::serve(
        &mut pipeline,
        config.tools,
        &config.context,
        &mut input,
        &mut output,
        DEFAULT_MAX_REQUEST_BYTES,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_set_parses_lists_and_rejects_unknown_names() {
        assert_eq!(ToolSet::parse("all"), Ok(ToolSet::all()));
        let partial = match ToolSet::parse("sanitize, forget") {
            Ok(set) => set,
            Err(error) => panic!("cannot parse tool set: {error}"),
        };
        assert!(partial.contains(ToolName::Sanitize));
        assert!(partial.contains(ToolName::Forget));
        assert!(!partial.contains(ToolName::Restore));
        assert!(!partial.contains(ToolName::Inspect));
        assert!(ToolSet::parse("nope").is_err());
        assert!(ToolSet::parse("").is_err());
        let verify_only = match ToolSet::parse("verify") {
            Ok(set) => set,
            Err(error) => panic!("cannot parse tool set: {error}"),
        };
        assert!(verify_only.contains(ToolName::Verify));
        assert_eq!(ToolSet::default(), ToolSet::model_facing());
        assert!(!ToolSet::default().contains(ToolName::Restore));
        assert!(!ToolSet::default().contains(ToolName::Verify));
        assert!(ToolSet::all().contains(ToolName::Restore));
        assert!(ToolSet::all().contains(ToolName::Verify));
    }
}
