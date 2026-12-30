//! Local privacy boundary CLI: sanitize, restore, inspect, and canary checks over stdin/stdout.

use clap::Parser;
use cli::{
    Cli, Command, ConfigArgs, ContextArgs, DetectorSelection, ForgetArgs, InspectArgs,
    InspectOutput, McpArgs, PipelineSelection, RestoreArgs, SanitizeArgs, VaultArgs,
    VaultSelection,
};
use do_context_shield_core::canary::{canary_marker, verify_canary};
use do_context_shield_plugin_api::ScopeId;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

mod canary_key;
mod cli;
mod config;
mod coverage;
mod destination;
mod doctor;
mod explain;
mod file_commands;
mod input;
mod path_mode;
mod pipeline;
mod status;
mod verify;

use input::InputKind;
use pipeline::{build_pipeline, inspect_pipeline, vault_pipeline};
use status::{ExitStatus, Failure};

/// Run one subcommand against the merged configuration.
///
/// # Errors
///
/// Returns the failing command's error together with the status it reports;
/// every command except `verify` reports the established status 1.
fn run_simple(command: Command, config: &config::Config) -> Result<ExitStatus, Failure> {
    match command {
        Command::Sanitize(args) => run_sanitize(args, config)?,
        Command::Restore(args) => run_restore(args, config)?,
        Command::Inspect(args) => run_inspect(args, config)?,
        Command::Verify(args) => return verify::run(args, config),
        Command::ExplainPolicy(args) => explain::run(args, config)?,
        Command::Forget(args) => run_forget(args, config)?,
        Command::McpStdio(args) => run_mcp(args, config)?,
        Command::Doctor(args) => doctor::run(args, config)?,
        Command::Config(args) => run_config(args, config)?,
        Command::CreateKey(args) => file_commands::create_key(&args)?,
        Command::EncryptVault(args) => file_commands::encrypt_vault(&args)?,
        Command::VerifyCanary(args) => run_verify_canary(&args)?,
        Command::VerifyAudit(args) => file_commands::verify_audit(&args)?,
    }
    io::stdout().flush().map_err(Failure::failed)?;
    Ok(ExitStatus::Clean)
}

fn run_sanitize(
    args: SanitizeArgs,
    config: &config::Config,
) -> Result<(), Box<dyn std::error::Error>> {
    let canary_key_file = args.canary_key_file.clone();
    let VaultArgs {
        session,
        vault_file,
        vault_key_file,
        store,
    } = args.vault;
    let scope = ScopeId(session);
    let resolved = config::resolve(
        &config::CliSelection {
            detector: args.detector,
            pipeline: args.pipeline,
            vault: store,
            vault_file,
            vault_key_file,
            audit_file: args.audit.audit_file,
            audit_max_records: args.audit.audit_max_records,
            audit_max_bytes: args.audit.audit_max_bytes,
            vault_ttl_seconds: None,
            context: args.context,
            process: args.process,
        },
        config,
    );
    let selection =
        input::select(&args.path_input).map_err(|error| error.render(args.redact_paths))?;
    input::warn_skipped(
        &selection.skipped,
        args.redact_paths.then_some(selection.files.len()),
    );
    let kind = selection.kind;
    if args.path_output.check {
        // Check is detection-only: it must not open vault/audit state or build
        // policy, transformer, and judge plugins that this path never invokes.
        let pipeline = inspect_pipeline(&resolved)?;
        return path_mode::check_files(&pipeline, &selection, args.redact_paths);
    }
    // Prepare the canary marker before building the pipeline or writing any
    // output: a missing, malformed, or over-permissive key must fail before a
    // vault or audit record can be created and before sanitized text leaves.
    let canary = canary_key_file
        .as_deref()
        .map(|path| -> Result<String, Box<dyn std::error::Error>> {
            let key = canary_key::read_canary_key(path)?;
            Ok(canary_marker(&key, &scope)?)
        })
        .transpose()?;
    let mut pipeline = build_pipeline(&resolved)?;
    let context = resolved.to_context();
    let destination = if args.path_output.in_place {
        path_mode::Destination::InPlace
    } else if let Some(output) = &args.path_output.output {
        if kind == InputKind::Dir {
            path_mode::Destination::Dir(output)
        } else {
            path_mode::Destination::File(output)
        }
    } else {
        path_mode::Destination::Stdout
    };
    // A directory walk carries its root so the destination plan can reject a
    // destination that overlaps the tree it is reading (issue #259).
    let source_root = match kind {
        InputKind::Dir => args.path_input.path.as_deref(),
        InputKind::Stdin | InputKind::File => None,
    };
    path_mode::sanitize_files(
        &mut pipeline,
        &scope,
        &context,
        &selection.files,
        destination,
        source_root,
        path_mode::StdoutOptions {
            named_headers: args.path_output.named_headers,
            canary: canary.as_deref(),
            redact_paths: args.redact_paths,
        },
    )?;
    Ok(())
}

/// Check stdin for a valid canary marker; fails closed when it is absent or forged.
fn run_verify_canary(args: &cli::VerifyCanaryArgs) -> Result<(), Box<dyn std::error::Error>> {
    let key = canary_key::read_canary_key(&args.canary_key_file)?;
    let input = input::read_stdin()?;
    if verify_canary(&key, &ScopeId(args.session.clone()), &input)? {
        println!("ok");
        Ok(())
    } else {
        Err("canary marker missing or invalid for this session".into())
    }
}

fn run_restore(
    args: RestoreArgs,
    config: &config::Config,
) -> Result<(), Box<dyn std::error::Error>> {
    let VaultArgs {
        session,
        vault_file,
        vault_key_file,
        store,
    } = args.vault;
    let resolved = config::resolve(
        &config::CliSelection {
            detector: DetectorSelection::default(),
            pipeline: PipelineSelection::default(),
            vault: store,
            vault_file,
            vault_key_file,
            audit_file: args.audit.audit_file,
            audit_max_records: args.audit.audit_max_records,
            audit_max_bytes: args.audit.audit_max_bytes,
            vault_ttl_seconds: None,
            context: ContextArgs::default(),
            process: args.process,
        },
        config,
    );
    // `restore` only resolves placeholders, so only the vault is taken from
    // the configuration: a broken detector/policy/transformer selection must
    // not fail it.
    let pipeline = vault_pipeline(&resolved)?;
    let input = input::read_stdin()?;
    let result = pipeline.restore(&ScopeId(session), &input)?;
    print!("{result}");
    Ok(())
}

fn run_inspect(
    args: InspectArgs,
    config: &config::Config,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolved = config::resolve(
        &config::CliSelection {
            detector: args.detector,
            pipeline: PipelineSelection::default(),
            vault: VaultSelection::default(),
            vault_file: None,
            vault_key_file: None,
            audit_file: None,
            audit_max_records: None,
            audit_max_bytes: None,
            vault_ttl_seconds: None,
            context: ContextArgs::default(),
            process: args.process,
        },
        config,
    );
    // `inspect` only runs the detector; the other stages are defaults so a
    // broken selection for them cannot fail the command.
    let pipeline = inspect_pipeline(&resolved)?;
    let selection =
        input::select(&args.path_input).map_err(|error| error.render(args.redact_paths))?;
    input::warn_skipped(
        &selection.skipped,
        args.redact_paths.then_some(selection.files.len()),
    );
    if selection.kind == InputKind::Stdin {
        let entities = pipeline.inspect(&selection.files[0].content)?;
        serde_json::to_writer_pretty(io::stdout(), &InspectOutput { entities })?;
        println!();
        return Ok(());
    }
    path_mode::inspect_files(&pipeline, &selection, args.redact_paths)
}

fn run_forget(args: ForgetArgs, config: &config::Config) -> Result<(), Box<dyn std::error::Error>> {
    let VaultArgs {
        session,
        vault_file,
        vault_key_file,
        store,
    } = args.vault;
    let resolved = config::resolve(
        &config::CliSelection {
            detector: DetectorSelection::default(),
            pipeline: PipelineSelection::default(),
            vault: store,
            vault_file,
            vault_key_file,
            audit_file: args.audit.audit_file,
            audit_max_records: args.audit.audit_max_records,
            audit_max_bytes: args.audit.audit_max_bytes,
            vault_ttl_seconds: None,
            context: ContextArgs::default(),
            process: args.process,
        },
        config,
    );
    // `forget` only deletes vault mappings; the other stages stay defaults.
    let mut pipeline = vault_pipeline(&resolved)?;
    pipeline.forget(&ScopeId(session))?;
    Ok(())
}

fn run_mcp(args: McpArgs, config: &config::Config) -> Result<(), Box<dyn std::error::Error>> {
    let tools = config::resolve_tools(args.tools, config)?;
    let resolved = config::resolve(
        &config::CliSelection {
            detector: args.detector,
            pipeline: args.pipeline,
            vault: args.store,
            vault_file: args.vault_file,
            vault_key_file: args.vault_key_file,
            audit_file: args.audit.audit_file,
            audit_max_records: args.audit.audit_max_records,
            audit_max_bytes: args.audit.audit_max_bytes,
            vault_ttl_seconds: args.vault_ttl_seconds,
            context: ContextArgs::default(),
            process: args.process,
        },
        config,
    );
    let context = resolved.to_context();
    do_context_shield_mcp_server::run_stdio(do_context_shield_mcp_server::ServerConfig {
        tools,
        vault_file: resolved.vault_file,
        vault_key_file: resolved.vault_key_file,
        audit_file: resolved.audit_file,
        audit_max_records: resolved.audit_max_records,
        audit_max_bytes: resolved.audit_max_bytes,
        vault: resolved.vault,
        vault_process: resolved.vault_process,
        vault_ttl_seconds: resolved.vault_ttl_seconds,
        vault_compact: resolved.vault_compact,
        detector: resolved.detector,
        model_dir: resolved.model_dir,
        model_max_tokens: resolved.model_max_tokens,
        model_threads: resolved.model_threads,
        detector_process: resolved.detector_process,
        policy: resolved.policy,
        policy_process: resolved.policy_process,
        judge: resolved.judge,
        policy_matrix: resolved.policy_matrix,
        judge_process: resolved.judge_process,
        transformer: resolved.transformer,
        transformer_process: resolved.transformer_process,
        process_timeout_ms: resolved.process_timeout_ms,
        context,
    })?;
    Ok(())
}

/// Print the effective configuration for the given selection flags.
///
/// The report never builds a plugin and never reads stdin; it lists the
/// whitelisted settings with the layer that supplied each one
/// ([`config::diag`]).
///
/// # Errors
///
/// Returns the vault-selection conflict when the flags name no consistent
/// vault, exactly as the executing commands would.
fn run_config(args: ConfigArgs, config: &config::Config) -> Result<(), Box<dyn std::error::Error>> {
    let cli = config::CliSelection {
        detector: args.detector,
        pipeline: args.pipeline,
        vault: args.store,
        vault_file: args.vault_file,
        vault_key_file: args.vault_key_file,
        audit_file: args.audit.audit_file,
        audit_max_records: args.audit.audit_max_records,
        audit_max_bytes: args.audit.audit_max_bytes,
        vault_ttl_seconds: None,
        context: args.context,
        process: args.process,
    };
    let explained = config::diag::explain(&cli, config)?;
    serde_json::to_writer_pretty(io::stdout(), &explained)?;
    println!();
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let explicit_config = cli.config;
    let is_verify = matches!(cli.command, Command::Verify(_));
    // A malformed process-plugin selection is an invocation error on every
    // command; `verify` reports it as 2 rather than a generic failure.
    if let Some(process) = cli.command.process_args() {
        if let Err(error) = process.validate() {
            return report(error, invocation_status(is_verify));
        }
    }
    match cli.command {
        // Key creation is configuration-independent and never discovers or
        // reads a project config file.
        Command::CreateKey(args) => finish(file_commands::create_key(&args)),
        command => run_configured(command, explicit_config.as_deref(), is_verify),
    }
}

/// Load and validate the configuration, then run one command.
fn run_configured(command: Command, explicit_config: Option<&Path>, is_verify: bool) -> ExitCode {
    // `mcp-stdio` runs with the client's project as its working directory, so
    // an ambient file there must not configure it.
    let loaded = if matches!(&command, Command::McpStdio(_)) {
        config::load_explicit(explicit_config)
    } else {
        config::load(explicit_config)
    };
    let config = match loaded.and_then(|config| {
        config::validate(&config)?;
        Ok(config)
    }) {
        Ok(config) => config,
        Err(error) => return report(error, invocation_status(is_verify)),
    };
    match run_simple(command, &config) {
        Ok(status) => ExitCode::from(status.code()),
        Err(failure) => report(failure.error, failure.status),
    }
}

/// Print one diagnostic and return the status it reports.
fn report(error: impl std::fmt::Display, status: ExitStatus) -> ExitCode {
    eprintln!("error: {error}");
    ExitCode::from(status.code())
}

/// A configuration or invocation error: 2 for `verify`, the established 1
/// for every other command.
fn invocation_status(is_verify: bool) -> ExitStatus {
    if is_verify {
        ExitStatus::InvalidInvocation
    } else {
        ExitStatus::Failed
    }
}

/// `create-key`'s status: 0 on success, the established 1 on failure.
fn finish(result: Result<(), Box<dyn std::error::Error>>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => report(error, ExitStatus::Failed),
    }
}
