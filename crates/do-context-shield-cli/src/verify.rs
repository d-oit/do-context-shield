//! `verify`: scan stdin and report findings with a status a CI job can trust.
//!
//! Status contract: 0 for a completed scan below the threshold (including
//! `--fail-on none`), 1 when the scan completed and met the threshold, 2 for an
//! invalid invocation or configuration, and 3 when the scan or its report could
//! not complete. The report is written to stdout whenever the scan completes,
//! and it never contains a matched value.

use crate::cli::{PipelineSelection, VerifyArgs, VerifyOutput};
use crate::config::{self, CliSelection};
use crate::input;
use crate::pipeline::inspect_pipeline;
use crate::status::{ExitStatus, Failure};
use do_context_shield_plugin_api::is_secret_kind;
use std::io::{self, Write};

/// Run one `verify` invocation and return the status the process reports.
///
/// # Errors
///
/// Returns [`Failure`] with status 2 for an invalid detector or configuration
/// selection, and status 3 when the detector cannot be built, stdin cannot be
/// read as UTF-8, detection fails, or the report cannot be written.
pub(crate) fn run(args: VerifyArgs, config: &config::Config) -> Result<ExitStatus, Failure> {
    let resolved = config::resolve(
        &CliSelection {
            detector: args.detector,
            pipeline: PipelineSelection::default(),
            vault: crate::cli::VaultSelection::default(),
            vault_file: None,
            vault_key_file: None,
            audit_file: None,
            audit_max_records: None,
            audit_max_bytes: None,
            vault_ttl_seconds: None,
            context: crate::cli::ContextArgs::default(),
            process: args.process,
        },
        config,
    );
    // `verify` runs the detector chain only, exactly like `inspect`: no
    // transformation, no vault state, and no audit record.
    let pipeline = inspect_pipeline(&resolved).map_err(Failure::incomplete)?;
    let input = input::read_stdin().map_err(Failure::incomplete)?;
    let entities = pipeline
        .inspect(&input)
        .map_err(|error| Failure::incomplete(error.to_string()))?;
    let secrets_present = entities.iter().any(|entity| is_secret_kind(&entity.kind));
    let failed = match args.fail_on.as_str() {
        "any" => !entities.is_empty(),
        "none" => false,
        _ => secrets_present,
    };
    write_report(&VerifyOutput {
        entities,
        secrets_present,
        fail_on: args.fail_on,
        failed,
    })
    .map_err(Failure::incomplete)?;
    Ok(if failed {
        ExitStatus::Failed
    } else {
        ExitStatus::Clean
    })
}

/// Write the value-free report and flush it.
///
/// # Errors
///
/// Returns an error when stdout cannot accept the report: an unwritable stream
/// must never look like a clean scan.
fn write_report(report: &VerifyOutput) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdout = io::stdout();
    serde_json::to_writer_pretty(&mut stdout, report)?;
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}
