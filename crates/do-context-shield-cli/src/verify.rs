//! `verify`: scan stdin or a file tree and report findings with a status a CI
//! job can trust.
//!
//! Status contract: 0 for a completed scan below the threshold (including
//! `--fail-on none`), 1 when the scan completed and met the threshold, 2 for an
//! invalid invocation or configuration, and 3 when the scan or its report could
//! not complete. Incomplete coverage (a binary or oversized candidate the
//! walker skipped) is status 3 even under `none`. A report is written whenever
//! the scan completes, and it never contains a matched value.

use crate::cli::{PipelineSelection, VerifyArgs, VerifyOutput};
use crate::config::{self, CliSelection};
use crate::input::{self, InputKind, Selection};
use crate::pipeline::inspect_pipeline;
use crate::status::{ExitStatus, Failure};
use do_context_shield_core::{EntitySummary, PrivacyPipeline};
use do_context_shield_plugin_api::is_secret_kind;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{self, Write};

/// One scanned document in a `--path` report.
#[derive(Serialize)]
struct FileReport {
    /// Stable 1-based identifier in the report's sorted order.
    id: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    findings: BTreeMap<String, usize>,
    total: usize,
    secrets_present: bool,
    failed: bool,
}

/// One candidate the walker excluded from the selected set.
#[derive(Serialize)]
struct SkippedReport {
    /// Identifier continuing the scanned order.
    id: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    /// `binary` or `oversized`; never a value or a size.
    reason: &'static str,
}

/// Aggregate counts over the scanned documents.
#[derive(Serialize)]
struct Totals {
    files: usize,
    findings: usize,
    secrets_present: bool,
    failed: bool,
    skipped: usize,
}

/// How much of the selection this report covers.
#[derive(Serialize)]
struct Coverage {
    /// False when a selected candidate was skipped or could not be read.
    complete: bool,
    /// Documents plus skipped candidates the selection included.
    selected: usize,
    /// Documents actually scanned.
    scanned: usize,
}

/// The `verify --path` report: per-file counts, secret flags, and totals.
#[derive(Serialize)]
struct PathReport {
    files: Vec<FileReport>,
    skipped: Vec<SkippedReport>,
    totals: Totals,
    coverage: Coverage,
    fail_on: String,
    /// Whether the gate failed for at least one scanned document.
    failed: bool,
}

/// Run one `verify` invocation and return the status the process reports.
///
/// # Errors
///
/// Returns status 3 when the detector cannot be built, the input cannot be
/// selected or decoded, detection fails, or the report cannot be written.
pub(crate) fn run(args: VerifyArgs, config: &config::Config) -> Result<ExitStatus, Failure> {
    let VerifyArgs {
        detector,
        process,
        fail_on,
        path_input,
        redact_paths,
    } = args;
    let resolved = config::resolve(
        &CliSelection {
            detector,
            pipeline: PipelineSelection::default(),
            vault: crate::cli::VaultSelection::default(),
            vault_file: None,
            vault_key_file: None,
            audit_file: None,
            audit_max_records: None,
            audit_max_bytes: None,
            vault_ttl_seconds: None,
            context: crate::cli::ContextArgs::default(),
            process,
        },
        config,
    );
    // `verify` runs the detector chain only, exactly like `inspect`: no
    // transformation, no vault state, and no audit record.
    let pipeline = inspect_pipeline(&resolved).map_err(Failure::incomplete)?;
    let selection = input::select(&path_input)
        .map_err(|error| Failure::incomplete(error.render(redact_paths)))?;
    if selection.kind == InputKind::Stdin {
        return scan_stdin(&pipeline, &selection, &fail_on);
    }
    scan_path(&pipeline, &selection, &fail_on, redact_paths)
}

/// Scan the stdin payload and write the established single-document report.
fn scan_stdin(
    pipeline: &PrivacyPipeline,
    selection: &Selection,
    fail_on: &str,
) -> Result<ExitStatus, Failure> {
    let Some(file) = selection.files.first() else {
        return Err(Failure::incomplete("no stdin document was read"));
    };
    let entities = detect(pipeline, &file.display, &file.content)?;
    let secrets_present = entities.iter().any(|entity| is_secret_kind(&entity.kind));
    let failed = threshold_met(fail_on, &entities, secrets_present);
    write_report(&VerifyOutput {
        entities,
        secrets_present,
        fail_on: fail_on.to_owned(),
        failed,
    })
    .map_err(Failure::incomplete)?;
    Ok(if failed {
        ExitStatus::Failed
    } else {
        ExitStatus::Clean
    })
}

/// Scan every selected document and write the per-file report.
///
/// Documents are scanned independently and reported in the walker's sorted
/// order, so a report is deterministic. A skipped candidate makes the coverage
/// incomplete, which no `--fail-on` setting can turn into a passing status.
fn scan_path(
    pipeline: &PrivacyPipeline,
    selection: &Selection,
    fail_on: &str,
    redact_paths: bool,
) -> Result<ExitStatus, Failure> {
    // Skip warnings use report ids under `--redact-paths`, never a path.
    input::warn_skipped(
        &selection.skipped,
        redact_paths.then_some(selection.files.len()),
    );
    let mut files = Vec::with_capacity(selection.files.len());
    let mut totals = Totals {
        files: 0,
        findings: 0,
        secrets_present: false,
        failed: false,
        skipped: selection.skipped.len(),
    };
    for (index, file) in selection.files.iter().enumerate() {
        let display = report_path(&file.display, redact_paths)
            .unwrap_or_else(|| format!("document {}", index + 1));
        let entities = detect(pipeline, &display, &file.content)?;
        let secrets_present = entities.iter().any(|entity| is_secret_kind(&entity.kind));
        let failed = threshold_met(fail_on, &entities, secrets_present);
        totals.files += 1;
        totals.findings += entities.len();
        totals.secrets_present |= secrets_present;
        totals.failed |= failed;
        files.push(FileReport {
            id: index + 1,
            path: report_path(&file.display, redact_paths),
            findings: count_kinds(&entities),
            total: entities.len(),
            secrets_present,
            failed,
        });
    }
    let scanned = selection.files.len();
    let skipped: Vec<SkippedReport> = selection
        .skipped
        .iter()
        .enumerate()
        .map(|(index, candidate)| SkippedReport {
            id: scanned + index + 1,
            path: report_path(&candidate.display, redact_paths),
            reason: candidate.reason.label(),
        })
        .collect();
    let complete = skipped.is_empty();
    let failed = totals.failed;
    let report = PathReport {
        files,
        coverage: Coverage {
            complete,
            selected: scanned + selection.skipped.len(),
            scanned,
        },
        skipped,
        totals,
        fail_on: fail_on.to_owned(),
        failed,
    };
    write_report(&report).map_err(Failure::incomplete)?;
    Ok(if !complete {
        ExitStatus::Incomplete
    } else if report.failed {
        ExitStatus::Failed
    } else {
        ExitStatus::Clean
    })
}

/// Whether the configured threshold is met for one document.
fn threshold_met(fail_on: &str, entities: &[EntitySummary], secrets_present: bool) -> bool {
    match fail_on {
        "any" => !entities.is_empty(),
        "none" => false,
        _ => secrets_present,
    }
}

/// Counts by entity kind; kinds sort deterministically through `BTreeMap`.
fn count_kinds(entities: &[EntitySummary]) -> BTreeMap<String, usize> {
    let mut findings = BTreeMap::new();
    for entity in entities {
        *findings.entry(entity.kind.clone()).or_default() += 1;
    }
    findings
}

/// The `path` field of a report entry, omitted when paths are redacted.
fn report_path(display: &str, redact_paths: bool) -> Option<String> {
    if redact_paths {
        None
    } else {
        Some(display.to_owned())
    }
}

/// Detect one document, prefixing a failure with its display path.
fn detect(
    pipeline: &PrivacyPipeline,
    display: &str,
    content: &str,
) -> Result<Vec<EntitySummary>, Failure> {
    pipeline
        .inspect(content)
        .map_err(|error| Failure::incomplete(format!("{display}: {error}")))
}

/// Write the value-free report and flush it.
///
/// # Errors
///
/// Returns an error when stdout cannot accept the report: an unwritable stream
/// must never look like a clean scan.
fn write_report(report: &impl Serialize) -> Result<(), Box<dyn std::error::Error>> {
    let mut stdout = io::stdout();
    serde_json::to_writer_pretty(&mut stdout, report)?;
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}
