//! Execution modes over loaded documents: sanitize to a destination, per-file
//! inspect reports, and value-free check reports.

use crate::coverage::{self, Coverage, SkippedReport};
use crate::destination::{self, Target};
use crate::input::{LoadedFile, Selection};
use do_context_shield_core::{EntitySummary, PrivacyPipeline};
use do_context_shield_plugin_api::{ProcessingContext, ScopeId};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

// Re-exported so the dispatcher names one destination type.
pub(crate) use crate::destination::Destination;

/// Header prefix framing one document's sanitized content on stdout.
const HEADER_PREFIX: &str = "### do-context-shield: ";

/// Escape control characters in a file name used in a stdout header, so a name
/// cannot start a second header line.
fn escape_header_name(display: &str) -> String {
    let mut escaped = String::with_capacity(display.len());
    for ch in display.chars() {
        if ch.is_control() {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

/// Write the header line for one document in a multi-document stdout stream.
fn write_header(
    stdout: &mut io::StdoutLock<'_>,
    index: usize,
    file: &LoadedFile,
    named_headers: bool,
) -> io::Result<()> {
    if named_headers {
        writeln!(
            stdout,
            "{HEADER_PREFIX}{}",
            escape_header_name(&file.display)
        )
    } else {
        writeln!(stdout, "{HEADER_PREFIX}document {}", index + 1)
    }
}

/// Per-file finding counts; kinds sort deterministically via `BTreeMap`.
#[derive(Serialize)]
struct CheckFile {
    /// Stable 1-based identifier in the report's sorted order.
    id: usize,
    path: String,
    findings: BTreeMap<String, usize>,
    total: usize,
}

/// The `sanitize --check` report: categories and counts, never values.
#[derive(Serialize)]
struct CheckReport {
    files: Vec<CheckFile>,
    skipped: Vec<SkippedReport>,
    coverage: Coverage,
}

/// Per-file detected entities (kind, byte span, confidence; no values).
#[derive(Serialize)]
struct InspectFile {
    /// Stable 1-based identifier in the report's sorted order.
    id: usize,
    path: String,
    entities: Vec<EntitySummary>,
}

/// The `inspect --path` report.
#[derive(Serialize)]
struct InspectReport {
    files: Vec<InspectFile>,
    skipped: Vec<SkippedReport>,
    coverage: Coverage,
}

/// Sanitize every document in one session scope, writing per `destination`.
///
/// The complete destination plan is resolved before the first document is
/// transformed, so a destination that aliases a source, overlaps the input
/// tree, or duplicates another target fails while every file is still intact.
/// Documents are then processed in their loaded (sorted) order, so repeated
/// values across files mint one shared placeholder per session. Each document
/// commits atomically (staged next to its target, then renamed). A failing
/// document aborts the run with a non-zero exit: documents already committed
/// hold sanitized content only, and later sources stay untouched.
///
/// # Errors
///
/// Returns an error when the destination plan is rejected, when the pipeline
/// fails for any document (prefixed with that document's display path), or
/// when a target cannot be written.
pub(crate) fn sanitize_files(
    pipeline: &mut PrivacyPipeline,
    scope: &ScopeId,
    context: &ProcessingContext,
    files: &[LoadedFile],
    destination: Destination<'_>,
    source_root: Option<&Path>,
    named_headers: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let targets = destination::plan(files, destination, source_root)?;
    if let Destination::Dir(root) = destination {
        fs::create_dir_all(root).map_err(|error| {
            format!("cannot create output directory {}: {error}", root.display())
        })?;
    }
    let multi = files.len() > 1;
    let stdout = io::stdout();
    let mut stdout = stdout.lock();
    for (index, (file, target)) in files.iter().zip(&targets).enumerate() {
        let result = pipeline
            .sanitize(scope, &file.content, context)
            .map_err(|error| format!("{}: {error}", file.display))?;
        match target {
            Target::Stdout => {
                if multi {
                    if index > 0 {
                        writeln!(stdout)?;
                    }
                    write_header(&mut stdout, index, file, named_headers)?;
                }
                write!(stdout, "{}", result.text)?;
                stdout.flush()?;
            }
            Target::InPlace => destination::commit(&file.path, &result.text)?,
            Target::File(target) => {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
                }
                destination::commit(target, &result.text)?;
            }
        }
    }
    Ok(())
}

/// Report per-file detected entities for `inspect --path` as JSON.
///
/// # Errors
///
/// Returns an error when detection fails for any document or the report
/// cannot be written to stdout.
pub(crate) fn inspect_files(
    pipeline: &PrivacyPipeline,
    selection: &Selection,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut report_files = Vec::with_capacity(selection.files.len());
    for (index, file) in selection.files.iter().enumerate() {
        let entities = detect(pipeline, file)?;
        report_files.push(InspectFile {
            id: index + 1,
            path: file.display.clone(),
            entities,
        });
    }
    let (coverage, skipped) = coverage::summarize(selection, false);
    serde_json::to_writer_pretty(
        io::stdout(),
        &InspectReport {
            files: report_files,
            skipped,
            coverage,
        },
    )?;
    println!();
    Ok(())
}

/// Report per-file finding categories and counts for `sanitize --check`.
///
/// The report never contains values, never transforms text, and never writes
/// a vault mapping.
///
/// # Errors
///
/// Returns an error when detection fails for any document or the report
/// cannot be written to stdout.
pub(crate) fn check_files(
    pipeline: &PrivacyPipeline,
    selection: &Selection,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut report_files = Vec::with_capacity(selection.files.len());
    for (index, file) in selection.files.iter().enumerate() {
        let entities = detect(pipeline, file)?;
        let mut findings: BTreeMap<String, usize> = BTreeMap::new();
        for entity in &entities {
            *findings.entry(entity.kind.clone()).or_default() += 1;
        }
        let total = entities.len();
        report_files.push(CheckFile {
            id: index + 1,
            path: file.display.clone(),
            findings,
            total,
        });
    }
    let (coverage, skipped) = coverage::summarize(selection, false);
    serde_json::to_writer_pretty(
        io::stdout(),
        &CheckReport {
            files: report_files,
            skipped,
            coverage,
        },
    )?;
    println!();
    Ok(())
}

/// Detect one document, prefixing failures with its display path.
///
/// # Errors
///
/// Returns the pipeline's detection error, never containing matched text.
fn detect(
    pipeline: &PrivacyPipeline,
    file: &LoadedFile,
) -> Result<Vec<EntitySummary>, Box<dyn std::error::Error>> {
    pipeline
        .inspect(&file.content)
        .map_err(|error| format!("{}: {error}", file.display).into())
}
