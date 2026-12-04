//! Execution modes over loaded documents: sanitize to a destination, per-file
//! inspect reports, and value-free check reports.

use crate::input::LoadedFile;
use do_context_shield_core::{EntitySummary, PrivacyPipeline};
use do_context_shield_plugin_api::{ProcessingContext, ScopeId};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Where sanitized content is written.
#[derive(Clone, Copy)]
pub(crate) enum Destination<'a> {
    /// stdout; multiple documents are framed with path headers.
    Stdout,
    /// One target file for an explicit file input.
    File(&'a Path),
    /// A target directory for a directory input; each document lands at
    /// `<target>/<relative path>`.
    Dir(&'a Path),
    /// Rewrite each input file with its sanitized content.
    InPlace,
}

/// Header prefix framing one document's sanitized content on stdout.
const HEADER_PREFIX: &str = "### do-context-shield: ";

/// Per-file finding counts; kinds sort deterministically via `BTreeMap`.
#[derive(Serialize)]
struct CheckFile {
    path: String,
    findings: BTreeMap<String, usize>,
    total: usize,
}

/// The `sanitize --check` report: categories and counts, never values.
#[derive(Serialize)]
struct CheckReport {
    files: Vec<CheckFile>,
}

/// Per-file detected entities (kind, byte span, confidence; no values).
#[derive(Serialize)]
struct InspectFile {
    path: String,
    entities: Vec<EntitySummary>,
}

/// The `inspect --path` report.
#[derive(Serialize)]
struct InspectReport {
    files: Vec<InspectFile>,
}

/// Sanitize every document in one session scope, writing per `destination`.
///
/// Documents are processed in their loaded (sorted) order, so repeated values
/// across files mint one shared placeholder per session. A failing document
/// aborts the run with a non-zero exit; already written documents hold
/// sanitized content only, and unwritten sources stay untouched.
///
/// # Errors
///
/// Returns an error when the pipeline fails for any document (prefixed with
/// that document's display path), or when a destination cannot be written.
pub(crate) fn sanitize_files(
    pipeline: &mut PrivacyPipeline,
    scope: &ScopeId,
    context: &ProcessingContext,
    files: &[LoadedFile],
    destination: Destination<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Destination::Dir(root) = destination {
        fs::create_dir_all(root).map_err(|error| {
            format!("cannot create output directory {}: {error}", root.display())
        })?;
    }
    let multi = files.len() > 1;
    let mut stdout = io::stdout();
    for (index, file) in files.iter().enumerate() {
        let result = pipeline
            .sanitize(scope, &file.content, context)
            .map_err(|error| format!("{}: {error}", file.display))?;
        match destination {
            Destination::Stdout => {
                if multi {
                    if index > 0 {
                        writeln!(stdout)?;
                    }
                    writeln!(stdout, "{HEADER_PREFIX}{}", file.display)?;
                }
                write!(stdout, "{}", result.text)?;
                stdout.flush()?;
            }
            Destination::InPlace => {
                fs::write(&file.path, &result.text)
                    .map_err(|error| format!("cannot rewrite {}: {error}", file.path.display()))?;
            }
            Destination::File(target) => {
                fs::write(target, &result.text)
                    .map_err(|error| format!("cannot write {}: {error}", target.display()))?;
            }
            Destination::Dir(root) => {
                let target = root.join(&file.display);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
                }
                fs::write(&target, &result.text)
                    .map_err(|error| format!("cannot write {}: {error}", target.display()))?;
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
    files: &[LoadedFile],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut report_files = Vec::with_capacity(files.len());
    for file in files {
        let entities = detect(pipeline, file)?;
        report_files.push(InspectFile {
            path: file.display.clone(),
            entities,
        });
    }
    serde_json::to_writer_pretty(
        io::stdout(),
        &InspectReport {
            files: report_files,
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
    files: &[LoadedFile],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut report_files = Vec::with_capacity(files.len());
    for file in files {
        let entities = detect(pipeline, file)?;
        let mut findings: BTreeMap<String, usize> = BTreeMap::new();
        for entity in &entities {
            *findings.entry(entity.kind.clone()).or_default() += 1;
        }
        let total = entities.len();
        report_files.push(CheckFile {
            path: file.display.clone(),
            findings,
            total,
        });
    }
    serde_json::to_writer_pretty(
        io::stdout(),
        &CheckReport {
            files: report_files,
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
