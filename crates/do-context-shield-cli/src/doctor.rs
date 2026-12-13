//! CLI flow and stable output for detector readiness reports.

use crate::cli::DoctorArgs;
use crate::config::{self, CliSelection};
use serde::Serialize;
use std::io::{self, Write};

/// One `doctor` report: stable fields for scripts, fixed guidance only.
#[derive(Serialize)]
struct DoctorReport {
    detector: String,
    available: bool,
    reason_code: &'static str,
    guidance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    layout: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    intra_threads: Option<usize>,
}

/// A readiness report for a built-in detector that needs no probe: always
/// ready, with the given guidance.
fn ready_report(detector: String, guidance: &str) -> DoctorReport {
    DoctorReport {
        detector,
        available: true,
        reason_code: "ready",
        guidance: guidance.to_owned(),
        layout: None,
        max_tokens: None,
        intra_threads: None,
    }
}

/// Build the readiness report for one resolved detector selection.
///
/// `hybrid` is reported through its `GLiNER2` half: it is ready only when a
/// model is loadable, so a missing model never looks like a working
/// regex-only scan. `process` is configuration-only (the probe does not run
/// the executable). No input text is read and no path is printed.
fn doctor_report(resolved: &config::Resolved) -> DoctorReport {
    let detector = resolved.detector.clone();
    match detector.as_str() {
        "regex" => ready_report(
            detector,
            "built-in regex detector; selected structured PII/credential formats only",
        ),
        "entropy" => ready_report(
            detector,
            "built-in entropy detector; high-entropy credential shapes outside the known pattern set",
        ),
        "decode" => ready_report(
            detector,
            "built-in decode detector; regex over the raw input plus single-level hex/Base64/percent decodes",
        ),
        "extended" => ready_report(
            detector,
            "built-in extended detector; regex over the raw input, its single-level hex/Base64/percent decodes, and high-entropy credential shapes in one pass",
        ),
        "process" => {
            let configured = resolved
                .detector_process
                .as_ref()
                .is_some_and(|command| !command.program.is_empty());
            DoctorReport {
                detector,
                available: configured,
                reason_code: if configured {
                    "ready"
                } else {
                    "not_configured"
                },
                guidance: if configured {
                    "local detector executable configured; doctor checks configuration only and does not run it"
                        .to_owned()
                } else {
                    "set `--detector-program` (and repeat `--detector-arg` as needed) or configure `[process_plugins.detector]`"
                        .to_owned()
                },
                layout: None,
                max_tokens: None,
                intra_threads: None,
            }
        }
        "gliner2" | "hybrid" => {
            use do_context_shield_detector_gliner2::{Gliner2Config, probe};
            let base = match resolved.model_dir.clone() {
                Some(dir) => Gliner2Config::with_model_dir(dir),
                None => Gliner2Config::default(),
            };
            let config = match (resolved.model_max_tokens, resolved.model_threads) {
                (None, None) => base,
                (max_tokens, threads) => {
                    let max_tokens = max_tokens.unwrap_or(base.max_tokens);
                    let threads = threads.unwrap_or(base.intra_threads);
                    base.with_limits(max_tokens, threads)
                }
            };
            let report = probe(&config);
            let guidance = if detector == "hybrid" && !report.available {
                format!(
                    "hybrid needs a loadable GLiNER2 model; regex alone is not a hybrid result. {}",
                    report.guidance
                )
            } else {
                report.guidance.to_owned()
            };
            DoctorReport {
                detector,
                available: report.available,
                reason_code: report.code.as_str(),
                guidance,
                layout: report
                    .layout
                    .map(do_context_shield_detector_gliner2::ModelLayout::as_str),
                max_tokens: Some(report.max_tokens),
                intra_threads: Some(report.intra_threads),
            }
        }
        other => DoctorReport {
            detector: other.to_owned(),
            available: false,
            reason_code: "unknown_detector",
            guidance: "expected `regex`, `entropy`, `decode`, `extended`, `gliner2`, `hybrid`, or `process`"
                .to_owned(),
            layout: None,
            max_tokens: None,
            intra_threads: None,
        },
    }
}

/// Report detector readiness without reading stdin or running a scan.
///
/// Exits 0 when the selected detector is ready and 1 when it is not, so a
/// preflight can gate routing private content through the pipeline. The
/// structured report carries a stable `reason_code`; failures are categories,
/// never paths, model contents, or raw metadata.
///
/// # Errors
///
/// Returns an error only when the report cannot be serialized or stdout cannot
/// be flushed.
pub fn run(args: DoctorArgs, config: &config::Config) -> Result<(), Box<dyn std::error::Error>> {
    let resolved = config::resolve(
        &CliSelection {
            detector: args.detector,
            process: args.process,
            ..CliSelection::default()
        },
        config,
    );
    let report = doctor_report(&resolved);
    if args.format == "json" {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        println!("detector: {}", report.detector);
        println!("available: {}", report.available);
        println!("reason_code: {}", report.reason_code);
        println!("guidance: {}", report.guidance);
        if let Some(layout) = report.layout {
            println!("layout: {layout}");
        }
        if let Some(max_tokens) = report.max_tokens {
            println!("max_tokens: {max_tokens}");
        }
        if let Some(intra_threads) = report.intra_threads {
            println!("intra_threads: {intra_threads}");
        }
    }
    io::stdout().flush()?;
    if !report.available {
        std::process::exit(1);
    }
    Ok(())
}
