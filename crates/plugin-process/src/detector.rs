//! `Detector` over the newline-delimited JSON protocol.
//!
//! One-shot request: `{"method":"detect","input":"..."}`. Response:
//! `{"entities":[{"kind","start","end","value?","confidence?"}]}`.
//!
//! Persistent mode adds a `request_id` to every request and response and
//! negotiates the `detect` capability through a `hello` handshake at spawn;
//! see [`crate::worker`] for the envelope contract.

use crate::protocol;
use crate::worker::PersistentWorker;
use crate::{ProcessCommand, ProcessConfig};
use do_context_shield_plugin_api::{Detector, DetectorError, Entity, resolve_overlaps};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::Duration;

/// Guidance returned when no detector executable is configured.
const NO_COMMAND: &str =
    "process detector unavailable (no executable configured); pass `--detector-program <path>`";

/// Capability name confirmed in the persistent-mode `hello` handshake.
const CAPABILITY: &str = "detect";

/// Detector that delegates to a local executable over the NDJSON protocol.
pub struct ProcessDetector {
    config: ProcessConfig,
    worker: Mutex<Option<PersistentWorker>>,
}

impl ProcessDetector {
    /// Build a detector from an explicit config.
    #[must_use]
    pub fn new(config: ProcessConfig) -> Self {
        Self {
            config,
            worker: Mutex::new(None),
        }
    }

    /// Current configuration.
    #[must_use]
    pub fn config(&self) -> &ProcessConfig {
        &self.config
    }

    /// Build a detector from an adapter selection.
    ///
    /// # Errors
    ///
    /// Returns [`DetectorError`] when no executable is configured, so a
    /// missing selection fails at startup instead of on the first call.
    pub fn from_selection(
        command: Option<&ProcessCommand>,
        timeout: Duration,
    ) -> Result<Self, DetectorError> {
        let command = command
            .filter(|command| !command.program.is_empty())
            .ok_or_else(|| DetectorError::Message(NO_COMMAND.to_owned()))?;
        Ok(Self::new(
            ProcessConfig::with_command(command.clone()).with_timeout(timeout),
        ))
    }

    /// Detect through the persistent worker, spawning it on first use.
    fn detect_persistent(&self, input: &str) -> Result<Vec<Entity>, DetectorError> {
        let Some(command) = self
            .config
            .command
            .as_ref()
            .filter(|command| !command.program.is_empty())
        else {
            return Err(DetectorError::Message(NO_COMMAND.to_owned()));
        };
        let mut guard = self.worker.lock().map_err(|_| {
            DetectorError::Message("process detector worker lock was poisoned".to_owned())
        })?;
        if guard.is_none() {
            let worker = PersistentWorker::spawn(
                "detector",
                &command.program,
                &command.args,
                CAPABILITY,
                self.config.timeout,
            )
            .map_err(DetectorError::Message)?;
            *guard = Some(worker);
        }
        let Some(worker) = guard.as_mut() else {
            return Err(DetectorError::Message(
                "process detector worker was not initialized".to_owned(),
            ));
        };
        let response: Response = worker
            .request("detect", &PersistentRequest { input })
            .map_err(DetectorError::Message)?;
        validate_response(input, &response)
    }

    /// Detect through the one-shot driver (one child per call).
    fn detect_oneshot(&self, input: &str) -> Result<Vec<Entity>, DetectorError> {
        let Some(command) = self
            .config
            .command
            .as_ref()
            .filter(|command| !command.program.is_empty())
        else {
            return Err(DetectorError::Message(NO_COMMAND.to_owned()));
        };
        let request = protocol::encode(
            "detector",
            &Request {
                method: "detect",
                input,
            },
        )
        .map_err(DetectorError::Message)?;
        let line = protocol::run_child(
            "detector",
            &command.program,
            &command.args,
            request,
            self.config.timeout,
        )
        .map_err(DetectorError::Message)?;
        let response: Response =
            protocol::decode("detector", &line).map_err(DetectorError::Message)?;
        validate_response(input, &response)
    }
}

impl Default for ProcessDetector {
    fn default() -> Self {
        Self::new(ProcessConfig::default())
    }
}

impl Drop for ProcessDetector {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.worker.lock()
            && let Some(mut worker) = guard.take()
        {
            let _ = worker.close();
        }
    }
}

impl Detector for ProcessDetector {
    /// Run the configured child and return its validated entities.
    ///
    /// # Errors
    ///
    /// Returns [`DetectorError`] when no command is configured, the child
    /// cannot be started, no response arrives within the configured timeout, or
    /// the response violates the protocol contract.
    fn detect(&self, input: &str) -> Result<Vec<Entity>, DetectorError> {
        if self.config.persistent {
            self.detect_persistent(input)
        } else {
            self.detect_oneshot(input)
        }
    }
}

/// Validate the detector response shared by both execution modes.
fn validate_response(input: &str, response: &Response) -> Result<Vec<Entity>, DetectorError> {
    if response.entities.is_empty() && response.text.is_none() {
        return Err(DetectorError::Message(
            "process detector returned zero entities without completion text signal".to_owned(),
        ));
    }
    Ok(resolve_overlaps(validate_entities(
        input,
        &response.entities,
    )?))
}

/// Request written as one JSON line on the child's stdin in one-shot mode.
#[derive(Serialize)]
struct Request<'a> {
    method: &'static str,
    input: &'a str,
}

/// Request body sent through the persistent worker (which adds `request_id`
/// and `method` to the envelope).
#[derive(Serialize)]
struct PersistentRequest<'a> {
    input: &'a str,
}

/// Response read as one JSON line from the child's stdout.
#[derive(Deserialize)]
struct Response {
    entities: Vec<WireEntity>,
    #[serde(default)]
    text: Option<String>,
}

/// One entity as reported by the child, before validation.
#[derive(Deserialize)]
struct WireEntity {
    kind: String,
    start: usize,
    end: usize,
    #[serde(default)]
    value: Option<String>,
    #[serde(default = "certain")]
    confidence: f32,
}

/// Default confidence for a child that does not report one.
fn certain() -> f32 {
    1.0
}

/// Validate reported entities against the exact input and convert them to
/// pipeline entities.
///
/// Unlike a model backend, a process plugin is a programming contract, so
/// violations fail loudly instead of being dropped silently. Messages name the
/// kind and span only, never a reported value.
fn validate_entities(input: &str, wire: &[WireEntity]) -> Result<Vec<Entity>, DetectorError> {
    let mut entities = Vec::with_capacity(wire.len());
    for reported in wire {
        let kind = reported.kind.trim().to_ascii_lowercase().replace(' ', "_");
        if kind.is_empty() {
            return Err(DetectorError::Message(format!(
                "process detector returned an empty kind at span {}..{}",
                reported.start, reported.end
            )));
        }
        if reported.start >= reported.end {
            return Err(invalid_span(&kind, reported.start, reported.end));
        }
        let Some(value) = input.get(reported.start..reported.end) else {
            return Err(invalid_span(&kind, reported.start, reported.end));
        };
        if let Some(reported_value) = reported.value.as_deref() {
            if reported_value != value {
                return Err(DetectorError::Message(format!(
                    "process detector value does not match input at span {}..{} for kind `{kind}`",
                    reported.start, reported.end
                )));
            }
        }
        if !(0.0..=1.0).contains(&reported.confidence) {
            return Err(DetectorError::Message(format!(
                "process detector returned confidence {} for kind `{kind}` outside 0..=1",
                reported.confidence
            )));
        }
        entities.push(Entity {
            kind,
            start: reported.start,
            end: reported.end,
            value: value.to_owned(),
            confidence: reported.confidence,
        });
    }
    Ok(entities)
}

/// Error for a span that is not a valid range of the input.
fn invalid_span(kind: &str, start: usize, end: usize) -> DetectorError {
    DetectorError::Message(format!(
        "process detector returned an invalid span {start}..{end} for kind `{kind}`"
    ))
}
