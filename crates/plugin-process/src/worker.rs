//! Persistent worker: a long-lived child process serving correlated requests.
//!
//! Unlike the one-shot [`crate::protocol::run_child`], a `PersistentWorker`
//! keeps one child alive across many requests. Each request carries a monotonic
//! `request_id`; the response must echo the same id. Any protocol violation
//! (timeout, malformed JSON, mismatched or missing id, oversized line, EOF)
//! permanently fails the worker and terminates the process tree — the worker
//! never silently recovers or downgrades to one-shot mode.
//!
//! The wire protocol adds three methods on top of the one-shot contract:
//!
//! - `hello` (request id 0, sent once at spawn): negotiates the protocol
//!   version and the capability the host intends to use. The child must echo
//!   the same version and confirm the capability, or the spawn fails.
//! - `<method>` (request id ≥ 1): the capability's ordinary request shape plus
//!   a top-level `request_id` field. The response must echo that `request_id`.
//! - `close`: asks the child to shut down; the host terminates the process
//!   tree regardless of the answer.

use crate::protocol::{Containment, MAX_RESPONSE_BYTES};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Protocol version negotiated in the `hello` handshake.
const WORKER_PROTOCOL_VERSION: u64 = 1;

/// Request id reserved for the `hello` handshake.
const HELLO_REQUEST_ID: u64 = 0;

/// Outcome of one bounded read from the worker's stdout.
enum ReadOutcome {
    Line(String),
    Eof,
    Error(String),
}

/// A long-lived child process speaking the correlated request/response protocol.
pub(crate) struct PersistentWorker {
    child: Child,
    stdin: ChildStdin,
    line_rx: mpsc::Receiver<ReadOutcome>,
    reader: Option<JoinHandle<()>>,
    containment: Containment,
    next_id: u64,
    timeout: Duration,
    label: String,
    failed: bool,
}

impl PersistentWorker {
    /// Spawn a persistent worker and complete the `hello` handshake.
    ///
    /// # Errors
    ///
    /// Returns a message (never input text, never child output) when the child
    /// cannot be started, stdio cannot be captured, or the `hello` handshake
    /// fails — including a version mismatch or an unconfirmed capability.
    pub(crate) fn spawn(
        label: &str,
        program: &OsStr,
        args: &[OsString],
        capability: &str,
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Discarded by design: a failing plugin must not print context
            // into agent logs, so child stderr never reaches error messages.
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command
            .spawn()
            .map_err(|error| format!("process {label} failed to start: {error}"))?;
        let mut containment = Containment::new(&child);

        let Some(stdin) = child.stdin.take() else {
            containment.terminate(&mut child);
            return Err(format!("process {label} stdio was not captured"));
        };
        let Some(stdout) = child.stdout.take() else {
            containment.terminate(&mut child);
            return Err(format!("process {label} stdio was not captured"));
        };

        let (line_tx, line_rx) = mpsc::channel();
        let reader = thread::spawn(move || reader_main(stdout, line_tx));

        let mut worker = Self {
            child,
            stdin,
            line_rx,
            reader: Some(reader),
            containment,
            next_id: HELLO_REQUEST_ID + 1,
            timeout,
            label: label.to_owned(),
            failed: false,
        };

        if let Err(error) = worker.handshake(capability) {
            worker.failed = true;
            worker.terminate();
            return Err(error);
        }
        Ok(worker)
    }

    /// Send one request and wait for the correlated response.
    ///
    /// Any failure — timeout, EOF, malformed JSON, a missing or mismatched
    /// `request_id`, a schema violation — permanently fails the worker and
    /// terminates the process tree. Subsequent calls fail immediately.
    ///
    /// # Errors
    ///
    /// Returns a message (never input text, never child output) describing the
    /// failure category without echoing sensitive values.
    pub(crate) fn request<T: Serialize, R: DeserializeOwned>(
        &mut self,
        method: &str,
        body: &T,
    ) -> Result<R, String> {
        if self.failed {
            return Err(format!(
                "process {} worker has permanently failed",
                self.label
            ));
        }
        let id = self.next_id;
        self.next_id += 1;
        let result = self.round_trip(id, method, body);
        if result.is_err() {
            self.failed = true;
            self.terminate();
        }
        result
    }

    /// Ask the child to shut down, then terminate the process tree.
    ///
    /// The host terminates the tree regardless of whether the child confirms
    /// the close; a missing or malformed confirmation is reported but never
    /// keeps the child alive.
    ///
    /// # Errors
    ///
    /// Returns a message when the close handshake itself fails. The process
    /// tree is terminated in every case.
    pub(crate) fn close(&mut self) -> Result<(), String> {
        if self.failed {
            self.terminate();
            return Ok(());
        }
        let id = self.next_id;
        self.next_id += 1;
        let request = serde_json::json!({
            "request_id": id,
            "method": "close",
        });
        let result = self
            .write_line(&request.to_string())
            .and_then(|()| self.read_line())
            .and_then(|line| {
                let value: serde_json::Value = serde_json::from_str(&line).map_err(|_| {
                    format!("process {} close returned invalid JSON", self.label)
                })?;
                let response_id = value
                    .get("request_id")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| {
                        format!("process {} close response missing request_id", self.label)
                    })?;
                if response_id != id {
                    return Err(format!(
                        "process {} close response request_id {response_id} does not match request {id}",
                        self.label
                    ));
                }
                let closed = value
                    .get("closed")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if !closed {
                    return Err(format!("process {} did not confirm close", self.label));
                }
                Ok(())
            });
        self.failed = true;
        self.terminate();
        result
    }

    fn handshake(&mut self, capability: &str) -> Result<(), String> {
        let request = serde_json::json!({
            "request_id": HELLO_REQUEST_ID,
            "method": "hello",
            "version": WORKER_PROTOCOL_VERSION,
            "capabilities": [capability],
        });
        self.write_line(&request.to_string())?;
        let line = self.read_line()?;
        let value: serde_json::Value = serde_json::from_str(&line)
            .map_err(|_| format!("process {} hello returned invalid JSON", self.label))?;
        let serde_json::Value::Object(obj) = &value else {
            return Err(format!(
                "process {} hello returned a non-object response",
                self.label
            ));
        };
        let response_id = obj
            .get("request_id")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("process {} hello response missing request_id", self.label))?;
        if response_id != HELLO_REQUEST_ID {
            return Err(format!(
                "process {} hello response request_id {response_id} does not match {HELLO_REQUEST_ID}",
                self.label
            ));
        }
        let version = obj
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("process {} hello response missing version", self.label))?;
        if version != WORKER_PROTOCOL_VERSION {
            return Err(format!(
                "process {} hello negotiated unsupported version {version}",
                self.label
            ));
        }
        let capabilities = obj
            .get("capabilities")
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("process {} hello response missing capabilities", self.label))?;
        let confirmed = capabilities
            .iter()
            .any(|entry| entry.as_str() == Some(capability));
        if !confirmed {
            return Err(format!(
                "process {} hello did not confirm capability `{capability}`",
                self.label
            ));
        }
        Ok(())
    }

    fn round_trip<T: Serialize, R: DeserializeOwned>(
        &mut self,
        id: u64,
        method: &str,
        body: &T,
    ) -> Result<R, String> {
        let body_value = serde_json::to_value(body).map_err(|error| {
            format!(
                "process {} request could not be encoded: {error}",
                self.label
            )
        })?;
        let serde_json::Value::Object(mut map) = body_value else {
            return Err(format!(
                "process {} request body must be a JSON object",
                self.label
            ));
        };
        map.insert("request_id".to_owned(), serde_json::Value::from(id));
        map.insert("method".to_owned(), serde_json::Value::from(method));

        self.write_line(&serde_json::Value::Object(map).to_string())?;

        let line = self.read_line()?;
        let value: serde_json::Value = serde_json::from_str(&line)
            .map_err(|_| format!("process {} returned invalid JSON", self.label))?;
        let serde_json::Value::Object(mut obj) = value else {
            return Err(format!(
                "process {} returned a non-object response",
                self.label
            ));
        };

        let response_id = obj
            .remove("request_id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("process {} response missing request_id", self.label))?;
        if response_id != id {
            return Err(format!(
                "process {} response request_id {response_id} does not match request {id}",
                self.label
            ));
        }

        serde_json::from_value(serde_json::Value::Object(obj)).map_err(|error| {
            format!(
                "process {} response did not match the expected schema: {error}",
                self.label
            )
        })
    }

    fn write_line(&mut self, line: &str) -> Result<(), String> {
        self.stdin
            .write_all(line.as_bytes())
            .and_then(|()| self.stdin.write_all(b"\n"))
            .and_then(|()| self.stdin.flush())
            .map_err(|error| {
                format!(
                    "process {} request could not be delivered: {error}",
                    self.label
                )
            })
    }

    fn read_line(&mut self) -> Result<String, String> {
        match self.line_rx.recv_timeout(self.timeout) {
            Ok(ReadOutcome::Line(line)) => Ok(line),
            Ok(ReadOutcome::Eof) => Err(format!("process {} closed its response pipe", self.label)),
            Ok(ReadOutcome::Error(error)) => Err(format!(
                "process {} response could not be read: {error}",
                self.label
            )),
            Err(RecvTimeoutError::Timeout) => Err(format!(
                "process {} timed out after {} ms",
                self.label,
                self.timeout.as_millis()
            )),
            Err(RecvTimeoutError::Disconnected) => Err(format!(
                "process {} response channel closed unexpectedly",
                self.label
            )),
        }
    }

    fn terminate(&mut self) {
        self.containment.terminate(&mut self.child);
        // Detach the reader thread: the pipe closes when the tree dies, so the
        // thread exits on its own. A descendant holding the pipe open must not
        // block drop.
        if let Some(reader) = self.reader.take() {
            drop(reader);
        }
    }
}

impl Drop for PersistentWorker {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Reader thread: continuously read bounded lines from stdout and forward them.
#[allow(clippy::needless_pass_by_value)]
fn reader_main(stdout: ChildStdout, tx: mpsc::Sender<ReadOutcome>) {
    let mut reader = BufReader::new(stdout);
    let max_bytes = usize::try_from(MAX_RESPONSE_BYTES).unwrap_or(usize::MAX);
    loop {
        match read_line_bounded(&mut reader, max_bytes) {
            Ok(Some(line)) => {
                if tx.send(ReadOutcome::Line(line)).is_err() {
                    return;
                }
            }
            Ok(None) => {
                let _ = tx.send(ReadOutcome::Eof);
                return;
            }
            Err(error) => {
                let _ = tx.send(ReadOutcome::Error(error.to_string()));
                return;
            }
        }
    }
}

/// Read one newline-terminated line with a hard byte limit.
///
/// Uses `fill_buf`/`consume` so a hostile child cannot force an unbounded
/// allocation by omitting the newline: reading stops at `limit` bytes and
/// reports an error instead of buffering without bound.
fn read_line_bounded(
    reader: &mut BufReader<ChildStdout>,
    limit: usize,
) -> std::io::Result<Option<String>> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let (chunk, consumed, found_newline) = {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                (Vec::new(), 0, false)
            } else {
                let remaining = limit.saturating_sub(buf.len());
                if remaining == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "response line exceeds size limit",
                    ));
                }
                let window = &available[..available.len().min(remaining)];
                match window.iter().position(|&byte| byte == b'\n') {
                    Some(position) => (window[..position].to_vec(), position + 1, true),
                    None => (window.to_vec(), window.len(), false),
                }
            }
        };
        if chunk.is_empty() && consumed == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        buf.extend_from_slice(&chunk);
        reader.consume(consumed);
        if found_newline {
            break;
        }
    }
    String::from_utf8(buf).map(Some).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "response line is not valid UTF-8",
        )
    })
}
