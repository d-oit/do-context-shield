//! Helpers shared by the binary-level CLI integration tests.

// Each test binary uses only a subset of the shared helpers.
#![allow(dead_code)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Assert `text` is exactly one minted placeholder for `kind`/`counter`
/// (`__DO_PRIVATE_<KIND>_<counter>_<16 hex>__`).
pub fn assert_placeholder(text: &str, kind: &str, counter: u64) {
    let prefix = format!("__DO_PRIVATE_{kind}_{counter}_");
    let Some(rest) = text.strip_prefix(&prefix) else {
        panic!("`{text}` does not start with `{prefix}`");
    };
    assert_token_entropy(rest, text);
}

/// Assert `text` contains a minted placeholder for `kind`/`counter`.
pub fn assert_contains_placeholder(text: &str, kind: &str, counter: u64) {
    let prefix = format!("__DO_PRIVATE_{kind}_{counter}_");
    let Some(start) = text.find(&prefix) else {
        panic!("`{text}` does not contain `{prefix}`");
    };
    assert_token_entropy(&text[start + prefix.len()..], text);
}

/// The remainder after a placeholder prefix: 16 hex characters and `__`.
fn assert_token_entropy(rest: &str, text: &str) {
    let Some(entropy) = rest.strip_suffix("__") else {
        panic!("`{text}` is missing the closing `__`");
    };
    assert_eq!(entropy.len(), 16, "unexpected token entropy in `{text}`");
    assert!(
        entropy.chars().all(|c| c.is_ascii_hexdigit()),
        "unexpected token entropy in `{text}`"
    );
}

/// Every environment variable the binary reads. Cleared by [`cmd`] so an
/// ambient value can never change a test.
pub const CONFIG_ENV_VARS: [&str; 15] = [
    "DO_CONTEXT_SHIELD_AUDIT_FILE",
    "DO_CONTEXT_SHIELD_DATA_CATEGORY",
    "DO_CONTEXT_SHIELD_DETECTOR",
    "DO_CONTEXT_SHIELD_JUDGE",
    "DO_CONTEXT_SHIELD_JURISDICTION",
    "DO_CONTEXT_SHIELD_POLICY",
    "DO_CONTEXT_SHIELD_PURPOSE",
    "DO_CONTEXT_SHIELD_RECIPIENT",
    "DO_CONTEXT_SHIELD_TOOLS",
    "DO_CONTEXT_SHIELD_TRANSFORMER",
    "DO_CONTEXT_SHIELD_VAULT",
    "DO_CONTEXT_SHIELD_VAULT_COMPACT",
    "DO_CONTEXT_SHIELD_VAULT_FILE",
    "DO_CONTEXT_SHIELD_VAULT_KEY_FILE",
    "DO_CONTEXT_SHIELD_VAULT_TTL_SECONDS",
];

/// The compiled `do-context-shield` binary, started with a hermetic working
/// directory, `$HOME`, and `DO_CONTEXT_SHIELD_*` environment so an ambient
/// `do-context-shield.toml` or config override can never change a test.
pub fn cmd(dir: &Path) -> assert_cmd::Command {
    let mut command = match assert_cmd::Command::cargo_bin("do-context-shield") {
        Ok(command) => command,
        Err(error) => panic!("binary `do-context-shield` is not built: {error}"),
    };
    command.current_dir(dir).env("HOME", dir);
    for name in CONFIG_ENV_VARS {
        command.env_remove(name);
    }
    command
}

/// CLI flags invoking the process-protocol fixture in `mode`.
pub fn process_plugin_args(capability: &str, mode: &str) -> Vec<String> {
    vec![
        format!("--{capability}-program"),
        process_fixture(),
        format!("--{capability}-arg"),
        mode.to_owned(),
    ]
}

/// Compile a standalone fixture so the test runtime does not need a shell.
fn compile_fixture(name: &str) -> String {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .with_extension("rs");
    let binary = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("dcs-{name}{}", std::env::consts::EXE_SUFFIX));
    match Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .arg(source)
        .arg("--edition=2024")
        .arg("-o")
        .arg(&binary)
        .stderr(Stdio::piped())
        .output()
    {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            panic!("cannot build process fixture: {stderr}");
        }
        Err(error) => panic!("cannot invoke rustc for process fixture: {error}"),
    }
    binary.to_string_lossy().into_owned()
}

/// A prebuilt cross-platform implementation of the process test cases.
pub fn process_fixture() -> String {
    static BINARY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BINARY.get_or_init(|| compile_fixture("plugin")).clone()
}

/// A prebuilt platform-independent slow child, with no shell or libtest runner.
pub fn process_timeout_fixture() -> String {
    static BINARY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BINARY
        .get_or_init(|| compile_fixture("slow_plugin"))
        .clone()
}

/// Fresh temporary directory, removed when the returned handle is dropped.
pub fn temp_dir() -> tempfile::TempDir {
    match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => panic!("cannot create a temp directory: {error}"),
    }
}

/// The configured ONNX Runtime and model directory, or `None` when the
/// model-backed tests should skip.
///
/// Both `ORT_DYLIB_PATH` (the runtime pinned in `docs/plugins.md`) and
/// `DO_CONTEXT_SHIELD_E2E_MODEL_DIR` (an absolute fragment export) are needed.
/// Neither set: skip with a note. Only the model directory set: fail, because
/// that is a half-configured run rather than an unconfigured one. CI sets
/// `DO_HARNESS_REQUIRE_ORT=1` after provisioning the runtime, which turns an
/// unset runtime into a failure so a broken download cannot silently skip the
/// runtime-backed tests.
pub fn model_setup() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let (ort, model) = (
        std::env::var_os("ORT_DYLIB_PATH"),
        std::env::var_os("DO_CONTEXT_SHIELD_E2E_MODEL_DIR"),
    );
    assert!(
        !(ort.is_none() && model.is_some()),
        "DO_CONTEXT_SHIELD_E2E_MODEL_DIR is set but ORT_DYLIB_PATH is not; provide both or neither"
    );
    assert!(
        !(ort.is_none() && std::env::var("DO_HARNESS_REQUIRE_ORT").is_ok_and(|value| value == "1")),
        "DO_HARNESS_REQUIRE_ORT=1 but ORT_DYLIB_PATH is unset; CI must provision the pinned ONNX Runtime (docs/plugins.md)"
    );
    let (Some(ort), Some(model)) = (ort, model) else {
        eprintln!(
            "skip: set ORT_DYLIB_PATH and DO_CONTEXT_SHIELD_E2E_MODEL_DIR to run the model-backed E2E tests"
        );
        return None;
    };
    let (ort, model) = (
        std::path::PathBuf::from(ort),
        std::path::PathBuf::from(model),
    );
    assert!(
        ort.is_file(),
        "ORT_DYLIB_PATH is not a file: {}",
        ort.display()
    );
    assert!(
        model.is_absolute(),
        "DO_CONTEXT_SHIELD_E2E_MODEL_DIR must be absolute (the binary runs in a temp directory): {}",
        model.display()
    );
    assert!(
        model.is_dir(),
        "DO_CONTEXT_SHIELD_E2E_MODEL_DIR is not a directory: {}",
        model.display()
    );
    Some((ort, model))
}

/// One running `mcp-stdio` server with piped stdio.
pub struct McpSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    stderr: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_reader: std::thread::JoinHandle<Result<(), String>>,
    /// Hermetic `$HOME`, kept alive for as long as the child runs.
    _home: tempfile::TempDir,
}

impl McpSession {
    /// Spawn `do-context-shield mcp-stdio` with pipes for both directions
    /// (default tool set: `sanitize` and `inspect`).
    pub fn start() -> Self {
        Self::start_with(&[])
    }

    /// Spawn with extra arguments after `mcp-stdio` (e.g. `--tools all`).
    pub fn start_with(extra: &[&str]) -> Self {
        let home = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(error) => panic!("cannot create a temp directory: {error}"),
        };
        Self::start_configured(home, extra, &[])
    }

    /// Spawn in a caller-prepared `$HOME`/working directory with environment
    /// overrides, for tests that pin configuration before startup. `HOME` and
    /// the working directory are the caller's `home`; every
    /// `DO_CONTEXT_SHIELD_*` variable the binary reads is cleared first so an
    /// ambient value cannot change the test, then `envs` are applied.
    pub fn start_configured(
        home: tempfile::TempDir,
        extra: &[&str],
        envs: &[(&str, &str)],
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_do-context-shield"));
        command
            .arg("mcp-stdio")
            .args(extra)
            .current_dir(home.path())
            .env("HOME", home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for name in CONFIG_ENV_VARS {
            command.env_remove(name);
        }
        for (key, value) in envs {
            command.env(key, value);
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => panic!("cannot spawn `do-context-shield mcp-stdio`: {error}"),
        };
        let Some(stdin) = child.stdin.take() else {
            panic!("piped stdin missing");
        };
        let Some(stdout) = child.stdout.take() else {
            panic!("piped stdout missing");
        };
        let Some(stderr_pipe) = child.stderr.take() else {
            panic!("piped stderr missing");
        };
        let stderr = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let capture = std::sync::Arc::clone(&stderr);
        let stderr_reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let mut stderr_pipe = stderr_pipe;
            stderr_pipe
                .read_to_end(&mut bytes)
                .map_err(|error| error.to_string())?;
            let mut captured = capture
                .lock()
                .map_err(|_| "stderr capture lock poisoned".to_owned())?;
            captured.extend_from_slice(&bytes);
            Ok(())
        });
        Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            stderr,
            stderr_reader,
            _home: home,
        }
    }

    /// Send one JSON-RPC message and return the response line that follows.
    pub fn send(&mut self, request: &str) -> Value {
        self.write_line(request);
        self.read_response()
    }

    /// Send a JSON-RPC notification, which must not produce a response.
    pub fn send_notification(&mut self, request: &str) {
        self.write_line(request);
    }

    /// Close stdin (EOF) and assert the server shut down cleanly.
    pub fn close(self) {
        let _ = self.finish();
    }

    /// Close stdin, assert a clean exit, and return captured server stderr.
    pub fn close_with_stderr(self) -> String {
        self.finish()
    }

    fn finish(mut self) -> String {
        drop(self.stdin);
        match self.child.wait() {
            Ok(status) => assert!(status.success(), "mcp-stdio exited with {status}"),
            Err(error) => panic!("cannot wait for mcp-stdio: {error}"),
        }
        match self.stderr_reader.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => panic!("cannot capture server stderr: {error}"),
            Err(panic_payload) => panic!("stderr reader panicked: {panic_payload:?}"),
        }
        match self.stderr.lock() {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) => panic!("stderr capture lock poisoned: {error}"),
        }
    }

    pub fn write_line(&mut self, request: &str) {
        if let Err(error) = writeln!(self.stdin, "{request}") {
            panic!("cannot write request: {error}");
        }
        if let Err(error) = self.stdin.flush() {
            panic!("cannot flush request: {error}");
        }
    }

    pub fn read_response(&mut self) -> Value {
        let mut line = String::new();
        match self.stdout.read_line(&mut line) {
            Ok(0) => panic!("server closed stdout before answering"),
            Ok(_) => {}
            Err(error) => panic!("cannot read response: {error}"),
        }
        match serde_json::from_str(&line) {
            Ok(response) => response,
            Err(error) => panic!("response is not valid JSON: {error} (line: {line:?})"),
        }
    }
}

/// A `tools/call` request line for `name` with `arguments`.
pub fn tool_call(name: &str, arguments: &Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    })
    .to_string()
}

/// Text payload of a successful `tools/call` response.
pub fn content_text(response: &Value) -> String {
    match response
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
    {
        Some(text) => text.to_owned(),
        None => panic!("missing content text in {response}"),
    }
}

/// JSON-RPC error code, if the response is an error.
pub fn error_code(response: &Value) -> Option<i64> {
    response.pointer("/error/code").and_then(Value::as_i64)
}

/// Names of the tools in a `tools/list` response.
pub fn tool_names(response: &Value) -> Vec<String> {
    match response.pointer("/result/tools").and_then(Value::as_array) {
        Some(tools) => tools
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect(),
        None => panic!("missing tools in {response}"),
    }
}

/// Write configuration text to `destination`.
pub fn write_config(destination: &std::path::Path, body: &str) {
    if let Err(error) = std::fs::write(destination, body) {
        panic!("cannot write configuration file: {error}");
    }
}
