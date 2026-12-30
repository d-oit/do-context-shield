//! `Vault` over the newline-delimited JSON protocol.
//!
//! One-shot requests: `{"method":"vault_get_or_insert","scope":"...","kind":"...","original":"..."}`,
//! `{"method":"vault_resolve","scope":"...","token":"..."}`, and
//! `{"method":"vault_delete_scope","scope":"..."}`. Responses:
//! `{"token":"__DO_PRIVATE_EMAIL_1__"}`,
//! `{"mapping":{"kind","original","token"}}` (or `{"mapping":null}`), and
//! `{"deleted":true}`.
//!
//! Insert requests may carry an optional `"token_format":"compact"` field
//! (opt-in via [`ProcessVault::with_compact`]) asking the child to mint
//! compact tokens (`__DO_PRIVATE_<16_HEX>__`) instead of the legacy
//! kind-tagged format. The field is omitted entirely by default, so existing
//! children see unchanged requests. The child owns token policy: a child that
//! honors the field mints compact tokens, a child that ignores it keeps its
//! usual format, and the host verifies the placeholder shape plus the resolve
//! round-trip identically for both families.
//!
//! The child owns the mapping store: `ProcessVault` keeps only the command line
//! and starts one child per operation, so stability across calls is whatever
//! that store provides. A stateless child re-issues tokens per call.
//!
//! In persistent mode (opt-in via [`ProcessConfig::with_persistent`]) one
//! child serves all operations; a stateful child can preserve mappings in
//! memory across requests within the worker's lifetime. The `hello` handshake
//! confirms the `vault` capability; see [`crate::worker`] for the envelope.

use crate::protocol;
use crate::vault_batch::{
    BatchInsertItem, BatchInsertRequest, BatchInsertResponse, validate_batch_results,
};
use crate::worker::PersistentWorker;
use crate::{ProcessCommand, ProcessConfig};
use do_context_shield_plugin_api::{Mapping, ScopeId, Vault, VaultError, is_placeholder_token};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::Duration;

/// Guidance returned when no vault executable is configured.
const NO_COMMAND: &str =
    "process vault unavailable (no executable configured); pass `--vault-program <path>`";

/// Capability name confirmed in the persistent-mode `hello` handshake.
const CAPABILITY: &str = "vault";

/// Vault backed by a local executable over the NDJSON protocol.
pub struct ProcessVault {
    config: ProcessConfig,
    worker: Mutex<Option<PersistentWorker>>,
    /// Whether to use the `vault_get_or_insert_many` batch wire method for
    /// `get_or_insert_many`. Default `false`: the trait's sequential default
    /// is used, preserving compatibility with children that only implement
    /// the scalar methods. Opt in with [`ProcessVault::with_batch_insert`]
    /// for children that implement the batch method; every result is then
    /// validated against its request (see [`crate::vault_batch`]).
    batch_insert: bool,
    /// Whether insert requests ask the child for the compact token family
    /// (`"token_format":"compact"`). Default `false`: the field is omitted
    /// entirely, so existing children see byte-identical requests. The child
    /// owns token policy, so a child that ignores the field keeps minting its
    /// usual format and remains fully supported. Opt in with
    /// [`ProcessVault::with_compact`].
    compact: bool,
}

impl ProcessVault {
    /// Build a vault from an explicit config.
    #[must_use]
    pub fn new(config: ProcessConfig) -> Self {
        Self {
            config,
            worker: Mutex::new(None),
            batch_insert: false,
            compact: false,
        }
    }

    /// Set whether to use the batch wire method for `get_or_insert_many`.
    #[must_use]
    pub fn with_batch_insert(mut self, batch_insert: bool) -> Self {
        self.batch_insert = batch_insert;
        self
    }

    /// Set whether insert requests ask the child to mint compact tokens
    /// (`__DO_PRIVATE_<16_HEX>__`) via the optional `"token_format":"compact"`
    /// request field, mirroring the local vaults' opt-in compact minting.
    /// Default `false`: the field is omitted and the child keeps its usual
    /// token family. The request is a negotiation hint, not a guarantee — the
    /// child owns token policy, and the host's shape and resolve round-trip
    /// verification accepts both families either way.
    #[must_use]
    pub fn with_compact(mut self, compact: bool) -> Self {
        self.compact = compact;
        self
    }

    /// Current configuration.
    #[must_use]
    pub fn config(&self) -> &ProcessConfig {
        &self.config
    }

    /// Build a vault from an adapter selection.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when no executable is configured, so a missing
    /// selection fails at startup instead of on the first call.
    pub fn from_selection(
        command: Option<&ProcessCommand>,
        timeout: Duration,
    ) -> Result<Self, VaultError> {
        let command = command
            .filter(|command| !command.program.is_empty())
            .ok_or_else(|| VaultError::Message(NO_COMMAND.to_owned()))?;
        Ok(Self::new(
            ProcessConfig::with_command(command.clone()).with_timeout(timeout),
        ))
    }

    /// Run one vault operation against the configured child.
    fn request<T: Serialize, R: DeserializeOwned>(&self, request: &T) -> Result<R, VaultError> {
        if self.config.persistent {
            self.request_persistent(request)
        } else {
            self.request_oneshot(request)
        }
    }

    /// Run one vault operation through the persistent worker.
    fn request_persistent<T: Serialize, R: DeserializeOwned>(
        &self,
        request: &T,
    ) -> Result<R, VaultError> {
        let Some(command) = self
            .config
            .command
            .as_ref()
            .filter(|command| !command.program.is_empty())
        else {
            return Err(VaultError::Message(NO_COMMAND.to_owned()));
        };
        let value = serde_json::to_value(request).map_err(|error| {
            VaultError::Message(format!("vault request encoding failed: {error}"))
        })?;
        let serde_json::Value::Object(mut map) = value else {
            return Err(VaultError::Message(
                "vault request must be a JSON object".to_owned(),
            ));
        };
        let method = map
            .remove("method")
            .and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(|| VaultError::Message("vault request missing method".to_owned()))?;

        let mut guard = self.worker.lock().map_err(|_| {
            VaultError::Message("process vault worker lock was poisoned".to_owned())
        })?;
        if guard.is_none() {
            let worker = PersistentWorker::spawn(
                "vault",
                &command.program,
                &command.args,
                CAPABILITY,
                self.config.timeout,
            )
            .map_err(VaultError::Message)?;
            *guard = Some(worker);
        }
        let Some(worker) = guard.as_mut() else {
            return Err(VaultError::Message(
                "process vault worker was not initialized".to_owned(),
            ));
        };
        worker
            .request(&method, &serde_json::Value::Object(map))
            .map_err(VaultError::Message)
    }

    /// Run one vault operation through the one-shot driver.
    fn request_oneshot<T: Serialize, R: DeserializeOwned>(
        &self,
        request: &T,
    ) -> Result<R, VaultError> {
        let Some(command) = self
            .config
            .command
            .as_ref()
            .filter(|command| !command.program.is_empty())
        else {
            return Err(VaultError::Message(NO_COMMAND.to_owned()));
        };
        let encoded = protocol::encode("vault", request).map_err(VaultError::Message)?;
        let line = protocol::run_child(
            "vault",
            &command.program,
            &command.args,
            encoded,
            self.config.timeout,
        )
        .map_err(VaultError::Message)?;
        protocol::decode("vault", &line).map_err(VaultError::Message)
    }
}

impl Default for ProcessVault {
    fn default() -> Self {
        Self::new(ProcessConfig::default())
    }
}

impl Drop for ProcessVault {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.worker.lock()
            && let Some(mut worker) = guard.take()
        {
            let _ = worker.close();
        }
    }
}

impl Vault for ProcessVault {
    /// Ask the configured child for a token, creating and storing one if needed.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when no command is configured, the child cannot be
    /// started, no response arrives within the configured timeout, or the
    /// response carries a token that `restore` cannot resolve.
    fn get_or_insert(
        &mut self,
        scope: &ScopeId,
        kind: &str,
        original: &str,
    ) -> Result<Mapping, VaultError> {
        let request = GetOrInsertRequest {
            method: "vault_get_or_insert",
            scope: &scope.0,
            kind,
            original,
            token_format: self.compact.then_some("compact"),
        };
        let response: GetOrInsertResponse = self.request(&request)?;
        if !is_placeholder_token(&response.token) {
            return Err(VaultError::Message(
                "process vault returned a token that `restore` cannot resolve".to_owned(),
            ));
        }
        let mapping = Mapping {
            kind: kind.to_owned(),
            original: original.to_owned(),
            token: response.token,
        };
        match self.resolve(scope, &mapping.token)? {
            Some(resolved) if resolved == mapping => Ok(mapping),
            Some(_) => Err(VaultError::Message(
                "process vault resolved the token to a different mapping".to_owned(),
            )),
            None => Err(VaultError::Message(
                "process vault returned a token that could not be resolved".to_owned(),
            )),
        }
    }

    /// Ask the configured child for tokens for multiple items.
    ///
    /// When [`ProcessVault::with_batch_insert`] is enabled, items are sent in
    /// one `vault_get_or_insert_many` round trip and every result is validated
    /// against its request (see [`crate::vault_batch`]). Otherwise the trait's
    /// sequential default is used, calling `get_or_insert` once per item.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when no command is configured, the child cannot
    /// be started, no response arrives within the configured timeout, or any
    /// result fails validation.
    fn get_or_insert_many(
        &mut self,
        scope: &ScopeId,
        items: &[(&str, &str)],
    ) -> Result<Vec<Mapping>, VaultError> {
        if !self.batch_insert {
            let mut mappings = Vec::with_capacity(items.len());
            for (kind, original) in items {
                mappings.push(self.get_or_insert(scope, kind, original)?);
            }
            return Ok(mappings);
        }
        let request = BatchInsertRequest {
            method: "vault_get_or_insert_many",
            scope: &scope.0,
            requests: items
                .iter()
                .map(|(kind, original)| BatchInsertItem { kind, original })
                .collect(),
            token_format: self.compact.then_some("compact"),
        };
        let response: BatchInsertResponse = self.request(&request)?;
        validate_batch_results(&scope.0, items, response).map_err(VaultError::Message)
    }

    /// Ask the configured child to resolve a placeholder within a scope.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when no command is configured, the child cannot be
    /// started, no response arrives within the configured timeout, or the
    /// response does not echo the requested token.
    fn resolve(&self, scope: &ScopeId, token: &str) -> Result<Option<Mapping>, VaultError> {
        let request = ResolveRequest {
            method: "vault_resolve",
            scope: &scope.0,
            token,
        };
        let response: ResolveResponse = self.request(&request)?;
        match response.mapping {
            None => Ok(None),
            Some(mapping) if mapping.token == token => Ok(Some(mapping)),
            Some(_) => Err(VaultError::Message(
                "process vault resolved a token to a different token".to_owned(),
            )),
        }
    }

    /// Ask the configured child to delete every mapping for a scope.
    ///
    /// The child owns the store, so it must confirm the deletion; `expire`
    /// stays a no-op because retention of a remote store is the child's
    /// policy.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when no command is configured, the child cannot
    /// be started, no response arrives within the configured timeout, or the
    /// child does not confirm the deletion.
    fn delete_scope(&mut self, scope: &ScopeId) -> Result<(), VaultError> {
        let request = DeleteScopeRequest {
            method: "vault_delete_scope",
            scope: &scope.0,
        };
        let response: DeleteScopeResponse = self.request(&request)?;
        if !response.deleted {
            return Err(VaultError::Message(
                "process vault did not confirm the scope deletion".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Request written as one JSON line on the child's stdin.
#[derive(Serialize)]
struct GetOrInsertRequest<'a> {
    method: &'static str,
    scope: &'a str,
    kind: &'a str,
    original: &'a str,
    /// Optional token family request; omitted unless compact minting is
    /// requested, so existing children see unchanged requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    token_format: Option<&'static str>,
}

/// Response read as one JSON line from the child's stdout.
#[derive(Deserialize)]
struct GetOrInsertResponse {
    token: String,
}

/// Request written as one JSON line on the child's stdin.
#[derive(Serialize)]
struct ResolveRequest<'a> {
    method: &'static str,
    scope: &'a str,
    token: &'a str,
}

/// Response read as one JSON line from the child's stdout.
#[derive(Deserialize)]
struct ResolveResponse {
    #[serde(default)]
    mapping: Option<Mapping>,
}

/// Request written as one JSON line on the child's stdin.
#[derive(Serialize)]
struct DeleteScopeRequest<'a> {
    method: &'static str,
    scope: &'a str,
}

/// Response read as one JSON line from the child's stdout.
#[derive(Deserialize)]
struct DeleteScopeResponse {
    #[serde(default)]
    deleted: bool,
}
