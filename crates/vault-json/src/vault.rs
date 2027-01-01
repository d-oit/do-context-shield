//! The [`Vault`] implementation for [`JsonVault`], kept out of `lib.rs` so the
//! storage-format module stays under the LOC ceiling.

use do_context_shield_plugin_api::{
    Mapping, ScopeId, Vault, VaultError, is_any_minted_placeholder_token, mint_compact_placeholder,
    mint_placeholder,
};
use std::collections::{HashMap, HashSet};

use crate::{JsonVault, Lock, MappingRecord};

impl JsonVault {
    /// Whether `record` has outlived the configured TTL.
    ///
    /// A record without a timestamp predates the TTL and keeps resolving
    /// until [`JsonVault::reap_locked`] stamps it.
    fn expired(&self, record: &MappingRecord) -> bool {
        match (self.ttl, record.created_at, crate::unix_now()) {
            (Some(ttl), Some(created_at), Some(now)) => {
                now.saturating_sub(created_at) >= ttl.as_secs()
            }
            _ => false,
        }
    }

    /// Stamp undated records and purge expired ones; report whether the state
    /// changed.
    ///
    /// The caller must hold the exclusive [`Lock`]. Stamping starts the clock
    /// of records written before the TTL was configured, so nothing is ever
    /// deleted before a full TTL elapsed, and a read that only filters does not
    /// touch the file. Counters stay untouched: an expired token is never
    /// reissued for a different value.
    fn reap_locked(&mut self) -> bool {
        let Some(ttl) = self.ttl else {
            return false;
        };
        let mut changed = false;
        if let Some(now) = crate::unix_now() {
            for record in &mut self.state.mappings {
                if record.created_at.is_none() {
                    record.created_at = Some(now);
                    changed = true;
                }
            }
        }
        let before = self.state.mappings.len();
        if let Some(now) = crate::unix_now() {
            self.state.mappings.retain(|record| {
                record
                    .created_at
                    .is_none_or(|created_at| now.saturating_sub(created_at) < ttl.as_secs())
            });
        }
        changed || self.state.mappings.len() != before
    }

    /// Insert or reuse one mapping in the already-reloaded state.
    ///
    /// The caller holds the exclusive lock and persists afterwards, so this is
    /// the single definition of the reuse/rotation rule for both the per-item
    /// and the batched path.
    fn insert_locked(
        &mut self,
        scope: &ScopeId,
        kind: &str,
        original: &str,
    ) -> Result<Mapping, VaultError> {
        if let Some(index) = self.state.mappings.iter().position(|record| {
            record.scope == scope.0
                && record.mapping.kind == kind
                && record.mapping.original == original
        }) {
            if is_any_minted_placeholder_token(&self.state.mappings[index].mapping.token) {
                return Ok(self.state.mappings[index].mapping.clone());
            }
            // A vault created before entropy-bearing tokens was introduced
            // must never keep its guessable token as a live alias. Rotate the
            // mapping on first use and make the old token permanently miss.
            let token = self.mint_token_locked(scope, kind)?;
            self.state.mappings[index].mapping.token = token;
            return Ok(self.state.mappings[index].mapping.clone());
        }

        let token = self.mint_token_locked(scope, kind)?;
        let mapping = Mapping {
            kind: kind.to_owned(),
            original: original.to_owned(),
            token,
        };
        self.state.mappings.push(MappingRecord {
            scope: scope.0.clone(),
            mapping: mapping.clone(),
            created_at: crate::unix_now(),
        });
        Ok(mapping)
    }

    /// Mint a token for `scope`/`kind`, honoring the compact format flag.
    ///
    /// Compact tokens rely on random entropy alone (no counter), so retry on
    /// the astronomically unlikely collision with an existing token in this
    /// scope. Bounded to prevent an infinite loop if the entropy source is
    /// broken. Legacy tokens use the per-kind counter as before.
    ///
    /// The caller must hold the exclusive [`Lock`] and have already reloaded.
    fn mint_token_locked(&mut self, scope: &ScopeId, kind: &str) -> Result<String, VaultError> {
        if self.compact {
            return self.mint_compact_unique_locked(scope, mint_compact_placeholder);
        }
        let next = self.next_counter(scope, kind)?;
        mint_placeholder(kind, next)
    }

    /// Mint a compact token that does not collide with any live mapping in
    /// `scope`. The `mint` closure supplies each candidate; the retry loop is
    /// bounded so a broken entropy source fails the insert instead of spinning
    /// forever. Tests inject a deterministic `mint` to force collisions.
    ///
    /// The caller must hold the exclusive [`Lock`] and have already reloaded.
    pub(crate) fn mint_compact_unique_locked(
        &self,
        scope: &ScopeId,
        mut mint: impl FnMut() -> Result<String, VaultError>,
    ) -> Result<String, VaultError> {
        const RETRY_LIMIT: usize = 8;
        for _ in 0..RETRY_LIMIT {
            let candidate = mint()?;
            let collision = self.state.mappings.iter().any(|record| {
                record.scope == scope.0
                    && record.mapping.token == candidate
                    && !self.expired(record)
            });
            if !collision {
                return Ok(candidate);
            }
        }
        Err(VaultError::Message(
            "compact token collision retry limit reached".to_owned(),
        ))
    }
}

impl Vault for JsonVault {
    fn get_or_insert(
        &mut self,
        scope: &ScopeId,
        kind: &str,
        original: &str,
    ) -> Result<Mapping, VaultError> {
        // Serialize the whole reload-modify-persist cycle so concurrent
        // writers cannot lose each other's mappings or reuse a counter.
        let _lock = Lock::exclusive(&self.path)?;
        // Reload so sequential CLI processes share counters and mappings.
        self.reload_locked()?;
        self.reap_locked();
        let mapping = self.insert_locked(scope, kind, original)?;
        self.persist_locked()?;
        Ok(mapping)
    }

    fn get_or_insert_many(
        &mut self,
        scope: &ScopeId,
        items: &[(&str, &str)],
    ) -> Result<Vec<Mapping>, VaultError> {
        // One lock, one reload, one persist for the whole list: the per-item
        // method would rewrite the file once per entity. The snapshot is read
        // per call, never cached, so a deletion made between two calls stays
        // visible. A failure before the persist leaves the stored file
        // unchanged (the next call reloads it first).
        let _lock = Lock::exclusive(&self.path)?;
        self.reload_locked()?;
        self.reap_locked();
        let mut mappings = Vec::with_capacity(items.len());
        for (kind, original) in items {
            mappings.push(self.insert_locked(scope, kind, original)?);
        }
        self.persist_locked()?;
        Ok(mappings)
    }

    fn resolve(&self, scope: &ScopeId, token: &str) -> Result<Option<Mapping>, VaultError> {
        let state = Self::read_state(&self.path, &self.format)?;
        Ok(state
            .mappings
            .into_iter()
            .find(|record| {
                record.scope == scope.0
                    && record.mapping.token == token
                    && is_any_minted_placeholder_token(&record.mapping.token)
                    && !self.expired(record)
            })
            .map(|record| record.mapping))
    }

    fn resolve_many(
        &self,
        scope: &ScopeId,
        tokens: &[&str],
    ) -> Result<Vec<Option<Mapping>>, VaultError> {
        // One authoritative read for the whole list: restoring a text with
        // many placeholders otherwise re-reads and re-parses the file once
        // per token. The read is per call, never cached, so a deletion made
        // between two calls stays visible.
        let state = Self::read_state(&self.path, &self.format)?;
        let wanted: HashSet<&str> = tokens.iter().copied().collect();
        let mut found: HashMap<&str, &Mapping> = HashMap::with_capacity(wanted.len());
        for record in &state.mappings {
            let token = record.mapping.token.as_str();
            if record.scope == scope.0
                && wanted.contains(token)
                && is_any_minted_placeholder_token(token)
                && !self.expired(record)
            {
                found.entry(token).or_insert(&record.mapping);
            }
        }
        Ok(tokens
            .iter()
            .map(|token| found.get(token).map(|mapping| (*mapping).clone()))
            .collect())
    }

    fn delete_scope(&mut self, scope: &ScopeId) -> Result<(), VaultError> {
        let _lock = Lock::exclusive(&self.path)?;
        self.reload_locked()?;
        self.reap_locked();
        self.state.mappings.retain(|record| record.scope != scope.0);
        self.state.counters.retain(|record| record.scope != scope.0);
        self.persist_locked()
    }

    fn expire(&mut self) -> Result<(), VaultError> {
        // Without a TTL there is nothing to reap, and rewriting the file for
        // an unchanged state would cost a full save on every server call.
        if self.ttl.is_none() {
            return Ok(());
        }
        let _lock = Lock::exclusive(&self.path)?;
        self.reload_locked()?;
        if self.reap_locked() {
            self.persist_locked()?;
        }
        Ok(())
    }
}
