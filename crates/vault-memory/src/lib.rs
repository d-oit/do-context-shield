//! In-memory session-scoped vault.

use do_context_shield_plugin_api::{
    Mapping, ScopeId, Vault, VaultError, is_any_minted_placeholder_token, mint_compact_placeholder,
    mint_placeholder,
};

/// Maximum compact-token collision retries before failing the insert.
const COMPACT_COLLISION_RETRY_LIMIT: usize = 8;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Memory-only vault.
#[derive(Default)]
pub struct MemoryVault {
    // Keyed by (scope, kind, original): the same value detected under
    // different kinds must yield distinct kind-tagged tokens.
    pub(crate) mappings: HashMap<(String, String, String), Entry>,
    counters: HashMap<(String, String), u64>,
    /// Optional lifetime after which a mapping stops resolving.
    ttl: Option<Duration>,
    /// Whether to mint compact tokens (`__DO_PRIVATE_<16_HEX>__`) instead of
    /// the legacy kind-tagged format (`__DO_PRIVATE_<KIND>_<COUNTER>_<16_HEX>__`).
    compact: bool,
    /// Snapshot taken at `begin_batch` for atomic abort.
    batch_snapshot: Option<BatchSnapshot>,
}

/// One stored mapping with its insertion time.
#[derive(Clone)]
pub(crate) struct Entry {
    pub(crate) mapping: Mapping,
    created_at: Instant,
}

/// Snapshot of vault state at `begin_batch` for atomic abort.
struct BatchSnapshot {
    mappings: HashMap<(String, String, String), Entry>,
    counters: HashMap<(String, String), u64>,
}

impl MemoryVault {
    /// Build a vault whose mappings stop resolving `ttl` after insertion.
    #[must_use]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl: Some(ttl),
            ..Self::default()
        }
    }

    /// Build a vault that mints compact tokens instead of the legacy
    /// kind-tagged format. Compact tokens omit the kind and counter, keeping
    /// only the 64-bit entropy suffix; the kind is stored in the mapping.
    #[must_use]
    pub fn with_compact(compact: bool) -> Self {
        Self {
            compact,
            ..Self::default()
        }
    }

    /// Build a vault with both a TTL and compact token minting.
    #[must_use]
    pub fn with_ttl_and_compact(ttl: Duration, compact: bool) -> Self {
        Self {
            ttl: Some(ttl),
            compact,
            ..Self::default()
        }
    }

    /// Whether a mapping of age `elapsed` is still live under `ttl`.
    ///
    /// The single predicate behind both `expired` (per-lookup) and `expire`
    /// (bulk purge): an entry survives exactly while its age is strictly
    /// below the TTL, so the boundary `elapsed == ttl` is already expired.
    /// Testing this function directly pins the boundary without sleeping
    /// for an exact `Instant` tie, which no wall-clock test can hit.
    pub(crate) fn live(ttl: Option<Duration>, elapsed: Duration) -> bool {
        ttl.is_none_or(|ttl| elapsed < ttl)
    }

    /// Whether `entry` has outlived the configured TTL.
    fn expired(&self, entry: &Entry) -> bool {
        !Self::live(self.ttl, entry.created_at.elapsed())
    }

    /// Mint a compact token that does not collide with any live mapping.
    ///
    /// Compact tokens carry no counter, so uniqueness rests on the entropy
    /// suffix alone. The `mint` closure supplies each candidate; the retry
    /// loop is bounded so a broken entropy source fails the insert instead of
    /// spinning forever. Tests inject a deterministic `mint` to force
    /// collisions; production passes [`mint_compact_placeholder`].
    fn mint_compact_unique(
        &self,
        mut mint: impl FnMut() -> Result<String, VaultError>,
    ) -> Result<String, VaultError> {
        for _ in 0..COMPACT_COLLISION_RETRY_LIMIT {
            let candidate = mint()?;
            let collision = self
                .mappings
                .values()
                .any(|entry| entry.mapping.token == candidate && !self.expired(entry));
            if !collision {
                return Ok(candidate);
            }
        }
        Err(VaultError::Message(
            "compact token collision retry limit reached".to_owned(),
        ))
    }
}

impl Vault for MemoryVault {
    fn get_or_insert(
        &mut self,
        scope: &ScopeId,
        kind: &str,
        original: &str,
    ) -> Result<Mapping, VaultError> {
        let key = (scope.0.clone(), kind.to_owned(), original.to_owned());
        if let Some(entry) = self.mappings.get(&key) {
            if !self.expired(entry) {
                return Ok(entry.mapping.clone());
            }
        }
        // Remove a stale entry before re-inserting it under the same key.
        self.mappings.remove(&key);

        let token = if self.compact {
            self.mint_compact_unique(mint_compact_placeholder)?
        } else {
            let counter_key = (scope.0.clone(), kind.to_owned());
            let next = *self
                .counters
                .entry(counter_key)
                .and_modify(|value| *value += 1)
                .or_insert(1);
            mint_placeholder(kind, next)?
        };
        let mapping = Mapping {
            kind: kind.to_owned(),
            original: original.to_owned(),
            token,
        };
        self.mappings.insert(
            key,
            Entry {
                mapping: mapping.clone(),
                created_at: Instant::now(),
            },
        );
        Ok(mapping)
    }

    fn resolve(&self, scope: &ScopeId, token: &str) -> Result<Option<Mapping>, VaultError> {
        Ok(self
            .mappings
            .iter()
            .find(|((saved_scope, _, _), entry)| {
                saved_scope == &scope.0
                    && entry.mapping.token == token
                    && is_any_minted_placeholder_token(&entry.mapping.token)
                    && !self.expired(entry)
            })
            .map(|(_, entry)| entry.mapping.clone()))
    }

    /// Resolve every token with one scan over the stored mappings instead of
    /// one scan per token.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] when resolution fails.
    fn resolve_many(
        &self,
        scope: &ScopeId,
        tokens: &[&str],
    ) -> Result<Vec<Option<Mapping>>, VaultError> {
        let wanted: HashSet<&str> = tokens.iter().copied().collect();
        let mut found: HashMap<&str, &Mapping> = HashMap::with_capacity(wanted.len());
        for ((saved_scope, _, _), entry) in &self.mappings {
            let token = entry.mapping.token.as_str();
            if saved_scope == &scope.0
                && wanted.contains(token)
                && is_any_minted_placeholder_token(token)
                && !self.expired(entry)
            {
                found.entry(token).or_insert(&entry.mapping);
            }
        }
        Ok(tokens
            .iter()
            .map(|token| found.get(token).map(|mapping| (*mapping).clone()))
            .collect())
    }

    fn delete_scope(&mut self, scope: &ScopeId) -> Result<(), VaultError> {
        self.mappings
            .retain(|(saved_scope, _, _), _| saved_scope != &scope.0);
        self.counters
            .retain(|(saved_scope, _), _| saved_scope != &scope.0);
        Ok(())
    }

    fn expire(&mut self) -> Result<(), VaultError> {
        let ttl = self.ttl;
        self.mappings
            .retain(|_, entry| Self::live(ttl, entry.created_at.elapsed()));
        Ok(())
    }

    fn supports_batch(&self) -> bool {
        true
    }

    fn begin_batch(&mut self) -> Result<(), VaultError> {
        if self.batch_snapshot.is_some() {
            return Err(VaultError::Message(
                "memory vault batch already in progress".to_owned(),
            ));
        }
        self.batch_snapshot = Some(BatchSnapshot {
            mappings: self.mappings.clone(),
            counters: self.counters.clone(),
        });
        Ok(())
    }

    fn commit_batch(&mut self) -> Result<(), VaultError> {
        if self.batch_snapshot.is_none() {
            return Err(VaultError::Message(
                "memory vault no batch in progress".to_owned(),
            ));
        }
        self.batch_snapshot = None;
        Ok(())
    }

    fn abort_batch(&mut self) -> Result<(), VaultError> {
        let Some(snapshot) = self.batch_snapshot.take() else {
            return Err(VaultError::Message(
                "memory vault no batch in progress".to_owned(),
            ));
        };
        self.mappings = snapshot.mappings;
        self.counters = snapshot.counters;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
