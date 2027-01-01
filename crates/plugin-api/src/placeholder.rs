use crate::VaultError;

/// Whether `token` has the `__DO_PRIVATE_<INNER>__` placeholder shape that
/// the pipeline's `restore` resolves through a vault.
///
/// `<INNER>` must start and end with an ASCII alphanumeric character and may
/// contain only ASCII alphanumerics and single underscores. This excludes
/// nested delimiters that the restore scanner would otherwise split early.
#[must_use]
pub fn is_placeholder_token(token: &str) -> bool {
    let Some(inner) = token
        .strip_prefix("__DO_PRIVATE_")
        .and_then(|rest| rest.strip_suffix("__"))
    else {
        return false;
    };
    let bytes = inner.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && !inner.contains("__")
}

/// Whether `token` has the current built-in vault format:
/// `__DO_PRIVATE_<KIND>_<COUNTER>_<16_HEX>__`.
///
/// Legacy tokens without the entropy suffix deliberately do not qualify.
#[must_use]
pub fn is_minted_placeholder_token(token: &str) -> bool {
    if !is_placeholder_token(token) {
        return false;
    }
    let Some(inner) = token
        .strip_prefix("__DO_PRIVATE_")
        .and_then(|rest| rest.strip_suffix("__"))
    else {
        return false;
    };
    let Some((kind_and_counter, entropy)) = inner.rsplit_once('_') else {
        return false;
    };
    if entropy.len() != 16 || !entropy.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    let Some((kind, counter)) = kind_and_counter.rsplit_once('_') else {
        return false;
    };
    is_valid_placeholder_kind(kind)
        && !counter.is_empty()
        && counter.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `kind` can be embedded in a token and parsed by `restore`.
///
/// The shape mirrors [`is_placeholder_token`]: ASCII alphanumerics and single
/// underscores only, starting and ending with an alphanumeric, so appending
/// the closing delimiter could never split the token early.
#[must_use]
pub fn is_valid_placeholder_kind(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && !kind.contains("__")
}

/// Mint a fresh placeholder token for one mapping.
///
/// The token carries an unguessable 64-bit suffix, so tokens cannot be
/// enumerated from other tokens of the same scope and a fabricated
/// `__DO_PRIVATE_*__` string — in a model reply, say — does not resolve to a
/// stored value. Stability is the vault's job: the same `(scope, kind,
/// original)` mapping keeps returning the token minted on its first insert.
///
/// # Errors
///
/// Returns [`VaultError`] when `kind` cannot be represented in a restorable
/// token or the system entropy source is unavailable. The vault must fail the
/// insert rather than emit an unrestorable or predictable token.
pub fn mint_placeholder(kind: &str, counter: u64) -> Result<String, VaultError> {
    if !is_valid_placeholder_kind(kind) {
        return Err(VaultError::Message(
            "cannot mint a placeholder for an invalid entity kind".to_owned(),
        ));
    }
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|error| {
        VaultError::Message(format!(
            "cannot obtain entropy for a placeholder token ({error})"
        ))
    })?;
    let entropy = u64::from_be_bytes(suffix);
    Ok(format!(
        "__DO_PRIVATE_{}_{counter}_{entropy:016X}__",
        kind.to_ascii_uppercase()
    ))
}

/// Whether `token` has the compact vault format: `__DO_PRIVATE_<16_HEX>__`.
///
/// The compact format omits the kind and counter from the token body, keeping
/// only the 64-bit entropy suffix. It is distinguishable from the legacy
/// `__DO_PRIVATE_<KIND>_<COUNTER>_<16_HEX>__` format because the compact
/// inner body contains no underscores (hex characters only), while the
/// legacy format always has at least two underscore separators.
///
/// Kind information is carried by the vault mapping, not the token, so
/// restoration looks up the token and returns the stored kind alongside the
/// original value.
#[must_use]
pub fn is_compact_placeholder_token(token: &str) -> bool {
    if !is_placeholder_token(token) {
        return false;
    }
    let Some(inner) = token
        .strip_prefix("__DO_PRIVATE_")
        .and_then(|rest| rest.strip_suffix("__"))
    else {
        return false;
    };
    inner.len() == 16 && inner.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Whether `token` is a vault-minted token in either the legacy or compact
/// format.
#[must_use]
pub fn is_any_minted_placeholder_token(token: &str) -> bool {
    is_minted_placeholder_token(token) || is_compact_placeholder_token(token)
}

/// Mint a fresh compact placeholder token.
///
/// The compact format `__DO_PRIVATE_<16_HEX>__` carries only the 64-bit
/// entropy suffix — the same entropy strength as the legacy format — without
/// embedding the kind or counter. The vault stores the kind separately in the
/// mapping and resolves tokens by exact match.
///
/// # Errors
///
/// Returns [`VaultError`] when the system entropy source is unavailable.
pub fn mint_compact_placeholder() -> Result<String, VaultError> {
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|error| {
        VaultError::Message(format!(
            "cannot obtain entropy for a compact placeholder token ({error})"
        ))
    })?;
    let entropy = u64::from_be_bytes(suffix);
    Ok(compact_placeholder_from_entropy(entropy))
}

/// Format a compact placeholder token from a known entropy value.
///
/// This is the deterministic counterpart to [`mint_compact_placeholder`]: it
/// skips the system entropy source so tests can force specific token values
/// (including deliberate collisions) and vault implementations can inject a
/// seeded entropy source. Production minting must go through
/// [`mint_compact_placeholder`] so tokens carry fresh OS entropy.
#[must_use]
pub fn compact_placeholder_from_entropy(entropy: u64) -> String {
    format!("__DO_PRIVATE_{entropy:016X}__")
}
