//! Batch vault operations with strict result validation.
//!
//! The `vault_get_or_insert_many` method sends multiple insertion requests in
//! one round trip. Every result must bind to its request: the response's
//! `scope`, `kind`, and `original` must exactly equal what the host sent, at
//! the same index. A mismatched, missing, duplicated, or reordered result
//! fails closed — the host never silently repairs a wrong key with the
//! requested value.
//!
//! Wire format:
//! ```json
//! {"method":"vault_get_or_insert_many","scope":"s1","requests":[{"kind":"email","original":"a@b.c"}]}
//! {"results":[{"kind":"email","original":"a@b.c","token":"__DO_PRIVATE_...__"}]}
//! ```
//!
//! The request may carry an optional `"token_format":"compact"` field asking
//! the child to mint compact tokens; it is omitted unless compact minting was
//! requested, so existing children see unchanged requests.

use do_context_shield_plugin_api::{Mapping, is_placeholder_token};
use serde::{Deserialize, Serialize};

/// One insertion request within a batch.
#[derive(Serialize)]
pub(crate) struct BatchInsertItem<'a> {
    pub(crate) kind: &'a str,
    pub(crate) original: &'a str,
}

/// Batch insertion request sent to the child.
#[derive(Serialize)]
pub(crate) struct BatchInsertRequest<'a> {
    pub(crate) method: &'static str,
    pub(crate) scope: &'a str,
    pub(crate) requests: Vec<BatchInsertItem<'a>>,
    /// Optional token family request; omitted unless compact minting is
    /// requested, so existing children see unchanged requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) token_format: Option<&'static str>,
}

/// One insertion result as reported by the child, before validation.
#[derive(Deserialize)]
pub(crate) struct BatchInsertResult {
    pub(crate) scope: String,
    pub(crate) kind: String,
    pub(crate) original: String,
    pub(crate) token: String,
}

/// Batch insertion response read from the child.
#[derive(Deserialize)]
pub(crate) struct BatchInsertResponse {
    pub(crate) results: Vec<BatchInsertResult>,
}

/// Validate a batch insertion response against the original requests.
///
/// Every check fails closed with a message that names only the index and
/// kind — never the original value or token.
///
/// # Errors
///
/// Returns a message when:
/// - The result count differs from the request count (cardinality).
/// - Any result's `kind` or `original` does not match the request at the
///   same index (key mismatch — no silent repair).
/// - Any token is not a valid placeholder shape.
/// - Two different `(kind, original)` pairs alias to the same token.
/// - The same `(kind, original)` pair appears twice with different tokens
///   (instability within the batch).
pub(crate) fn validate_batch_results(
    scope: &str,
    items: &[(&str, &str)],
    response: BatchInsertResponse,
) -> Result<Vec<Mapping>, String> {
    let results = response.results;

    if results.len() != items.len() {
        return Err(format!(
            "process vault batch returned {} results for {} requests",
            results.len(),
            items.len()
        ));
    }

    let mut mappings = Vec::with_capacity(results.len());
    for (index, ((kind, original), result)) in items.iter().zip(results.iter()).enumerate() {
        if result.scope != scope {
            return Err(format!(
                "process vault batch result {index} scope does not match the request scope"
            ));
        }
        if result.kind != *kind {
            return Err(format!(
                "process vault batch result {index} kind `{}` does not match request kind `{kind}`",
                result.kind
            ));
        }
        if result.original != *original {
            return Err(format!(
                "process vault batch result {index} original does not match the request for kind `{kind}`"
            ));
        }
        if !is_placeholder_token(&result.token) {
            return Err(format!(
                "process vault batch result {index} returned a token that `restore` cannot resolve"
            ));
        }
        mappings.push(Mapping {
            kind: result.kind.clone(),
            original: result.original.clone(),
            token: result.token.clone(),
        });
    }

    validate_batch_uniqueness(&mappings)?;
    Ok(mappings)
}

/// Check token uniqueness and stability within a validated batch.
///
/// - Different `(kind, original)` pairs must not share a token (no aliasing).
/// - The same `(kind, original)` pair repeated in the batch must resolve to
///   the same token (stability).
fn validate_batch_uniqueness(mappings: &[Mapping]) -> Result<(), String> {
    for i in 0..mappings.len() {
        for j in (i + 1)..mappings.len() {
            let a = &mappings[i];
            let b = &mappings[j];
            let same_key = a.kind == b.kind && a.original == b.original;
            let same_token = a.token == b.token;
            if same_key && !same_token {
                return Err(format!(
                    "process vault batch returned different tokens for the same kind `{}` at indices {i} and {j}",
                    a.kind
                ));
            }
            if !same_key && same_token {
                return Err(format!(
                    "process vault batch aliased different values to the same token at indices {i} and {j}"
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(scope: &str, kind: &str, original: &str, token: &str) -> BatchInsertResult {
        BatchInsertResult {
            scope: scope.to_owned(),
            kind: kind.to_owned(),
            original: original.to_owned(),
            token: token.to_owned(),
        }
    }

    fn response(results: Vec<BatchInsertResult>) -> BatchInsertResponse {
        BatchInsertResponse { results }
    }

    fn expect_err(result: Result<Vec<Mapping>, String>) -> String {
        match result {
            Ok(mappings) => panic!("expected an error, got {} mappings", mappings.len()),
            Err(error) => error,
        }
    }

    const TOKEN_A: &str = "__DO_PRIVATE_EMAIL_1_0123456789abcdef__";
    const TOKEN_B: &str = "__DO_PRIVATE_PHONE_1_fedcba9876543210__";

    #[test]
    fn valid_batch_passes() {
        let items = [("email", "a@b.c"), ("phone", "555")];
        let resp = response(vec![
            result("s1", "email", "a@b.c", TOKEN_A),
            result("s1", "phone", "555", TOKEN_B),
        ]);
        let mappings = validate_batch_results("s1", &items, resp)
            .unwrap_or_else(|e| panic!("unexpected error: {e}"));
        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].token, TOKEN_A);
        assert_eq!(mappings[1].token, TOKEN_B);
    }

    #[test]
    fn cardinality_mismatch_fails() {
        let items = [("email", "a@b.c"), ("phone", "555")];
        let resp = response(vec![result("s1", "email", "a@b.c", TOKEN_A)]);
        let err = expect_err(validate_batch_results("s1", &items, resp));
        assert!(err.contains("1 results for 2 requests"), "{err}");
    }

    #[test]
    fn wrong_scope_fails() {
        let items = [("email", "a@b.c")];
        let resp = response(vec![result("s2", "email", "a@b.c", TOKEN_A)]);
        let err = expect_err(validate_batch_results("s1", &items, resp));
        assert!(err.contains("scope does not match"), "{err}");
    }

    #[test]
    fn wrong_kind_fails() {
        let items = [("email", "a@b.c")];
        let resp = response(vec![result("s1", "phone", "a@b.c", TOKEN_A)]);
        let err = expect_err(validate_batch_results("s1", &items, resp));
        assert!(err.contains("kind"), "{err}");
    }

    #[test]
    fn wrong_original_fails() {
        let items = [("email", "a@b.c")];
        let resp = response(vec![result("s1", "email", "x@y.z", TOKEN_A)]);
        let err = expect_err(validate_batch_results("s1", &items, resp));
        assert!(err.contains("original does not match"), "{err}");
    }

    #[test]
    fn invalid_token_fails() {
        let items = [("email", "a@b.c")];
        let resp = response(vec![result("s1", "email", "a@b.c", "NOT_A_TOKEN")]);
        let err = expect_err(validate_batch_results("s1", &items, resp));
        assert!(err.contains("cannot resolve"), "{err}");
    }

    #[test]
    fn same_key_same_token_is_stable() {
        let items = [("email", "a@b.c"), ("email", "a@b.c")];
        let resp = response(vec![
            result("s1", "email", "a@b.c", TOKEN_A),
            result("s1", "email", "a@b.c", TOKEN_A),
        ]);
        let mappings = validate_batch_results("s1", &items, resp)
            .unwrap_or_else(|e| panic!("unexpected error: {e}"));
        assert_eq!(mappings[0].token, mappings[1].token);
    }

    #[test]
    fn same_key_different_token_fails() {
        let items = [("email", "a@b.c"), ("email", "a@b.c")];
        let resp = response(vec![
            result("s1", "email", "a@b.c", TOKEN_A),
            result("s1", "email", "a@b.c", TOKEN_B),
        ]);
        let err = expect_err(validate_batch_results("s1", &items, resp));
        assert!(err.contains("different tokens for the same kind"), "{err}");
    }

    #[test]
    fn different_keys_same_token_fails() {
        let items = [("email", "a@b.c"), ("phone", "555")];
        let resp = response(vec![
            result("s1", "email", "a@b.c", TOKEN_A),
            result("s1", "phone", "555", TOKEN_A),
        ]);
        let err = expect_err(validate_batch_results("s1", &items, resp));
        assert!(err.contains("aliased different values"), "{err}");
    }

    #[test]
    fn empty_batch_passes() {
        let items: [(&str, &str); 0] = [];
        let resp = response(vec![]);
        let mappings = validate_batch_results("s1", &items, resp)
            .unwrap_or_else(|e| panic!("unexpected error: {e}"));
        assert!(mappings.is_empty());
    }
}
