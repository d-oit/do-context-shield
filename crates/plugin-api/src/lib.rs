//! Stable plugin contracts for `do-context-shield`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A logical session for reversible mappings.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct ScopeId(pub String);

/// A detected entity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entity {
    /// Stable kind name, e.g. `email` or `iban`.
    pub kind: String,
    /// Byte offset of the entity start.
    pub start: usize,
    /// Byte offset immediately after the entity.
    pub end: usize,
    /// Original matched text.
    pub value: String,
    /// Detector confidence in the range 0..=1.
    pub confidence: f32,
}

/// Action selected by a policy plugin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// Leave the value unchanged.
    Keep,
    /// Replace it with a reversible pseudonym.
    Pseudonymize,
    /// Remove the value irreversibly.
    Redact,
    /// Reject the entire input; the pipeline returns an error, not sanitized text.
    Block,
}

impl Action {
    /// Lowercase name used by the process protocol and the audit log.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Pseudonymize => "pseudonymize",
            Self::Redact => "redact",
            Self::Block => "block",
        }
    }
}

/// Entity plus policy decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlannedEntity {
    /// Detected entity.
    pub entity: Entity,
    /// Transformation action.
    pub action: Action,
}

/// Result returned by a transformation plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformResult {
    /// Sanitized text.
    pub text: String,
    /// Reversible mappings generated during transformation.
    pub mappings: Vec<Mapping>,
}

/// A reversible mapping held by a vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mapping {
    /// Entity kind.
    pub kind: String,
    /// Original value.
    pub original: String,
    /// Replacement token.
    pub token: String,
}

mod audit;
mod context;
mod key_permissions;
mod placeholder;
mod reason;
mod secret;
mod spans;
mod traits;
#[cfg(windows)]
pub use key_permissions::current_user_sid;
pub use key_permissions::{KeyFilePermissionError, check_owner_only_key_file};
pub use reason::{DecisionReason, ReasonCode};

pub use audit::{
    ActionCount, AuditContext, AuditError, AuditEvent, AuditOperation, AuditOutcome, AuditSink,
};
pub use context::{DataCategory, ProcessingContext, RecipientClass, is_valid_jurisdiction};
pub use placeholder::{
    compact_placeholder_from_entropy, is_any_minted_placeholder_token,
    is_compact_placeholder_token, is_minted_placeholder_token, is_placeholder_token,
    is_valid_placeholder_kind, mint_compact_placeholder, mint_placeholder,
};
pub use secret::is_secret_kind;
pub use spans::resolve_overlaps;
pub use traits::{
    Detector, JudgeError, Judgment, Policy, SemanticJudge, SemanticLabel, Transformer, Vault,
    validate_judgments,
};

/// Detector failures.
#[derive(Debug, Error)]
pub enum DetectorError {
    /// Detector configuration or runtime error.
    ///
    /// The text is surfaced to callers; it must not embed raw input or
    /// original values. The pipeline scrubs the values it knows, but the
    /// contract belongs to the plugin.
    #[error("detector error: {0}")]
    Message(String),
}

/// Policy failures.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Policy configuration or runtime error.
    ///
    /// The text is surfaced to callers; it must not embed raw input or
    /// original values. The pipeline scrubs the values it knows, but the
    /// contract belongs to the plugin.
    #[error("policy error: {0}")]
    Message(String),
}

/// Transformer failures.
#[derive(Debug, Error)]
pub enum TransformError {
    /// Transformation failure.
    ///
    /// The text is surfaced to callers; it must not embed raw input or
    /// original values. The pipeline scrubs the values it knows, but the
    /// contract belongs to the plugin.
    #[error("transform error: {0}")]
    Message(String),
}

/// Vault failures.
#[derive(Debug, Error)]
pub enum VaultError {
    /// Vault operation failure.
    ///
    /// The text is surfaced to callers; it must not embed raw input or
    /// original values. The pipeline scrubs the values it knows, but the
    /// contract belongs to the plugin.
    #[error("vault error: {0}")]
    Message(String),
}

#[cfg(test)]
mod tests {
    use super::{
        Action, AuditEvent, AuditOperation, AuditOutcome, DataCategory, ScopeId, SemanticLabel,
        is_any_minted_placeholder_token, is_compact_placeholder_token, is_minted_placeholder_token,
        is_placeholder_token, is_valid_placeholder_kind, mint_compact_placeholder,
        mint_placeholder,
    };

    #[test]
    fn minted_tokens_are_shaped_and_unguessable() {
        let first = match mint_placeholder("full_name", 1) {
            Ok(token) => token,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(is_placeholder_token(&first), "{first}");
        assert!(is_minted_placeholder_token(&first), "{first}");
        assert!(first.starts_with("__DO_PRIVATE_FULL_NAME_1_"), "{first}");
        let second = match mint_placeholder("full_name", 1) {
            Ok(token) => token,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert_ne!(first, second, "each mapping mints its own entropy");
    }

    #[test]
    fn invalid_kinds_cannot_be_minted() {
        for kind in ["email__x", "email-address", "ü-email", "_email", "email_"] {
            assert!(
                mint_placeholder(kind, 1).is_err(),
                "kind `{kind}` must not produce an unrestorable token"
            );
        }
        assert!(!is_placeholder_token("__DO_PRIVATE_EMAIL__X__"));
        assert!(is_placeholder_token("__DO_PRIVATE_REDACTED__"));
        assert!(!is_minted_placeholder_token("__DO_PRIVATE_EMAIL_1__"));
    }

    #[test]
    fn action_names_match_the_documented_wire_contract() {
        // The lowercase names are the process-protocol and audit-log surface,
        // so `as_str` must return exactly what `plugin-process`'s `parse_action`
        // accepts and the docs show.
        for (action, name) in [
            (Action::Keep, "keep"),
            (Action::Pseudonymize, "pseudonymize"),
            (Action::Redact, "redact"),
            (Action::Block, "block"),
        ] {
            assert_eq!(action.as_str(), name);
        }
    }

    #[test]
    fn audit_events_are_stamped_with_the_wall_clock() {
        // A fixed past bound cannot be flaky (the clock only moves forward),
        // and a constant 0/1 stamp can never reach it.
        let event = AuditEvent::new(
            AuditOperation::Forget,
            &ScopeId("test".to_owned()),
            AuditOutcome::Ok,
        );
        assert!(
            event.time_unix > 1_735_689_600,
            "audit stamp must be real Unix seconds: {}",
            event.time_unix
        );
    }

    #[test]
    fn protocol_names_round_trip_through_parse() {
        // Wire names are the process-protocol and config surface: every arm
        // of both parses must resolve, and unknown names must stay rejected.
        for (name, category) in [
            ("non_personal", DataCategory::NonPersonal),
            ("personal", DataCategory::Personal),
            ("special_category", DataCategory::SpecialCategory),
        ] {
            assert_eq!(DataCategory::parse(name), Some(category), "{name}");
            assert_eq!(category.as_str(), name);
        }
        assert_eq!(DataCategory::parse("nope"), None);
        for (name, label) in [
            ("personal", SemanticLabel::Personal),
            ("business", SemanticLabel::Business),
            ("test", SemanticLabel::Test),
            ("secret", SemanticLabel::Secret),
        ] {
            assert_eq!(SemanticLabel::parse(name), Some(label), "{name}");
        }
        assert_eq!(SemanticLabel::parse("nope"), None);
    }

    #[test]
    fn minted_token_guards_reject_entropy_kind_and_counter_shapes() {
        // Each guard is load-bearing: a non-hex entropy, an invalid kind, or an
        // empty counter must never count as a minted (resolvable) token.
        assert!(
            !is_minted_placeholder_token("__DO_PRIVATE_EMAIL_1_zzzzzzzzzzzzzzzz__"),
            "non-hex entropy"
        );
        assert!(
            !is_minted_placeholder_token("__DO_PRIVATE_EMAIL-X_1_0123456789abcdef__"),
            "invalid kind"
        );
        assert!(
            !is_minted_placeholder_token("__DO_PRIVATE_EMAIL__0123456789abcdef__"),
            "empty counter"
        );
    }

    #[test]
    fn minted_check_requires_a_decimal_counter() {
        assert!(!is_minted_placeholder_token(
            "__DO_PRIVATE_email_x_0123456789abcdef__"
        ));
        assert!(is_minted_placeholder_token(
            "__DO_PRIVATE_email_1_0123456789abcdef__"
        ));
    }

    #[test]
    fn placeholder_kinds_are_validated_for_shape() {
        for kind in ["email", "full_name", "card_cvv", "apiKey2"] {
            assert!(is_valid_placeholder_kind(kind), "{kind}");
        }
        for kind in [
            "",
            "email__x",
            "_email",
            "email_",
            "email-address",
            "ü-email",
        ] {
            assert!(!is_valid_placeholder_kind(kind), "{kind}");
        }
    }

    #[test]
    fn compact_tokens_are_shaped_and_unguessable() {
        let first = match mint_compact_placeholder() {
            Ok(token) => token,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(is_placeholder_token(&first), "{first}");
        assert!(is_compact_placeholder_token(&first), "{first}");
        assert!(is_any_minted_placeholder_token(&first), "{first}");
        assert!(
            !is_minted_placeholder_token(&first),
            "compact is not legacy"
        );
        assert_eq!(first.len(), 31, "compact token is 31 chars: {first}");
        let second = match mint_compact_placeholder() {
            Ok(token) => token,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert_ne!(first, second, "each compact token has fresh entropy");
    }

    #[test]
    fn compact_format_is_distinguishable_from_legacy() {
        // Legacy format always has underscores in the inner body.
        let legacy = match mint_placeholder("email", 1) {
            Ok(token) => token,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(is_minted_placeholder_token(&legacy));
        assert!(!is_compact_placeholder_token(&legacy));
        assert!(is_any_minted_placeholder_token(&legacy));

        // Compact format has no underscores in the inner body.
        let compact = match mint_compact_placeholder() {
            Ok(token) => token,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(is_compact_placeholder_token(&compact));
        assert!(!is_minted_placeholder_token(&compact));
        assert!(is_any_minted_placeholder_token(&compact));
    }

    #[test]
    fn compact_rejects_wrong_lengths_and_non_hex() {
        // Too short.
        assert!(!is_compact_placeholder_token("__DO_PRIVATE_ABC123__"));
        // Too long.
        assert!(!is_compact_placeholder_token(
            "__DO_PRIVATE_0123456789abcdef0123__"
        ));
        // Non-hex characters.
        assert!(!is_compact_placeholder_token(
            "__DO_PRIVATE_zzzzzzzzzzzzzzzz__"
        ));
        // Contains underscore (would be legacy shape).
        assert!(!is_compact_placeholder_token(
            "__DO_PRIVATE_EMAIL_1_0123456789abcdef__"
        ));
        // Missing delimiters.
        assert!(!is_compact_placeholder_token(
            "__DO_PRIVATE_0123456789abcdef"
        ));
        assert!(!is_compact_placeholder_token(
            "DO_PRIVATE_0123456789abcdef__"
        ));
    }

    #[test]
    fn any_minted_accepts_both_formats() {
        let legacy = match mint_placeholder("email", 1) {
            Ok(token) => token,
            Err(error) => panic!("unexpected error: {error}"),
        };
        let compact = match mint_compact_placeholder() {
            Ok(token) => token,
            Err(error) => panic!("unexpected error: {error}"),
        };
        assert!(is_any_minted_placeholder_token(&legacy));
        assert!(is_any_minted_placeholder_token(&compact));
        // Non-tokens are rejected.
        assert!(!is_any_minted_placeholder_token("hello"));
        assert!(!is_any_minted_placeholder_token("__DO_PRIVATE___"));
        assert!(!is_any_minted_placeholder_token("__DO_PRIVATE_EMAIL__"));
    }
}
