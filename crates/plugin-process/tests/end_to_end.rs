//! End-to-end pipeline test: detect, plan, transform, and restore all run
//! through configured child processes.

mod common;

use common::command;
use do_context_shield_core::PrivacyPipeline;
use do_context_shield_plugin_api::{ProcessingContext, ScopeId};
use do_context_shield_plugin_process::{
    ProcessConfig, ProcessDetector, ProcessPolicy, ProcessTransformer, ProcessVault,
};

fn pipeline() -> PrivacyPipeline {
    PrivacyPipeline::new(
        Box::new(ProcessDetector::new(ProcessConfig::with_command(command(
            "detect-ok",
        )))),
        Box::new(ProcessPolicy::new(ProcessConfig::with_command(command(
            "plan-ok",
        )))),
        Box::new(ProcessTransformer::new(ProcessConfig::with_command(
            command("transform-ok"),
        ))),
        Box::new(ProcessVault::new(ProcessConfig::with_command(command(
            "vault-ok",
        )))),
    )
}

fn scope(name: &str) -> ScopeId {
    ScopeId(name.to_owned())
}

#[test]
fn sanitizes_and_restores_across_process_plugins() {
    let mut pipeline = pipeline();
    let result = match pipeline.sanitize(
        &scope("s1"),
        "alice@example.com",
        &ProcessingContext::default(),
    ) {
        Ok(result) => result,
        Err(error) => panic!("sanitize failed: {error}"),
    };
    assert_eq!(result.text, "__DO_PRIVATE_EMAIL_1__");
    let restored = match pipeline.restore(&scope("s1"), &result.text) {
        Ok(restored) => restored,
        Err(error) => panic!("restore failed: {error}"),
    };
    assert_eq!(restored, "alice@example.com");
}

#[test]
fn restore_is_limited_to_the_vault_scope() {
    let mut pipeline = pipeline();
    let result = match pipeline.sanitize(
        &scope("s1"),
        "alice@example.com",
        &ProcessingContext::default(),
    ) {
        Ok(result) => result,
        Err(error) => panic!("sanitize failed: {error}"),
    };
    let untouched = match pipeline.restore(&scope("other"), &result.text) {
        Ok(restored) => restored,
        Err(error) => panic!("restore failed: {error}"),
    };
    assert_eq!(untouched, result.text);
}

#[test]
fn compact_tokens_sanitize_and_restore_across_process_plugins() {
    // Parity with the local compact vaults: the pipeline emits the 31-char
    // compact token and restores it through the same process vault.
    let mut pipeline = PrivacyPipeline::new(
        Box::new(ProcessDetector::new(ProcessConfig::with_command(command(
            "detect-ok",
        )))),
        Box::new(ProcessPolicy::new(ProcessConfig::with_command(command(
            "plan-ok",
        )))),
        Box::new(ProcessTransformer::new(ProcessConfig::with_command(
            command("transform-compact"),
        ))),
        Box::new(
            ProcessVault::new(ProcessConfig::with_command(command("vault-compact")))
                .with_compact(true),
        ),
    );
    let result = match pipeline.sanitize(
        &scope("s1"),
        "alice@example.com",
        &ProcessingContext::default(),
    ) {
        Ok(result) => result,
        Err(error) => panic!("sanitize failed: {error}"),
    };
    assert_eq!(result.text, "__DO_PRIVATE_0123456789ABCDEF__");
    assert_eq!(result.text.len(), 31);
    let restored = match pipeline.restore(&scope("s1"), &result.text) {
        Ok(restored) => restored,
        Err(error) => panic!("restore failed: {error}"),
    };
    assert_eq!(restored, "alice@example.com");
}
