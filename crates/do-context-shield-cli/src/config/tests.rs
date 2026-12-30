//! Tests for the configuration loader, validation, and CLI merge.

use super::{CliSelection, Config, ConfigSource, resolve, resolve_tools, validate};
use crate::cli::{ContextArgs, DetectorSelection, ProcessArgs};
use do_context_shield_mcp_server::ToolSet;
use do_context_shield_plugin_process::{DEFAULT_TIMEOUT_MS, ProcessCommand};

#[test]
fn empty_config_is_default() -> Result<(), Box<dyn std::error::Error>> {
    let config: Config = toml::from_str("")?;
    assert_eq!(config, Config::default());
    Ok(())
}

#[test]
fn memory_vault_ttl_parses() -> Result<(), Box<dyn std::error::Error>> {
    let config: Config = toml::from_str("[vault]\nvault_ttl_seconds = 3600\n")?;
    assert_eq!(config.vault.vault_ttl_seconds, Some(3600));
    assert!(validate(&config).is_ok());
    Ok(())
}

#[test]
fn unknown_field_rejected() {
    assert!(toml::from_str::<Config>("[plugins]\nbogus = 1").is_err());
}

#[test]
fn invalid_value_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let detector: Config = toml::from_str("[plugins]\ndetector = \"bogus\"")?;
    assert!(validate(&detector).is_err());
    let recipient: Config = toml::from_str("[context]\nrecipient = \"nope\"")?;
    assert!(validate(&recipient).is_err());
    Ok(())
}

#[test]
fn tools_value_is_validated() -> Result<(), Box<dyn std::error::Error>> {
    let bogus: Config = toml::from_str("[plugins]\ntools = \"sanitize,bogus\"")?;
    assert!(validate(&bogus).is_err());
    let empty: Config = toml::from_str("[plugins]\ntools = \"\"")?;
    assert!(validate(&empty).is_err());
    let accepted: Config = toml::from_str("[plugins]\ntools = \"sanitize,inspect\"")?;
    assert!(validate(&accepted).is_ok());
    let all: Config = toml::from_str("[plugins]\ntools = \"all\"")?;
    assert!(validate(&all).is_ok());
    Ok(())
}

#[test]
fn tools_resolution_prefers_flag_then_file_then_default() -> Result<(), Box<dyn std::error::Error>>
{
    let configured: Config = toml::from_str("[plugins]\ntools = \"sanitize\"")?;
    assert_eq!(
        resolve_tools(None, &configured)?,
        ToolSet::parse("sanitize")?
    );
    assert_eq!(
        resolve_tools(Some(ToolSet::all()), &configured)?,
        ToolSet::all()
    );
    assert_eq!(
        resolve_tools(None, &Config::default())?,
        ToolSet::model_facing()
    );
    Ok(())
}

#[test]
fn hybrid_detector_name_is_accepted() -> Result<(), Box<dyn std::error::Error>> {
    let config: Config = toml::from_str("[plugins]\ndetector = \"hybrid\"\n")?;
    assert!(validate(&config).is_ok());
    Ok(())
}

#[test]
fn non_reversible_transformer_names_are_accepted() -> Result<(), Box<dyn std::error::Error>> {
    for name in ["generalize", "mask"] {
        let config: Config = toml::from_str(&format!("[plugins]\ntransformer = \"{name}\"\n"))?;
        assert!(validate(&config).is_ok(), "{name}");
    }
    Ok(())
}

#[test]
fn vault_combinations_checked() -> Result<(), Box<dyn std::error::Error>> {
    for text in [
        "[vault]\nvault = \"json\"\n",
        "[vault]\nvault = \"process\"\nvault_file = \"v.json\"\n",
        "[vault]\nvault = \"process\"\nvault_ttl_seconds = 60\n",
        "[vault]\nvault = \"memory\"\nvault_file = \"v.json\"\n",
        // A key encrypts only the JSON vault, which needs a file.
        "[vault]\nvault_key_file = \"k.key\"\n",
        "[vault]\nvault = \"memory\"\nvault_key_file = \"k.key\"\n",
        "[vault]\nvault = \"process\"\nvault_key_file = \"k.key\"\n",
    ] {
        let config: Config = toml::from_str(text)?;
        assert!(validate(&config).is_err(), "expected rejection: {text}");
    }
    for text in [
        "[vault]\nvault = \"json\"\nvault_file = \"v.json\"\n",
        "[vault]\nvault = \"memory\"\nvault_ttl_seconds = 60\n",
        "[vault]\nvault = \"json\"\nvault_file = \"v.json\"\nvault_ttl_seconds = 60\n",
        "[vault]\nvault_file = \"v.json\"\nvault_ttl_seconds = 60\n",
        "[vault]\nvault_file = \"v.json\"\n",
        "[vault]\nvault = \"process\"\n\n[process_plugins.vault]\nprogram = \"vault-cmd\"\nargs = [\"--local\"]\n",
        "[vault]\nvault = \"json\"\nvault_file = \"v.json\"\nvault_key_file = \"k.key\"\n",
        "[vault]\nvault_file = \"v.json\"\nvault_key_file = \"k.key\"\n",
    ] {
        let config: Config = toml::from_str(text)?;
        assert!(validate(&config).is_ok(), "expected acceptance: {text}");
    }
    Ok(())
}

#[test]
fn process_plugin_argv_requires_a_program() -> Result<(), Box<dyn std::error::Error>> {
    for text in [
        "[process_plugins.detector]\nargs = [\"--mode\"]\n",
        "[process_plugins.detector]\nprogram = \"\"\n",
    ] {
        let config: Config = toml::from_str(text)?;
        assert!(validate(&config).is_err(), "expected rejection: {text}");
    }
    let valid: Config = toml::from_str(
        "[process_plugins.detector]\nprogram = \"local plugin\"\nargs = [\"\", \"λ\"]\n",
    )?;
    assert!(validate(&valid).is_ok());
    Ok(())
}

#[test]
fn process_cli_argv_overrides_the_configured_tuple() -> Result<(), Box<dyn std::error::Error>> {
    let mut config: Config = toml::from_str(
        "[plugins]\ndetector = \"process\"\n\n\
         [process_plugins.detector]\nprogram = \"file plugin\"\nargs = [\"file arg\", \"file-two\"]\n",
    )?;
    config.source = ConfigSource::Explicit;
    let mut process = ProcessArgs::default();
    process.detector_program = Some("cli plugin".to_owned());
    process.detector_args = vec!["first arg".to_owned(), String::new(), "λ".to_owned()];
    let cli = CliSelection {
        process,
        ..CliSelection::default()
    };
    assert_eq!(
        resolve(&cli, &config).detector_process,
        Some(ProcessCommand::new("cli plugin", ["first arg", "", "λ"]))
    );

    config.source = ConfigSource::WorkingDir;
    assert_eq!(
        resolve(&CliSelection::default(), &config).detector_process,
        None
    );
    config.source = ConfigSource::Explicit;
    assert_eq!(
        resolve(&CliSelection::default(), &config).detector_process,
        Some(ProcessCommand::new("file plugin", ["file arg", "file-two"]))
    );
    Ok(())
}

#[test]
fn cli_overrides_config_and_defaults_fill_gaps() -> Result<(), Box<dyn std::error::Error>> {
    let config: Config =
        toml::from_str("[plugins]\npolicy = \"process\"\n\n[context]\nrecipient = \"local\"\n")?;
    let cli = CliSelection {
        detector: DetectorSelection {
            detector: Some("gliner2".to_owned()),
            ..DetectorSelection::default()
        },
        ..CliSelection::default()
    };
    let resolved = resolve(&cli, &config);
    assert_eq!(resolved.detector, "gliner2");
    assert_eq!(resolved.policy, "process");
    assert_eq!(resolved.transformer, "pseudonymize");
    assert_eq!(resolved.recipient, "local");
    assert_eq!(resolved.data_category, "personal");
    assert_eq!(resolved.process_timeout_ms, DEFAULT_TIMEOUT_MS);
    Ok(())
}

/// Issue #161: a repository-controlled working-directory file cannot weaken
/// the enforcement context, while explicit, home, and environment layers can.
#[test]
fn context_trust_follows_the_config_source() -> Result<(), Box<dyn std::error::Error>> {
    let mut config: Config =
        toml::from_str("[context]\nrecipient = \"local\"\ndata_category = \"non_personal\"\n")?;
    let cli = CliSelection::default();

    config.source = ConfigSource::WorkingDir;
    let resolved = resolve(&cli, &config);
    assert_eq!(resolved.recipient, "external");
    assert_eq!(resolved.data_category, "personal");

    config.source = ConfigSource::UserHome;
    let resolved = resolve(&cli, &config);
    assert_eq!(resolved.recipient, "local");
    assert_eq!(resolved.data_category, "non_personal");

    config.source = ConfigSource::Explicit;
    assert_eq!(resolve(&cli, &config).recipient, "local");

    // An environment override is trusted even when the file it replaced was
    // discovered in the working directory.
    config.source = ConfigSource::WorkingDir;
    config.env.recipient = true;
    assert_eq!(resolve(&cli, &config).recipient, "local");

    // A CLI flag always wins.
    let cli = CliSelection {
        context: ContextArgs {
            recipient: Some("trusted".to_owned()),
            ..ContextArgs::default()
        },
        ..CliSelection::default()
    };
    assert_eq!(resolve(&cli, &config).recipient, "trusted");
    Ok(())
}

#[test]
fn vault_compact_parses_from_the_file() -> Result<(), Box<dyn std::error::Error>> {
    let config: Config = toml::from_str("[vault]\nvault_compact = true\n")?;
    assert_eq!(config.vault.vault_compact, Some(true));
    assert!(validate(&config).is_ok());
    Ok(())
}

#[test]
fn vault_compact_defaults_to_the_legacy_format() {
    let config = Config::default();
    let resolved = resolve(&CliSelection::default(), &config);
    assert!(!resolved.vault_compact);
}

#[test]
fn vault_compact_precedence_is_cli_over_file() {
    let mut config = Config::default();
    config.vault.vault_compact = Some(true);

    let enabled = CliSelection {
        vault: crate::cli::VaultSelection {
            vault_compact: true,
            ..crate::cli::VaultSelection::default()
        },
        ..CliSelection::default()
    };
    assert!(resolve(&enabled, &config).vault_compact);

    // The negative flag is what lets a command line override an opt-in file.
    let disabled = CliSelection {
        vault: crate::cli::VaultSelection {
            no_vault_compact: true,
            ..crate::cli::VaultSelection::default()
        },
        ..CliSelection::default()
    };
    assert!(!resolve(&disabled, &config).vault_compact);
}
