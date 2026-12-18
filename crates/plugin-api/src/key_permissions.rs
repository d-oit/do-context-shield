//! Shared owner-only permission checks for secret key files.
//!
//! The vault key reader and the canary key reader use one validation policy:
//! on Unix the mode must not grant any group or other bit, and on Windows the
//! DACL may grant access only to the effective user, SYSTEM, and Built-in
//! Administrators, with an allow entry for the current user. Other platforms
//! skip the check. Checks return a small path-free category; each boundary
//! maps it to its own diagnostic, so option names and remediation stay local
//! and no path, OS error text, or mode bits are ever formatted here.

use std::path::Path;

/// Path-free reason a key-file permission check failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyFilePermissionError {
    /// The file does not exist.
    Missing,
    /// The file or its permissions could not be inspected.
    Inaccessible,
    /// Group, other, or non-approved principals can access the file, or the
    /// current user has no allow entry.
    NotOwnerOnly,
    /// The effective user identity could not be read.
    IdentityUnavailable,
    /// The path is not valid UTF-8 and cannot be inspected on this platform.
    UnsupportedPath,
}

/// Reject a key file that another local principal could read.
///
/// On Unix a mode with any group or other permission bit fails; on Windows
/// the path ACL is inspected and its allow ACEs are limited to the effective
/// user, SYSTEM, and Built-in Administrators. A missing file, an unreadable
/// ACL, an empty DACL, an absent current-user allow entry, a callback/object
/// or unknown ACE, and a non-approved allow SID all fail closed. The result
/// never carries a path or OS error text.
///
/// # Errors
///
/// Returns [`KeyFilePermissionError::Missing`] when the file does not exist,
/// [`KeyFilePermissionError::Inaccessible`] when it or its ACL cannot be
/// inspected, [`KeyFilePermissionError::NotOwnerOnly`] when the platform
/// policy is violated, [`KeyFilePermissionError::UnsupportedPath`] for a
/// non-UTF-8 path on Windows, and [`KeyFilePermissionError::IdentityUnavailable`]
/// when the effective Windows token SID cannot be read.
pub fn check_owner_only_key_file(path: &Path) -> Result<(), KeyFilePermissionError> {
    #[cfg(unix)]
    {
        unix_check(path)
    }
    #[cfg(windows)]
    {
        windows_check(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Inspect one path once and map the OS failure to a path-free category.
#[cfg(any(unix, windows))]
fn metadata(path: &Path) -> Result<std::fs::Metadata, KeyFilePermissionError> {
    std::fs::metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            KeyFilePermissionError::Missing
        } else {
            KeyFilePermissionError::Inaccessible
        }
    })
}

#[cfg(unix)]
fn unix_check(path: &Path) -> Result<(), KeyFilePermissionError> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = metadata(path)?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(KeyFilePermissionError::NotOwnerOnly);
    }
    Ok(())
}

/// Well-known SID of the local SYSTEM account.
#[cfg(windows)]
const SYSTEM_SID: &str = "S-1-5-18";
/// Well-known SID of Built-in Administrators.
#[cfg(windows)]
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

#[cfg(windows)]
fn windows_check(path: &Path) -> Result<(), KeyFilePermissionError> {
    use windows_acl::acl::{ACL, AceType};

    metadata(path)?;
    let path_str = path
        .to_str()
        .ok_or(KeyFilePermissionError::UnsupportedPath)?;
    let acl =
        ACL::from_file_path(path_str, false).map_err(|_| KeyFilePermissionError::Inaccessible)?;
    let entries = acl
        .all()
        .map_err(|_| KeyFilePermissionError::Inaccessible)?;
    if entries.is_empty() {
        return Err(KeyFilePermissionError::NotOwnerOnly);
    }
    let current_sid = current_user_sid().ok_or(KeyFilePermissionError::IdentityUnavailable)?;
    let mut has_owner_allow = false;

    for entry in entries {
        match entry.entry_type {
            AceType::AccessAllow => {
                let sid = entry.string_sid.as_str();
                if sid == current_sid.as_str() {
                    has_owner_allow = true;
                } else if sid != SYSTEM_SID && sid != ADMINISTRATORS_SID {
                    return Err(KeyFilePermissionError::NotOwnerOnly);
                }
            }
            AceType::AccessDeny
            | AceType::AccessDenyCallback
            | AceType::AccessDenyObject
            | AceType::AccessDenyCallbackObject
            | AceType::SystemAudit
            | AceType::SystemAuditCallback
            | AceType::SystemAuditObject
            | AceType::SystemAuditCallbackObject
            | AceType::SystemMandatoryLabel
            | AceType::SystemResourceAttribute => {
                // Deny entries and SACL metadata do not grant access.
            }
            _ => {
                // Fail closed on callback allows, object allows, and unknown ACE types.
                return Err(KeyFilePermissionError::NotOwnerOnly);
            }
        }
    }

    if has_owner_allow {
        Ok(())
    } else {
        Err(KeyFilePermissionError::NotOwnerOnly)
    }
}

/// The SID of the current thread's effective Windows token.
#[cfg(windows)]
#[must_use]
pub fn current_user_sid() -> Option<String> {
    use winsafe::{self as w, co};

    let token = w::HACCESSTOKEN::GetCurrentThreadEffectiveToken();
    let info = token
        .GetTokenInformation(co::TOKEN_INFORMATION_CLASS::User)
        .ok()?;
    let w::TokenInfo::User(user) = info else {
        return None;
    };
    user.User.Sid().map(|sid| sid.to_string())
}

#[cfg(all(test, windows))]
#[test]
fn effective_token_sid_matches_windows_identity() {
    let actual =
        current_user_sid().unwrap_or_else(|| panic!("cannot read effective Windows token SID"));
    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
        ])
        .output();
    let expected = match output {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        Ok(output) => panic!(
            "PowerShell could not read the current Windows SID: {}",
            output.status
        ),
        Err(error) => panic!("cannot execute PowerShell to read the current Windows SID: {error}"),
    };
    assert!(
        actual == expected,
        "effective token SID must match WindowsIdentity.GetCurrent().User.Value"
    );
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// Lowercase hex digits for the unique temporary-file suffix.
    const HEX: &[u8; 16] = b"0123456789abcdef";

    /// Create an owner-only file in the temporary directory under a unique name.
    fn temp_file(name: &str, mode: u32) -> std::path::PathBuf {
        let mut suffix = [0_u8; 8];
        assert!(
            getrandom::fill(&mut suffix).is_ok(),
            "cannot generate a temporary file suffix"
        );
        let mut suffix_text = String::with_capacity(16);
        for byte in suffix {
            suffix_text.push(HEX[usize::from(byte >> 4)] as char);
            suffix_text.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        let path = std::env::temp_dir().join(format!("dcs-key-perm-{name}-{suffix_text}"));
        if let Err(error) = fs::write(&path, "key material placeholder") {
            panic!("cannot write {}: {error}", path.display());
        }
        if let Err(error) = fs::set_permissions(&path, fs::Permissions::from_mode(mode)) {
            panic!("cannot set mode on {}: {error}", path.display());
        }
        path
    }

    #[test]
    fn owner_only_mode_table_is_enforced() {
        let cases = [
            (0o600, Ok(())),
            (0o400, Ok(())),
            (0o640, Err(KeyFilePermissionError::NotOwnerOnly)),
            (0o604, Err(KeyFilePermissionError::NotOwnerOnly)),
            (0o660, Err(KeyFilePermissionError::NotOwnerOnly)),
            (0o644, Err(KeyFilePermissionError::NotOwnerOnly)),
        ];
        for (mode, expected) in cases {
            let path = temp_file(&format!("mode-{mode:o}"), mode);
            assert_eq!(check_owner_only_key_file(&path), expected, "mode {mode:o}");
            let _ = fs::remove_file(path);
        }
    }

    #[test]
    fn missing_file_is_a_missing_category() {
        let path = std::env::temp_dir().join("dcs-key-perm-definitely-missing");
        let _ = fs::remove_file(&path);
        assert_eq!(
            check_owner_only_key_file(&path),
            Err(KeyFilePermissionError::Missing)
        );
    }
}
