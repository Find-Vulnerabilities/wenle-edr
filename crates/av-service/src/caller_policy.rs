//! Which signed callers may be allowlisted for protected-process reads.
//!
//! A valid signature is not a permission. PowerShell, cmd and rundll32 are all
//! Microsoft-signed, and any of them can read another process's memory if it is
//! told to. The allowlist is therefore deliberately tiny and path-bound:
//!
//! * the image must verify to a trusted Microsoft signer;
//! * it must live under `C:\Windows\System32` (not SysWOW64, not a user path);
//! * and it must be one of the specific diagnostics that legitimately needs the
//!   read: WerFault, WerFaultSecure, or Task Manager's dump path.
//!
//! The decision is pure so it can be tested without a process, a signature, or
//! Windows. The driver's PID allowlist is a separate layer; this module only
//! answers "would this caller be allowed if it proved this".

use std::path::Path;

/// The diagnostics whose memory reads are expected.
///
/// `taskmgr.exe` is here only for its dump/creation path. It is not a general
/// "signed Microsoft process" exception.
pub const ALLOWED_IMAGES: [&str; 3] = ["werfault.exe", "werfaultsecure.exe", "taskmgr.exe"];

/// Why a caller was or was not allowlisted, in a sentence suitable for a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerDecision {
    /// Trusted Microsoft signature, System32 path and an allowed image.
    Allow,
    /// Not a trusted signature.
    DenyUntrusted,
    /// Trusted, but not signed by Microsoft.
    DenySigner,
    /// Trusted Microsoft signer, but outside System32.
    DenyPath,
    /// Trusted Microsoft System32 image that is not on the allowlist.
    DenyImage,
}

impl CallerDecision {
    /// `true` only for [`CallerDecision::Allow`].
    pub const fn allowed(self) -> bool {
        matches!(self, CallerDecision::Allow)
    }

    /// The sentence a log can carry.
    pub const fn reason(self) -> &'static str {
        match self {
            CallerDecision::Allow => "trusted Microsoft System32 diagnostic on the allowlist",
            CallerDecision::DenyUntrusted => "the image has no trusted signature",
            CallerDecision::DenySigner => "the signer is not Microsoft",
            CallerDecision::DenyPath => "the image is not under C:\\Windows\\System32",
            CallerDecision::DenyImage => "the image is not on the protected-memory allowlist",
        }
    }
}

/// Decide whether `path` would be allowlisted, given whether its signature is
/// trusted and its signer's rendered subject.
pub fn decide(path: &Path, trusted: bool, signer: &str) -> CallerDecision {
    if !trusted {
        return CallerDecision::DenyUntrusted;
    }
    if !signer.to_ascii_lowercase().contains("microsoft") {
        return CallerDecision::DenySigner;
    }
    let text = path.to_string_lossy().to_ascii_lowercase();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let under_system32 = text.starts_with(r"c:\windows\system32\");
    if !under_system32 {
        return CallerDecision::DenyPath;
    }
    let image = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ALLOWED_IMAGES.contains(&image.as_str()) {
        CallerDecision::Allow
    } else {
        CallerDecision::DenyImage
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(value: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(value)
    }

    #[test]
    fn werfault_is_allowed_only_under_system32_with_a_microsoft_signature() {
        assert!(decide(
            &path(r"C:\Windows\System32\WerFault.exe"),
            true,
            "CN=Microsoft Windows, O=Microsoft Corporation"
        )
        .allowed());
        assert!(!decide(
            &path(r"C:\Windows\System32\WerFault.exe"),
            false,
            "CN=Microsoft Windows"
        )
        .allowed());
        assert!(!decide(
            &path(r"C:\Windows\System32\WerFault.exe"),
            true,
            "CN=Contoso"
        )
        .allowed());
        assert!(!decide(
            &path(r"C:\Users\wensz\Downloads\WerFault.exe"),
            true,
            "CN=Microsoft Windows"
        )
        .allowed());
    }

    #[test]
    fn signed_microsoft_tools_are_not_blanket_allowed() {
        for name in [
            "powershell.exe",
            "cmd.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "svchost.exe",
        ] {
            let decision = decide(
                &path(&format!(r"C:\Windows\System32\{name}")),
                true,
                "CN=Microsoft Windows",
            );
            assert_eq!(decision, CallerDecision::DenyImage, "{name}");
        }
    }

    #[test]
    fn syswow64_is_not_system32() {
        assert_eq!(
            decide(
                &path(r"C:\Windows\SysWOW64\WerFault.exe"),
                true,
                "CN=Microsoft Windows"
            ),
            CallerDecision::DenyPath
        );
    }

    #[test]
    fn path_compare_ignores_case_and_extended_prefix() {
        assert!(decide(
            &path(r"\\?\C:\WINDOWS\system32\TaskMgr.exe"),
            true,
            "CN=Microsoft Windows"
        )
        .allowed());
    }
}
