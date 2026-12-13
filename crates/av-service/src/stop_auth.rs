//! One-shot authorization for stopping the protected service.
//!
//! `wenle auth stop` asks Windows Hello to sign a challenge and writes
//! `stop.authorization` beside the public key. The SCM STOP handler consumes
//! that file once; an ordinary Task Manager/SCM stop has no file and is refused.
//!
//! This is a user-mode gate. A local administrator can replace the public key,
//! unload the driver or simply reinstall; the file makes accidental/casual
//! stops impossible and gives the honest caller a signed, replay-resistant
//! path.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const PUBLIC_KEY: &str = "stop-pubkey.hex";
const AUTHORIZATION: &str = "stop.authorization";
const MAX_AGE_SECS: u64 = 120;
const MESSAGE_PREFIX: &[u8] = b"wenle-stop:v1:";
const UNINSTALL_PREFIX: &[u8] = b"wenle-uninstall:v1:";
const UNINSTALL_AUTHORIZATION: &str = "uninstall.authorization";

/// Consume a valid authorization file. Returns false for anything malformed,
/// expired, replayed, or signed by the wrong key. The file is removed only on
/// success, so a malformed attempt does not destroy a later legitimate one.
pub fn consume(data_dir: &Path) -> bool {
    consume_authorization(data_dir, AUTHORIZATION, MESSAGE_PREFIX)
}

/// Consume the Hello-signed one-shot uninstall authorization.
pub fn consume_uninstall(data_dir: &Path) -> bool {
    consume_authorization(data_dir, UNINSTALL_AUTHORIZATION, UNINSTALL_PREFIX)
}

fn consume_authorization(data_dir: &Path, authorization: &str, prefix: &[u8]) -> bool {
    let public = read_trimmed(&data_dir.join(PUBLIC_KEY));
    let Some(public) = public else {
        return false;
    };
    let auth_path = data_dir.join(authorization);
    let Some(text) = read_trimmed(&auth_path) else {
        return false;
    };

    let mut challenge = None;
    let mut expires = None;
    let mut signature = None;
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "challenge" => challenge = decode_hex(value),
            "expires" => expires = value.parse::<u64>().ok(),
            "signature" => signature = decode_hex(value),
            _ => {}
        }
    }

    let (Some(challenge), Some(expires), Some(signature)) =
        (challenge, expires, signature)
    else {
        return false;
    };
    if challenge.len() != 32 || signature.len() != 64 {
        return false;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    if expires < now || expires > now.saturating_add(MAX_AGE_SECS) {
        return false;
    }

    let mut message = Vec::with_capacity(prefix.len() + 8 + challenge.len());
    message.extend_from_slice(prefix);
    message.extend_from_slice(&challenge);
    message.extend_from_slice(&expires.to_le_bytes());
    if !av_auth::verify(&public, &message, &signature) {
        return false;
    }

    let _ = std::fs::remove_file(&auth_path);
    true
}

/// The exact message the helper signs. Used by `wenle auth stop` and tests.
pub fn message(challenge: &[u8], expires: u64) -> Vec<u8> {
    let mut message = Vec::with_capacity(MESSAGE_PREFIX.len() + 8 + challenge.len());
    message.extend_from_slice(MESSAGE_PREFIX);
    message.extend_from_slice(challenge);
    message.extend_from_slice(&expires.to_le_bytes());
    message
}

/// The exact message the uninstall helper signs.
pub fn uninstall_message(challenge: &[u8], expires: u64) -> Vec<u8> {
    let mut message = Vec::with_capacity(UNINSTALL_PREFIX.len() + 8 + challenge.len());
    message.extend_from_slice(UNINSTALL_PREFIX);
    message.extend_from_slice(challenge);
    message.extend_from_slice(&expires.to_le_bytes());
    message
}

fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_authorization_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!consume(dir.path()));
    }

    #[test]
    fn a_wrong_signature_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(PUBLIC_KEY), "04").unwrap();
        std::fs::write(
            dir.path().join(AUTHORIZATION),
            format!(
                "challenge={}\nexpires={}\nsignature={}\n",
                "11".repeat(32),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                "00".repeat(64)
            ),
        )
        .unwrap();
        assert!(!consume(dir.path()));
    }

    #[test]
    fn the_message_has_the_expected_shape() {
        let challenge = [0x11u8; 32];
        let message = message(&challenge, 1234);
        assert!(message.starts_with(MESSAGE_PREFIX));
        assert_eq!(message.len(), MESSAGE_PREFIX.len() + 32 + 8);
    }
}
