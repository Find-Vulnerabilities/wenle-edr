//! Windows Hello/TPM authorization for a batch configuration apply.
//!
//! The signed message binds the caller's base configuration, a one-shot nonce,
//! an expiry and the exact serialized document. A replayed signature therefore
//! cannot be applied to a newer configuration, and the same nonce cannot be
//! accepted twice.

use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use av_core::config::AvConfig;
use sha2::{Digest, Sha256};

const PUBLIC_KEY: &str = "stop-pubkey.hex";
const MAX_AGE_SECS: u64 = 120;
const MESSAGE_PREFIX: &[u8] = b"wenle-config:v1:";

static LAST_NONCE: Mutex<Option<String>> = Mutex::new(None);

/// The message the GUI/CLI signs. `config_json` must be the same bytes the
/// service verifies: `serde_json::to_vec(&config)`.
pub fn message(base_digest: &str, nonce: &str, expires: u64, config_json: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        MESSAGE_PREFIX.len() + base_digest.len() + nonce.len() + 8 + config_json.len() + 2,
    );
    message.extend_from_slice(MESSAGE_PREFIX);
    message.extend_from_slice(base_digest.as_bytes());
    message.push(b':');
    message.extend_from_slice(nonce.as_bytes());
    message.push(b':');
    message.extend_from_slice(&expires.to_le_bytes());
    message.extend_from_slice(config_json);
    message
}

/// SHA-256 of a configuration document, as lower-case hex.
pub fn digest(config: &AvConfig) -> Result<String, String> {
    let bytes = serde_json::to_vec(config).map_err(|error| error.to_string())?;
    let hash = Sha256::digest(&bytes);
    Ok(hex(&hash))
}

/// Verify a signed configuration apply. Returns a sentence suitable for a
/// refusal reply on failure.
pub fn verify(
    data_dir: &Path,
    current: &AvConfig,
    config: &AvConfig,
    base_digest: &str,
    nonce: &str,
    expires: u64,
    signature: &str,
) -> Result<(), String> {
    if nonce.len() != 64 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("the configuration authorization nonce is malformed".to_string());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    if expires < now || expires > now.saturating_add(MAX_AGE_SECS) {
        return Err("the configuration authorization has expired".to_string());
    }

    let expected = digest(current)?;
    if base_digest != expected {
        return Err(
            "the configuration changed after it was edited; review it and apply again".to_string(),
        );
    }

    let public = std::fs::read_to_string(data_dir.join(PUBLIC_KEY))
        .map_err(|_| "no TPM/Hello authorization key is installed".to_string())?;
    let public = public.trim();
    let config_json =
        serde_json::to_vec(config).map_err(|error| format!("serializing the configuration: {error}"))?;
    let signed = message(base_digest, nonce, expires, &config_json);
    let signature = decode_hex(signature)
        .ok_or_else(|| "the configuration signature is not hexadecimal".to_string())?;
    if !av_auth::verify(public, &signed, &signature) {
        return Err(
            "the configuration signature is invalid; Windows Hello authorization is required"
                .to_string(),
        );
    }

    let mut last = LAST_NONCE
        .lock()
        .map_err(|_| "the configuration nonce lock is poisoned".to_string())?;
    if last.as_deref() == Some(nonce) {
        return Err("this configuration authorization was already used".to_string());
    }
    *last = Some(nonce.to_string());
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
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
