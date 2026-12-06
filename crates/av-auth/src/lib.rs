//! TPM-backed authorization for protected service actions.
//!
//! The private key is created as a persisted CNG key in the Microsoft Platform
//! Crypto Provider. It is non-exportable: the service only ever receives the
//! uncompressed P-256 public key, and signing happens in the user's session.
//!
//! The ECDSA signature is over the caller's message; callers bind a random
//! challenge and an expiry into that message before asking for a signature.

use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};

/// The persisted key name. One machine/user pair, created by `wenle auth setup`.
pub const KEY_NAME: &str = "WenleAV-Stop-Hello";

/// Return the uncompressed P-256 public key as lower-case hex.
pub fn public_key_hex() -> Result<String, String> {
    #[cfg(windows)]
    {
        imp::with_key(|key| {
            let blob = imp::export_public(key)?;
            Ok(hex(&blob))
        })
    }
    #[cfg(not(windows))]
    {
        Err("TPM authorization is Windows-only".to_string())
    }
}

/// Whether this build enforces a Windows Hello consent before signing.
pub const fn hello_bound() -> bool {
    cfg!(windows)
}

/// Create the TPM key if it does not exist, and return its public key hex.
pub fn ensure_key() -> Result<String, String> {
    #[cfg(windows)]
    {
        imp::ensure_key()?;
        public_key_hex()
    }
    #[cfg(not(windows))]
    {
        Err("TPM authorization is Windows-only".to_string())
    }
}

/// Sign `message` with the persisted TPM key.
///
/// This is the call that asks Windows Hello for consent when the key was
/// created with the UI policy. It returns the raw 64-byte `r || s` signature.
pub fn sign(message: &[u8]) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    {
        // `UserConsentVerifier` has no cancellation and can wait forever when
        // the Hello/broker stack is wedged. Do it on a worker so this process
        // can fail and exit instead of remaining as a zombie holding the next
        // consent prompt.
        let message = message.to_vec();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = imp::request_hello()
                .and_then(|()| imp::with_key(|key| imp::sign(key, &message)));
            let _ = sender.send(result);
        });
        match receiver.recv_timeout(std::time::Duration::from_secs(45)) {
            Ok(result) => result,
            Err(_) => Err(
                "Windows Hello did not respond within 45s; the biometric service or consent \
                 broker is not available"
                    .to_string(),
            ),
        }
    }
    #[cfg(not(windows))]
    {
        Err("TPM authorization is Windows-only".to_string())
    }
}

/// Verify a raw P-256 signature (`r || s`) over `message`.
pub fn verify(public_key_hex: &str, message: &[u8], signature: &[u8]) -> bool {
    let Some(public_key) = unhex(public_key_hex) else {
        return false;
    };
    if public_key.len() != 65 || public_key[0] != 0x04 || signature.len() != 64 {
        return false;
    }
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public_key);
    key.verify(message, signature).is_ok()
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

fn unhex(text: &str) -> Option<Vec<u8>> {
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

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    use windows::core::{PCWSTR, w};
    use windows::Win32::Foundation::NTE_BAD_KEYSET;
    use windows::Win32::Security::Cryptography::{
        BCRYPT_ECCPUBLIC_BLOB, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ECDSA_P256_ALGORITHM,
        NCRYPT_FLAGS, NCRYPT_KEY_HANDLE, NCRYPT_OVERWRITE_KEY_FLAG, NCRYPT_PROV_HANDLE,
        NCRYPT_UI_POLICY, NCRYPT_UI_POLICY_PROPERTY, NCRYPT_UI_PROTECT_KEY_FLAG,
        NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject,
        NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
    };

    use super::KEY_NAME;

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_provider() -> Result<NCRYPT_PROV_HANDLE, String> {
        // The Platform Crypto Provider gives a TPM-backed, non-exportable key.
        // The Hello gesture is enforced separately by `request_hello` before
        // every signature; the Passport KSP cannot create this key form on the
        // current Windows build (0x80090027), so it is not used.
        let mut provider = NCRYPT_PROV_HANDLE::default();
        // SAFETY: the provider name is a static NUL-terminated string, and the
        // out-parameter is a valid stack slot.
        unsafe {
            NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0)
                .map_err(|error| format!("opening the TPM provider: {error}"))?;
        }
        Ok(provider)
    }

    /// Ask Windows Hello for user consent. The TPM key is not usable through
    /// this crate without this call; a caller that bypasses the crate can still
    /// use the key, which is why this is a UI gate and not a hardware ACL.
    pub fn request_hello() -> Result<(), String> {
        use windows::core::HSTRING;
        use windows::Foundation::IAsyncOperation;
        use windows::Security::Credentials::UI::{
            UserConsentVerificationResult, UserConsentVerifier,
        };

        let operation = UserConsentVerifier::RequestVerificationAsync(&HSTRING::from(
            "Confirm with Windows Hello to authorize this Wenle security action",
        ))
        .map_err(|error| format!("starting Windows Hello: {error}"))?;
        let result = operation
            .get()
            .map_err(|error| format!("waiting for Windows Hello: {error}"))?;
        if result == UserConsentVerificationResult::Verified {
            Ok(())
        } else {
            Err(format!("Windows Hello was not verified ({result:?})"))
        }
    }

    pub fn ensure_key() -> Result<(), String> {
        let provider = open_provider()?;
        if open_key(provider).is_ok() {
            return Ok(());
        }

        let name = wide(KEY_NAME);
        let mut key = NCRYPT_KEY_HANDLE::default();
        // SAFETY: the provider is live, the name is NUL-terminated and the key
        // out-parameter is a valid stack slot.
        unsafe {
            NCryptCreatePersistedKey(
                provider,
                &mut key,
                NCRYPT_ECDSA_P256_ALGORITHM,
                PCWSTR(name.as_ptr()),
                windows::Win32::Security::Cryptography::CERT_KEY_SPEC(0),
                NCRYPT_OVERWRITE_KEY_FLAG,
            )
            .map_err(|error| format!("creating the TPM key: {error}"))?;
        }

        let policy = NCRYPT_UI_POLICY {
            dwVersion: 1,
            dwFlags: NCRYPT_UI_PROTECT_KEY_FLAG,
            pszCreationTitle: w!("Wenle Antivirus"),
            pszFriendlyName: w!("Wenle stop authorization"),
            pszDescription: w!("Confirm with Windows Hello to stop or uninstall Wenle"),
        };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                &policy as *const NCRYPT_UI_POLICY as *const u8,
                std::mem::size_of::<NCRYPT_UI_POLICY>(),
            )
        };
        // SAFETY: the policy structure is a plain C struct and the slice lives
        // for the duration of the call.
        unsafe {
            NCryptSetProperty(
                key,
                NCRYPT_UI_POLICY_PROPERTY,
                bytes,
                NCRYPT_FLAGS(0),
            )
            .map_err(|error| format!("setting the TPM UI policy: {error}"))?;
            NCryptFinalizeKey(key, NCRYPT_FLAGS(0))
                .map_err(|error| format!("finalizing the TPM key: {error}"))?;
            let _ = NCryptFreeObject(key);
        }
        Ok(())
    }

    fn open_key(provider: NCRYPT_PROV_HANDLE) -> Result<NCRYPT_KEY_HANDLE, String> {
        let name = wide(KEY_NAME);
        let mut key = NCRYPT_KEY_HANDLE::default();
        // SAFETY: provider is live, name is NUL-terminated, key is a valid
        // out-parameter.
        unsafe {
            NCryptOpenKey(
                provider,
                &mut key,
                PCWSTR(name.as_ptr()),
                windows::Win32::Security::Cryptography::CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            )
            .map_err(|error| {
                if error.code() == NTE_BAD_KEYSET {
                    "the TPM authorization key has not been set up".to_string()
                } else {
                    format!("opening the TPM key: {error}")
                }
            })?;
        }
        Ok(key)
    }

    pub fn with_key<T>(f: impl FnOnce(NCRYPT_KEY_HANDLE) -> Result<T, String>) -> Result<T, String> {
        let provider = open_provider()?;
        let key = open_key(provider)?;
        let out = f(key);
        // SAFETY: both handles were created by this frame and are released
        // exactly once; CNG ignores a failed free after the operation.
        unsafe {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(provider);
        }
        out
    }

    pub fn export_public(key: NCRYPT_KEY_HANDLE) -> Result<Vec<u8>, String> {
        let mut needed = 0u32;
        // SAFETY: a null output buffer asks for the size; the key is live.
        unsafe {
            NCryptExportKey(
                key,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                None,
                &mut needed,
                NCRYPT_FLAGS(0),
            )
            .map_err(|error| format!("sizing the TPM public key: {error}"))?;
        }
        let mut blob = vec![0u8; needed as usize];
        // SAFETY: the buffer is at least `needed` bytes and the key is live.
        unsafe {
            NCryptExportKey(
                key,
                NCRYPT_KEY_HANDLE::default(),
                BCRYPT_ECCPUBLIC_BLOB,
                None,
                Some(&mut blob),
                &mut needed,
                NCRYPT_FLAGS(0),
            )
            .map_err(|error| format!("exporting the TPM public key: {error}"))?;
        }
        blob.truncate(needed as usize);
        // BCRYPT_ECCPUBLIC_BLOB: 8-byte header, then X (32) and Y (32).
        if blob.len() < 72 {
            return Err("the TPM returned a malformed ECC public key".to_string());
        }
        let mut out = Vec::with_capacity(65);
        out.push(0x04);
        out.extend_from_slice(&blob[8..40]);
        out.extend_from_slice(&blob[40..72]);
        Ok(out)
    }

    pub fn sign(key: NCRYPT_KEY_HANDLE, message: &[u8]) -> Result<Vec<u8>, String> {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(message);
        let mut signature = vec![0u8; 64];
        let mut written = 0u32;
        // SAFETY: the key is live, the digest is 32 bytes and the output buffer
        // is a valid 64-byte slot; `ppaddinginfo` is unused for ECDSA.
        unsafe {
            NCryptSignHash(
                key,
                None,
                &digest,
                Some(&mut signature),
                &mut written,
                NCRYPT_FLAGS(0),
            )
            .map_err(|error| format!("signing with the TPM key: {error}"))?;
        }
        signature.truncate(written as usize);
        if signature.len() != 64 {
            return Err(format!(
                "the TPM returned a {} byte signature, expected 64",
                signature.len()
            ));
        }
        Ok(signature)
    }

    // Keep the c_void import used on the Windows path; the parameter list is
    // intentionally null but its type is part of the FFI signature.
    const _: Option<*const c_void> = None;
}
