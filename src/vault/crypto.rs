//! Encryption at rest.
//!
//! # Threat model
//!
//! The vault is sealed with Windows DPAPI under [`CryptProtectData`], keyed by
//! your Windows login. That means:
//!
//! - **Another user on this machine cannot read the vault.** Neither can anyone
//!   who copies the file to a different machine or a different Windows account.
//! - **Any process running as you can.** DPAPI unwraps on demand with no prompt
//!   and no passphrase, so malware in your session can call
//!   [`CryptUnprotectData`] on the same file just as easily as keyforge does.
//!
//! That is the deliberate trade for never typing a master password. If the second
//! bullet stops being acceptable, add a passphrase-derived implementation of
//! [`SecretBox`] — the rest of the crate only knows about the trait.

use std::ffi::c_void;

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::core::PCWSTR;
use zeroize::{Zeroize, Zeroizing};

/// Application-specific entropy mixed into the DPAPI key.
///
/// This is a constant compiled into the binary, so it adds no protection against
/// an attacker who has the binary. What it does buy: a blob sealed by keyforge
/// cannot be unsealed by some other DPAPI-using program on this account, and vice
/// versa.
/// It must never change. It is not a format version — it is the second half of
/// the key. Changing it makes every vault already on disk undecryptable, with no
/// way back. `the_magic_and_the_entropy_are_not_format_versions` pins it.
pub(super) const APP_ENTROPY: &[u8] = b"keyforge.vault.v1";

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("data is too large to protect ({0} bytes, limit is 4 GiB)")]
    TooLarge(usize),

    #[error("Windows could not protect the vault: {0}")]
    Seal(windows::core::Error),

    #[error(
        "Windows could not unlock the vault. It was most likely created by a \
         different Windows user or on a different machine, or the file is damaged: {0}"
    )]
    Open(windows::core::Error),
}

/// Seals and opens the vault payload.
///
/// Everything above this trait is storage-agnostic, which is what keeps a future
/// passphrase-based vault from rippling through the codebase.
pub trait SecretBox: Send + Sync {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError>;
    fn open(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
    /// Short description for display, e.g. in `keys ls --json` or the TUI footer.
    fn describe(&self) -> &'static str;
}

/// Windows DPAPI, user scope.
#[derive(Debug, Default, Clone, Copy)]
pub struct DpapiBox;

impl SecretBox for DpapiBox {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let input = blob(plaintext)?;
        let entropy = blob(APP_ENTROPY)?;
        let mut output = CRYPT_INTEGER_BLOB::default();

        // SAFETY: `input` and `entropy` point at live slices that outlive the
        // call, and DPAPI only reads them. `output` is a valid writable blob;
        // on success DPAPI fills it with a LocalAlloc'd buffer that we take
        // ownership of below.
        unsafe {
            CryptProtectData(
                &input,
                PCWSTR::null(),
                Some(&entropy),
                None,
                None,
                // Never pop a UI dialog: this runs inside a TUI and from
                // scripts, where a modal prompt would hang the process.
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
        .map_err(CryptoError::Seal)?;

        // SAFETY: DPAPI reported success, so `output` owns a LocalAlloc'd buffer.
        Ok(unsafe { take_blob(output, false) })
    }

    fn open(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let input = blob(ciphertext)?;
        let entropy = blob(APP_ENTROPY)?;
        let mut output = CRYPT_INTEGER_BLOB::default();

        // SAFETY: as in `seal`. DPAPI authenticates the blob, so a tampered or
        // foreign ciphertext fails here rather than returning garbage plaintext.
        unsafe {
            CryptUnprotectData(
                &input,
                None,
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
        .map_err(CryptoError::Open)?;

        // SAFETY: DPAPI reported success, so `output` owns a LocalAlloc'd buffer.
        // This one holds plaintext, so wipe it before handing the memory back.
        Ok(Zeroizing::new(unsafe { take_blob(output, true) }))
    }

    fn describe(&self) -> &'static str {
        "Windows DPAPI (user scope)"
    }
}

fn blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, CryptoError> {
    let len = u32::try_from(data.len()).map_err(|_| CryptoError::TooLarge(data.len()))?;
    Ok(CRYPT_INTEGER_BLOB {
        cbData: len,
        // DPAPI treats input blobs as read-only despite the `*mut` in the ABI.
        pbData: data.as_ptr().cast_mut(),
    })
}

/// Copies a DPAPI output blob into a `Vec` and releases the OS allocation.
///
/// When `wipe` is set the original buffer is zeroed first, so decrypted vault
/// contents are not left behind in the heap DPAPI allocated for us.
///
/// # Safety
/// `blob` must be an output blob that a successful DPAPI call filled in, and it
/// must not be used again after this returns.
unsafe fn take_blob(blob: CRYPT_INTEGER_BLOB, wipe: bool) -> Vec<u8> {
    if blob.pbData.is_null() {
        return Vec::new();
    }

    let len = blob.cbData as usize;
    // SAFETY: the caller guarantees a successful DPAPI output blob, so `pbData`
    // points at `cbData` initialized bytes.
    let bytes = unsafe { std::slice::from_raw_parts_mut(blob.pbData, len) };
    let copy = bytes.to_vec();
    if wipe {
        bytes.zeroize();
    }

    // SAFETY: DPAPI allocates output buffers with LocalAlloc, so LocalFree is
    // the matching deallocation.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(blob.pbData as *mut c_void)));
    }

    copy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_a_payload() {
        let dpapi = DpapiBox;
        let secret = b"stripe-prod = sk_live_not_a_real_key";
        let sealed = dpapi.seal(secret).unwrap();

        assert_ne!(sealed.as_slice(), secret, "payload stored in the clear");
        assert_eq!(&dpapi.open(&sealed).unwrap()[..], secret);
    }

    #[test]
    fn round_trips_an_empty_payload() {
        // An empty vault is a real state — it is what you have before saving the
        // first key.
        let dpapi = DpapiBox;
        let sealed = dpapi.seal(b"").unwrap();
        assert!(dpapi.open(&sealed).unwrap().is_empty());
    }

    #[test]
    fn round_trips_a_large_payload() {
        // Roughly a 10k-entry vault, well past anything Credential Manager's
        // 2560-byte blob limit would have allowed.
        let dpapi = DpapiBox;
        let payload = vec![0xA5u8; 4 * 1024 * 1024];
        let sealed = dpapi.seal(&payload).unwrap();
        assert_eq!(&dpapi.open(&sealed).unwrap()[..], &payload[..]);
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let dpapi = DpapiBox;
        let mut sealed = dpapi.seal(b"do not modify me").unwrap();

        // Flip a bit in the middle of the blob. DPAPI is authenticated, so this
        // must fail loudly rather than yield corrupted plaintext.
        let midpoint = sealed.len() / 2;
        sealed[midpoint] ^= 0x01;

        assert!(matches!(dpapi.open(&sealed), Err(CryptoError::Open(_))));
    }

    #[test]
    fn truncated_ciphertext_is_rejected() {
        let dpapi = DpapiBox;
        let sealed = dpapi.seal(b"do not truncate me").unwrap();
        let truncated = &sealed[..sealed.len() / 2];
        assert!(matches!(dpapi.open(truncated), Err(CryptoError::Open(_))));
    }

    #[test]
    fn garbage_is_rejected() {
        let dpapi = DpapiBox;
        assert!(matches!(
            dpapi.open(b"this was never a DPAPI blob"),
            Err(CryptoError::Open(_))
        ));
    }

    #[test]
    fn sealing_is_randomized() {
        // DPAPI includes fresh salt per call, so identical plaintext must not
        // produce identical ciphertext — otherwise the file would leak whether
        // the vault changed between saves.
        let dpapi = DpapiBox;
        let a = dpapi.seal(b"same input").unwrap();
        let b = dpapi.seal(b"same input").unwrap();
        assert_ne!(a, b);
    }
}
