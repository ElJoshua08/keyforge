//! A string that wipes itself.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Secret material held in memory.
///
/// Wiped on drop, and redacted by [`fmt::Debug`] so a stray `dbg!` or a `{:?}` in
/// an error message cannot put a live key into a log or a terminal scrollback.
/// Reading the contents requires calling [`SecretString::expose`], which is
/// deliberately awkward to type.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Hands out the secret. Every call site is a place to check.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A fixed-width mask for display. Deliberately not the real length — the
    /// length of a secret is itself a hint worth not leaking over someone's
    /// shoulder.
    pub fn masked(&self) -> String {
        "•".repeat(16)
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_reveals_the_secret() {
        let secret = SecretString::new("sk_live_actual_secret_value");
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "SecretString(<redacted>)");
        assert!(!rendered.contains("sk_live"));
    }

    #[test]
    fn expose_returns_the_value() {
        let secret = SecretString::new("hunter2");
        assert_eq!(secret.expose(), "hunter2");
        assert_eq!(secret.len(), 7);
        assert!(!secret.is_empty());
    }

    #[test]
    fn mask_hides_the_length() {
        let short = SecretString::new("abc");
        let long = SecretString::new("a".repeat(120));
        assert_eq!(short.masked(), long.masked());
    }

    #[test]
    fn serializes_transparently() {
        // The vault payload is JSON; a secret must serialize as a bare string
        // rather than a wrapper object, so the on-disk format stays readable
        // after an export.
        let secret = SecretString::new("value");
        let json = serde_json::to_string(&secret).unwrap();
        assert_eq!(json, "\"value\"");

        let back: SecretString = serde_json::from_str(&json).unwrap();
        assert_eq!(back.expose(), "value");
    }
}
