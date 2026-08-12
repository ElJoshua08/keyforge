//! Clipboard access.
//!
//! On Windows the clipboard is global and outlives the process that wrote to it,
//! so a copied secret sits there until something else overwrites it. Callers that
//! stay alive (the TUI) should schedule a [`clear_if_unchanged`] to limit that
//! window; one-shot CLI commands say so in their output instead of pretending
//! otherwise.

use arboard::Clipboard;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error("could not reach the system clipboard: {0}")]
pub struct ClipError(#[from] arboard::Error);

/// How long a secret copied from the TUI stays on the clipboard.
pub const CLEAR_AFTER: std::time::Duration = std::time::Duration::from_secs(30);

pub fn copy(text: &str) -> Result<(), ClipError> {
    Clipboard::new()?.set_text(text.to_owned())?;
    Ok(())
}

/// Clears the clipboard, but only if it still holds `expected`.
///
/// The check matters: without it, a delayed clear would wipe whatever you copied
/// in the meantime from another window.
pub fn clear_if_unchanged(expected: &str) -> Result<bool, ClipError> {
    let mut clipboard = Clipboard::new()?;
    let current = Zeroizing::new(clipboard.get_text().unwrap_or_default());
    if *current == expected {
        clipboard.set_text(String::new())?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Touches the real system clipboard, so it is opt-in: `cargo test -- --ignored`.
    /// Left out of the default run because it would clobber whatever the person
    /// running the tests had copied.
    #[test]
    #[ignore = "manipulates the real system clipboard"]
    fn copy_then_conditional_clear() {
        let marker = "keyforge-test-marker-do-not-keep";
        copy(marker).unwrap();

        let mut clipboard = Clipboard::new().unwrap();
        assert_eq!(clipboard.get_text().unwrap(), marker);

        assert!(clear_if_unchanged(marker).unwrap());
        assert!(clipboard.get_text().unwrap_or_default().is_empty());

        // A second clear must not fire now that the contents have changed.
        copy("something else entirely").unwrap();
        assert!(!clear_if_unchanged(marker).unwrap());
    }
}
