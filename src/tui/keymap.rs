//! The single source of truth for key bindings.
//!
//! The footer hint and the help overlay both render from these tables, so a
//! binding cannot be added to one and forgotten in the other.

pub struct Binding {
    pub keys: &'static str,
    pub action: &'static str,
    /// Shown in the one-line footer as well as the full overlay.
    pub in_footer: bool,
}

const fn b(keys: &'static str, action: &'static str, in_footer: bool) -> Binding {
    Binding {
        keys,
        action,
        in_footer,
    }
}

pub const NORMAL: &[Binding] = &[
    b("↑↓ / jk", "move", false),
    b("/", "search", true),
    b("enter", "copy", true),
    b("r", "reveal", true),
    // `n` generates one, `a` stores one you already have. The footer is a
    // reminder, not documentation — the help overlay and the modal titles carry
    // the longer wording.
    b("n", "new", true),
    b("a", "add", true),
    b("R", "roll", true),
    b("p", "previous value", false),
    b("t", "rotate every", false),
    b("d", "delete", false),
    b("y", "copy public", false),
    b("g / G", "first / last", false),
    b("?", "help", true),
    b("q", "quit", true),
];

pub const SEARCH: &[Binding] = &[
    b("type", "filter", true),
    b("↑↓", "move", true),
    b("enter", "accept", true),
    b("esc", "clear", true),
];

pub const GENERATE: &[Binding] = &[
    b("tab", "next field", true),
    b("←→", "adjust", true),
    b("type", "name", true),
    b("enter", "create", true),
    b("esc", "cancel", true),
];

pub const CONFIRM: &[Binding] = &[b("y", "confirm", true), b("n / esc", "cancel", true)];

pub const ADD: &[Binding] = &[
    b("tab", "next field", true),
    b("type", "fill", true),
    b("enter", "store", true),
    b("esc", "cancel", true),
];

pub const ROLL: &[Binding] = &[
    b("tab", "next field", true),
    b("type", "fill", true),
    b("enter", "roll", true),
    b("esc", "cancel", true),
];

pub const PREVIOUS: &[Binding] = &[
    b("r", "reveal", true),
    b("c", "copy", true),
    b("f", "forget", true),
    b("esc", "close", true),
];

pub const ROTATE: &[Binding] = &[
    b("←→", "adjust", true),
    b("0", "never", true),
    b("enter", "save", true),
    b("esc", "cancel", true),
];

/// Every table belonging to a mode you can get *into*.
///
/// Both the escape-hatch test and the help overlay read this, so adding a mode
/// is one edit rather than three — and a mode with no way out cannot be added
/// without the test noticing. It used to be a list written out by hand inside
/// the test, which meant a new mode silently kept it passing.
pub const ALL_MODAL: &[(&str, &[Binding])] = &[
    ("search", SEARCH),
    ("generate", GENERATE),
    ("confirm", CONFIRM),
    ("add", ADD),
    ("roll", ROLL),
    ("previous", PREVIOUS),
    ("rotate", ROTATE),
];

/// Renders a compact `key action` strip for the footer.
pub fn footer(bindings: &[Binding]) -> String {
    bindings
        .iter()
        .filter(|b| b.in_footer)
        .map(|b| format!("{} {}", b.keys, b.action))
        .collect::<Vec<_>>()
        .join("   ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mode_has_a_way_out() {
        // A mode you cannot leave is a hang, so this is worth asserting — and
        // it iterates ALL_MODAL rather than a hand-written list, so it keeps
        // being true for modes added after it was written.
        for (name, bindings) in ALL_MODAL {
            assert!(
                bindings.iter().any(|b| b.keys.contains("esc")),
                "`{name}` mode has no escape hatch"
            );
        }
        assert!(NORMAL.iter().any(|b| b.keys == "q"));
    }

    #[test]
    fn the_footer_stays_short_enough_to_read() {
        // The footer is one line. Normal mode has the most bindings, so if it
        // fits, they all do.
        let strip = footer(NORMAL);
        assert!(
            strip.chars().count() <= 80,
            "the footer is {} columns wide: {strip}",
            strip.chars().count()
        );
    }

    #[test]
    fn footer_only_shows_flagged_bindings() {
        let strip = footer(NORMAL);
        assert!(strip.contains("q quit"));
        assert!(!strip.contains("first / last"), "footer should stay short");
    }
}
