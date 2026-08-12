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
    b("n", "new", true),
    b("d", "delete", true),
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
        // A mode you cannot leave is a hang, so this is worth asserting.
        for bindings in [SEARCH, GENERATE, CONFIRM] {
            assert!(
                bindings.iter().any(|b| b.keys.contains("esc")),
                "no escape hatch"
            );
        }
        assert!(NORMAL.iter().any(|b| b.keys == "q"));
    }

    #[test]
    fn footer_only_shows_flagged_bindings() {
        let strip = footer(NORMAL);
        assert!(strip.contains("q quit"));
        assert!(!strip.contains("first / last"), "footer should stay short");
    }
}
