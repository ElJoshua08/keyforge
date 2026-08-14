//! The form for a secret the user supplies, shared by "add" and by the paste
//! half of "roll".
//!
//! The terminal is already in raw mode here, so unlike [`crate::prompt`] this is
//! only key handling — there is no echo to turn off, because there was never any
//! echo to begin with.

use zeroize::{Zeroize, Zeroizing};

use crate::keygen::KeyKind;

/// Families offered, in display order. Mirrors [`KeyKind::ALL`].
const KINDS: [KeyKind; 5] = KeyKind::ALL;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Name,
    Kind,
    Secret,
    Confirm,
}

impl Focus {
    const ORDER: [Focus; 4] = [Focus::Name, Focus::Kind, Focus::Secret, Focus::Confirm];

    fn next(self) -> Self {
        let i = Self::ORDER.iter().position(|f| *f == self).unwrap_or(0);
        Self::ORDER[(i + 1) % Self::ORDER.len()]
    }

    fn previous(self) -> Self {
        let i = Self::ORDER.iter().position(|f| *f == self).unwrap_or(0);
        Self::ORDER[(i + Self::ORDER.len() - 1) % Self::ORDER.len()]
    }
}

/// What went wrong when the form was submitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormError {
    NoName,
    NoSecret,
    Mismatch,
}

impl FormError {
    pub fn message(&self) -> &'static str {
        match self {
            Self::NoName => "give the key a name first",
            Self::NoSecret => "an empty secret is not a secret",
            Self::Mismatch => "the two entries did not match",
        }
    }
}

/// State of the "store an existing secret" form.
pub struct SecretForm {
    pub name: String,
    /// Locked when rolling: a roll keeps the entry's identity, and the name is
    /// part of that.
    pub name_locked: bool,
    kind: usize,
    /// Fixed when rolling, for the same reason `roll_to_generated` refuses to
    /// change it — an entry that changes kind under the same name and history
    /// makes every `--kind` filter a lie.
    pub kind_locked: bool,
    secret: Zeroizing<String>,
    confirm: Zeroizing<String>,
    pub focus: Focus,
}

impl Default for SecretForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            name_locked: false,
            kind: 0,
            kind_locked: false,
            secret: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            focus: Focus::Name,
        }
    }
}

impl SecretForm {
    /// A fresh form for storing something new.
    pub fn adding() -> Self {
        Self::default()
    }

    /// A form for replacing the value of an entry that already exists.
    pub fn rolling(name: &str, kind: KeyKind) -> Self {
        Self {
            name: name.to_string(),
            name_locked: true,
            kind: KINDS.iter().position(|k| *k == kind).unwrap_or(0),
            kind_locked: true,
            focus: Focus::Secret,
            ..Self::default()
        }
    }

    pub fn kind(&self) -> KeyKind {
        KINDS[self.kind]
    }

    #[cfg(test)]
    fn secret(&self) -> &str {
        self.secret.as_str()
    }

    pub fn focus_next(&mut self) {
        self.focus = self.skip_locked(self.focus.next(), Focus::next);
    }

    pub fn focus_previous(&mut self) {
        self.focus = self.skip_locked(self.focus.previous(), Focus::previous);
    }

    /// Walks past fields that cannot be edited, so tab never parks the cursor
    /// somewhere typing does nothing.
    fn skip_locked(&self, mut focus: Focus, step: fn(Focus) -> Focus) -> Focus {
        for _ in 0..Focus::ORDER.len() {
            let locked = (focus == Focus::Name && self.name_locked)
                || (focus == Focus::Kind && self.kind_locked);
            if !locked {
                return focus;
            }
            focus = step(focus);
        }
        Focus::Secret
    }

    /// Cycles the kind. `delta` is +1 or -1.
    pub fn adjust(&mut self, delta: i32) {
        if self.focus != Focus::Kind || self.kind_locked {
            return;
        }
        let len = KINDS.len() as i32;
        self.kind = (((self.kind as i32 + delta) % len + len) % len) as usize;
    }

    pub fn push(&mut self, c: char) {
        match self.focus {
            Focus::Name if !self.name_locked => self.name.push(c),
            Focus::Secret => self.secret.push(c),
            Focus::Confirm => self.confirm.push(c),
            _ => {}
        }
    }

    pub fn backspace(&mut self) {
        match self.focus {
            Focus::Name if !self.name_locked => {
                self.name.pop();
            }
            Focus::Secret => {
                self.secret.pop();
            }
            Focus::Confirm => {
                self.confirm.pop();
            }
            _ => {}
        }
    }

    /// Clears the focused secret field. `String::clear` truncates without
    /// wiping, so the bytes are zeroized first.
    pub fn clear_focused(&mut self) {
        let field = match self.focus {
            Focus::Secret => &mut self.secret,
            Focus::Confirm => &mut self.confirm,
            _ => return,
        };
        field.zeroize();
        field.clear();
    }

    /// Validates the form, returning the secret to store.
    pub fn submit(&self) -> Result<&str, FormError> {
        if !self.name_locked && self.name.trim().is_empty() {
            return Err(FormError::NoName);
        }
        if self.secret.is_empty() {
            return Err(FormError::NoSecret);
        }
        // A mistyped credential that keyforge stores faithfully is worse than
        // one it refuses, because nothing later will notice.
        if self.secret.as_str() != self.confirm.as_str() {
            return Err(FormError::Mismatch);
        }
        Ok(self.secret.as_str())
    }

    /// The rows shown in the form, as `(label, value, focused)`.
    ///
    /// Secret fields render as a fixed-width mask rather than one bullet per
    /// character, for the same reason `SecretString::masked` does: the length of
    /// a secret is worth not showing to somebody standing behind you.
    pub fn rows(&self) -> Vec<(&'static str, String, bool)> {
        let mask = |field: &str| {
            if field.is_empty() {
                "(empty)".to_string()
            } else {
                "•".repeat(16)
            }
        };

        vec![
            (
                "name",
                if self.name.is_empty() {
                    "(required)".to_string()
                } else {
                    self.name.clone()
                },
                self.focus == Focus::Name,
            ),
            (
                "kind",
                self.kind().name().to_string(),
                self.focus == Focus::Kind,
            ),
            ("secret", mask(&self.secret), self.focus == Focus::Secret),
            ("again", mask(&self.confirm), self.focus == Focus::Confirm),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill(form: &mut SecretForm, focus: Focus, value: &str) {
        form.focus = focus;
        for c in value.chars() {
            form.push(c);
        }
    }

    #[test]
    fn a_matching_confirmation_is_required() {
        let mut form = SecretForm::adding();
        fill(&mut form, Focus::Name, "gh-pat");
        fill(&mut form, Focus::Secret, "ghp_abc123");

        assert_eq!(form.submit(), Err(FormError::Mismatch));

        fill(&mut form, Focus::Confirm, "ghp_abc12");
        assert_eq!(
            form.submit(),
            Err(FormError::Mismatch),
            "a typo must not pass"
        );

        form.push('3');
        assert_eq!(form.submit(), Ok("ghp_abc123"));
    }

    #[test]
    fn a_nameless_or_empty_secret_is_refused() {
        let mut form = SecretForm::adding();
        assert_eq!(form.submit(), Err(FormError::NoName));

        fill(&mut form, Focus::Name, "named");
        assert_eq!(form.submit(), Err(FormError::NoSecret));
    }

    #[test]
    fn rolling_locks_the_identity() {
        let mut form = SecretForm::rolling("stripe-prod", KeyKind::Keypair);
        assert_eq!(form.name, "stripe-prod");
        assert_eq!(form.kind(), KeyKind::Keypair);

        // Typing and cycling must not be able to change either.
        fill(&mut form, Focus::Name, "something-else");
        assert_eq!(form.name, "stripe-prod");
        form.focus = Focus::Kind;
        form.adjust(1);
        assert_eq!(form.kind(), KeyKind::Keypair);

        // ...and a locked form does not need a name typed into it.
        fill(&mut form, Focus::Secret, "value");
        fill(&mut form, Focus::Confirm, "value");
        assert_eq!(form.submit(), Ok("value"));
    }

    #[test]
    fn tab_skips_fields_that_cannot_be_edited() {
        // Parking the cursor on a locked field would make the form look broken.
        let mut form = SecretForm::rolling("k", KeyKind::Random);
        assert_eq!(form.focus, Focus::Secret);

        form.focus_next();
        assert_eq!(form.focus, Focus::Confirm);
        form.focus_next();
        assert_eq!(form.focus, Focus::Secret, "should skip name and kind");

        form.focus_previous();
        assert_eq!(form.focus, Focus::Confirm);
    }

    #[test]
    fn focus_cycles_through_every_field_when_adding() {
        let mut form = SecretForm::adding();
        assert_eq!(form.focus, Focus::Name);
        for expected in [Focus::Kind, Focus::Secret, Focus::Confirm, Focus::Name] {
            form.focus_next();
            assert_eq!(form.focus, expected);
        }
    }

    #[test]
    fn the_mask_never_reveals_the_secret_or_its_length() {
        let mut form = SecretForm::adding();
        fill(&mut form, Focus::Secret, "a-very-long-secret-value-indeed");
        let short = form.rows()[2].1.clone();

        let mut form = SecretForm::adding();
        fill(&mut form, Focus::Secret, "xy");
        let long = form.rows()[2].1.clone();

        assert_eq!(short, long, "the mask leaks the length");
        assert!(!short.contains("secret"));
    }

    #[test]
    fn clearing_a_field_only_touches_the_focused_one() {
        let mut form = SecretForm::adding();
        fill(&mut form, Focus::Secret, "kept");
        fill(&mut form, Focus::Confirm, "dropped");

        form.clear_focused();
        assert_eq!(form.rows()[3].1, "(empty)");
        assert_eq!(form.secret(), "kept");
    }
}
