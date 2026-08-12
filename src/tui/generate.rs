//! The in-TUI generator form.

use crate::keygen::{
    Alphabet, Classes, GenSpec, IdKind, KeypairAlgorithm, PassphraseSpec, entropy,
};

/// Families offered by the form, in display order.
const KINDS: [&str; 5] = ["random", "password", "passphrase", "id", "keypair"];

/// Index of each kind in [`KINDS`], for the match arms below.
const RANDOM: usize = 0;
const PASSWORD: usize = 1;
const PASSPHRASE: usize = 2;
const ID: usize = 3;
const KEYPAIR: usize = 4;

const ALPHABETS: [Alphabet; 6] = [
    Alphabet::Base64Url,
    Alphabet::Alnum,
    Alphabet::Hex,
    Alphabet::Base32,
    Alphabet::Ascii,
    Alphabet::Letters,
];

const ID_KINDS: [IdKind; 5] = [
    IdKind::UuidV4,
    IdKind::UuidV7,
    IdKind::Ulid,
    IdKind::NanoId,
    IdKind::TotpSecret,
];

const SEPARATORS: [&str; 4] = ["-", ".", "_", " "];

const ALGORITHMS: [KeypairAlgorithm; 5] = KeypairAlgorithm::ALL;

/// Lengths move in steps of 4: secrets are usually sized in round numbers, and
/// stepping by one would mean thirty keypresses to get from 32 to 64.
const LEN_STEP: usize = 4;
const LEN_RANGE: (usize, usize) = (4, 256);
const WORD_RANGE: (usize, usize) = (3, 24);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Kind,
    Size,
    Variant,
    Toggle,
}

impl Focus {
    const ORDER: [Focus; 4] = [Focus::Kind, Focus::Size, Focus::Variant, Focus::Toggle];

    fn next(self) -> Self {
        let i = Self::ORDER.iter().position(|f| *f == self).unwrap_or(0);
        Self::ORDER[(i + 1) % Self::ORDER.len()]
    }

    fn previous(self) -> Self {
        let i = Self::ORDER.iter().position(|f| *f == self).unwrap_or(0);
        Self::ORDER[(i + Self::ORDER.len() - 1) % Self::ORDER.len()]
    }
}

/// State of the "new key" form.
///
/// Typed characters always edit the name, since that is what you are actually
/// typing most of the time; every other field is driven by tab and the arrow
/// keys.
#[derive(Debug, Clone)]
pub struct GenForm {
    kind: usize,
    len: usize,
    words: usize,
    alphabet: usize,
    id_kind: usize,
    algorithm: usize,
    separator: usize,
    no_ambiguous: bool,
    strict: bool,
    capitalize: bool,
    pub name: String,
    pub focus: Focus,
}

impl Default for GenForm {
    fn default() -> Self {
        Self {
            kind: 0,
            len: 32,
            words: 6,
            alphabet: 0,
            id_kind: 0,
            algorithm: 0,
            separator: 0,
            no_ambiguous: false,
            strict: true,
            capitalize: false,
            name: String::new(),
            focus: Focus::Kind,
        }
    }
}

impl GenForm {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn focus_next(&mut self) {
        self.focus = self.focus.next();
    }

    pub fn focus_previous(&mut self) {
        self.focus = self.focus.previous();
    }

    pub fn push(&mut self, c: char) {
        self.name.push(c);
    }

    pub fn backspace(&mut self) {
        self.name.pop();
    }

    /// Adjusts the focused field. `delta` is +1 or -1.
    pub fn adjust(&mut self, delta: i32) {
        match self.focus {
            Focus::Kind => self.kind = wrap(self.kind, delta, KINDS.len()),
            Focus::Size => match self.kind {
                PASSPHRASE => {
                    self.words = clamp_step(self.words, delta, 1, WORD_RANGE);
                }
                // Identifiers and keypairs have a size fixed by their format.
                ID | KEYPAIR => {}
                _ => {
                    self.len = clamp_step(self.len, delta, LEN_STEP, LEN_RANGE);
                }
            },
            Focus::Variant => match self.kind {
                RANDOM | PASSWORD => self.alphabet = wrap(self.alphabet, delta, ALPHABETS.len()),
                PASSPHRASE => self.separator = wrap(self.separator, delta, SEPARATORS.len()),
                ID => self.id_kind = wrap(self.id_kind, delta, ID_KINDS.len()),
                _ => self.algorithm = wrap(self.algorithm, delta, ALGORITHMS.len()),
            },
            Focus::Toggle => match self.kind {
                RANDOM => self.no_ambiguous = !self.no_ambiguous,
                PASSWORD => self.strict = !self.strict,
                PASSPHRASE => self.capitalize = !self.capitalize,
                _ => {}
            },
        }
    }

    /// The rows shown in the form, as `(label, value, focused)`.
    pub fn rows(&self) -> Vec<(&'static str, String, bool)> {
        let size = match self.kind {
            PASSPHRASE => format!("{} words", self.words),
            ID | KEYPAIR => "—".to_string(),
            _ => format!("{} chars", self.len),
        };
        let variant = match self.kind {
            RANDOM | PASSWORD => ALPHABETS[self.alphabet].name().to_string(),
            PASSPHRASE => format!("separator {:?}", SEPARATORS[self.separator]),
            ID => ID_KINDS[self.id_kind].name().to_string(),
            _ => ALGORITHMS[self.algorithm].name().to_string(),
        };
        let toggle = match self.kind {
            RANDOM => format!("unambiguous: {}", on_off(self.no_ambiguous)),
            PASSWORD => format!("mixed classes: {}", on_off(self.strict)),
            PASSPHRASE => format!("capitalize: {}", on_off(self.capitalize)),
            KEYPAIR if ALGORITHMS[self.algorithm].is_slow() => "slow to generate".to_string(),
            _ => "—".to_string(),
        };

        vec![
            (
                "kind",
                KINDS[self.kind].to_string(),
                self.focus == Focus::Kind,
            ),
            ("size", size, self.focus == Focus::Size),
            ("format", variant, self.focus == Focus::Variant),
            ("option", toggle, self.focus == Focus::Toggle),
        ]
    }

    /// Bits of entropy the current settings would produce, for live feedback.
    pub fn entropy_bits(&self) -> f64 {
        match self.kind {
            RANDOM | PASSWORD => {
                let set =
                    ALPHABETS[self.alphabet].charset(self.kind == RANDOM && self.no_ambiguous);
                entropy::bits(set.len(), self.len)
            }
            PASSPHRASE => crate::keygen::passphrase::entropy_bits(&self.passphrase_spec()),
            ID => ID_KINDS[self.id_kind].entropy_bits(),
            // Security level rather than raw bits, matching `keygen::keypair`.
            _ => ALGORITHMS[self.algorithm].security_bits(),
        }
    }

    fn passphrase_spec(&self) -> PassphraseSpec {
        PassphraseSpec {
            words: self.words,
            separator: SEPARATORS[self.separator].to_string(),
            capitalize: self.capitalize,
            append_digit: false,
        }
    }

    /// Turns the form into a generation request.
    pub fn spec(&self) -> GenSpec {
        match self.kind {
            RANDOM => GenSpec::Random {
                len: self.len,
                alphabet: ALPHABETS[self.alphabet].clone(),
                exclude_ambiguous: self.no_ambiguous,
                prefix: None,
            },
            PASSWORD => GenSpec::Password {
                len: self.len,
                alphabet: ALPHABETS[self.alphabet].clone(),
                exclude_ambiguous: false,
                classes: if self.strict {
                    Classes {
                        lower: true,
                        upper: true,
                        digit: true,
                        symbol: true,
                    }
                } else {
                    Classes::default()
                },
            },
            PASSPHRASE => GenSpec::Passphrase(self.passphrase_spec()),
            ID => GenSpec::Id(ID_KINDS[self.id_kind]),
            _ => GenSpec::Keypair(ALGORITHMS[self.algorithm]),
        }
    }
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

fn wrap(current: usize, delta: i32, len: usize) -> usize {
    let len = len as i32;
    (((current as i32 + delta) % len + len) % len) as usize
}

fn clamp_step(current: usize, delta: i32, step: usize, range: (usize, usize)) -> usize {
    let next = current as i32 + delta * step as i32;
    next.clamp(range.0 as i32, range.1 as i32) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_produce_a_strong_random_key() {
        let form = GenForm::default();
        assert!(matches!(form.spec(), GenSpec::Random { len: 32, .. }));
        assert!((form.entropy_bits() - 192.0).abs() < 1e-9);
    }

    #[test]
    fn focus_cycles_in_both_directions() {
        let mut form = GenForm::default();
        assert_eq!(form.focus, Focus::Kind);

        form.focus_next();
        assert_eq!(form.focus, Focus::Size);

        form.focus_previous();
        form.focus_previous();
        assert_eq!(form.focus, Focus::Toggle, "should wrap around backwards");
    }

    #[test]
    fn kind_selection_wraps() {
        let mut form = GenForm::default();
        for _ in 0..KINDS.len() {
            form.adjust(1);
        }
        assert_eq!(form.rows()[0].1, "random", "a full cycle returns to start");

        form.adjust(-1);
        assert_eq!(form.rows()[0].1, *KINDS.last().unwrap());
    }

    #[test]
    fn length_steps_and_clamps() {
        let mut form = GenForm {
            focus: Focus::Size,
            ..Default::default()
        };

        form.adjust(1);
        assert!(matches!(form.spec(), GenSpec::Random { len: 36, .. }));

        for _ in 0..200 {
            form.adjust(-1);
        }
        assert!(
            matches!(form.spec(), GenSpec::Random { len, .. } if len == LEN_RANGE.0),
            "should clamp at the minimum rather than underflow"
        );
    }

    #[test]
    fn switching_kind_switches_the_size_units() {
        let mut form = GenForm::default();
        form.adjust(2); // -> passphrase
        assert_eq!(form.rows()[0].1, "passphrase");
        assert_eq!(form.rows()[1].1, "6 words");

        form.focus = Focus::Size;
        form.adjust(1);
        assert_eq!(form.rows()[1].1, "7 words");
        assert!(form.entropy_bits() > 90.0);
    }

    #[test]
    fn id_kind_has_no_size_to_adjust() {
        let mut form = GenForm::default();
        form.adjust(3); // -> id
        form.focus = Focus::Size;
        form.adjust(1);
        assert_eq!(form.rows()[1].1, "—");
        assert!(matches!(form.spec(), GenSpec::Id(IdKind::UuidV4)));
    }

    #[test]
    fn toggles_flip_and_affect_the_spec() {
        let mut form = GenForm {
            focus: Focus::Toggle,
            ..Default::default()
        };
        let before = form.entropy_bits();

        form.adjust(1);
        assert!(matches!(
            form.spec(),
            GenSpec::Random {
                exclude_ambiguous: true,
                ..
            }
        ));
        assert!(
            form.entropy_bits() < before,
            "a smaller alphabet must report less entropy"
        );
    }

    #[test]
    fn typing_edits_the_name() {
        let mut form = GenForm::default();
        for c in "stripe".chars() {
            form.push(c);
        }
        form.backspace();
        assert_eq!(form.name, "strip");
    }

    #[test]
    fn every_kind_produces_a_usable_spec() {
        let mut form = GenForm::default();
        for _ in 0..KINDS.len() {
            let mut rng = crate::keygen::SecureRng::new().unwrap();
            let generated = crate::keygen::generate(&mut rng, &form.spec()).unwrap();
            assert!(!generated.secret.is_empty());
            form.focus = Focus::Kind;
            form.adjust(1);
        }
    }

    #[test]
    fn keypairs_have_a_fixed_size_and_an_algorithm_to_pick() {
        let mut form = GenForm {
            focus: Focus::Kind,
            ..Default::default()
        };
        form.adjust(KEYPAIR as i32);
        assert_eq!(form.rows()[0].1, "keypair");

        // Size is not adjustable — it comes from the algorithm.
        form.focus = Focus::Size;
        form.adjust(1);
        assert_eq!(form.rows()[1].1, "—");

        form.focus = Focus::Variant;
        assert_eq!(form.rows()[2].1, "ed25519");
        form.adjust(1);
        assert_eq!(form.rows()[2].1, "rsa-2048");
        assert!(matches!(
            form.spec(),
            GenSpec::Keypair(KeypairAlgorithm::Rsa2048)
        ));
        assert_eq!(form.entropy_bits(), 112.0);
    }

    #[test]
    fn slow_algorithms_are_flagged_in_the_form() {
        let mut form = GenForm {
            focus: Focus::Kind,
            ..Default::default()
        };
        form.adjust(KEYPAIR as i32);
        form.focus = Focus::Variant;

        // Step to rsa-4096, which is slow enough to warrant a warning.
        while !ALGORITHMS[form.algorithm].is_slow() {
            form.adjust(1);
        }
        assert_eq!(form.rows()[3].1, "slow to generate");
    }
}
