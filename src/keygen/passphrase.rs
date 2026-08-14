//! Diceware passphrase generation over the EFF large wordlist.
//!
//! The list is 7776 words (6^5, five dice rolls each), chosen by the EFF to be
//! easy to type and hard to confuse with one another. Each word contributes
//! log2(7776) ≈ 12.925 bits, so six words clear 77 bits and seven clear 90.

use zeroize::Zeroizing;

use super::GenError;
use super::rng::SecureRng;

/// The EFF large wordlist, as `(dice roll, word)` pairs.
const WORDS: &[(u32, &str)] = eff_wordlist::large::LIST;

/// Sanity bound. Beyond this the passphrase is unusable long before it is
/// insecure.
pub const MAX_WORDS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PassphraseSpec {
    pub words: usize,
    pub separator: String,
    /// Capitalize the first letter of each word.
    pub capitalize: bool,
    /// Append a random digit — some password fields demand one. Worth log2(10)
    /// ≈ 3.32 bits, which is rounding error next to the words themselves.
    pub append_digit: bool,
}

impl Default for PassphraseSpec {
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".to_string(),
            capitalize: false,
            append_digit: false,
        }
    }
}

/// Number of words in the underlying list.
pub fn wordlist_len() -> usize {
    WORDS.len()
}

/// The underlying list, exposed so tests and the TUI can report on it without
/// depending on `eff-wordlist` directly.
pub fn wordlist() -> &'static [(u32, &'static str)] {
    WORDS
}

pub fn generate(rng: &mut SecureRng, spec: &PassphraseSpec) -> Result<Zeroizing<String>, GenError> {
    if spec.words == 0 || spec.words > MAX_WORDS {
        return Err(GenError::InvalidLength {
            len: spec.words,
            max: MAX_WORDS,
        });
    }

    let mut out = Zeroizing::new(String::new());
    for i in 0..spec.words {
        if i > 0 {
            out.push_str(&spec.separator);
        }
        let (_, word) = rng.choose(WORDS)?;
        if spec.capitalize {
            let mut chars = word.chars();
            if let Some(first) = chars.next() {
                out.extend(first.to_uppercase());
                out.push_str(chars.as_str());
            }
        } else {
            out.push_str(word);
        }
    }

    if spec.append_digit {
        let digit = rng.uniform_below(10)?;
        out.push(char::from(b'0' + digit as u8));
    }

    Ok(out)
}

/// Bits of entropy a spec produces.
pub fn entropy_bits(spec: &PassphraseSpec) -> f64 {
    super::entropy::bits(WORDS.len(), spec.words)
        + if spec.append_digit {
            super::entropy::bits(10, 1)
        } else {
            0.0
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> SecureRng {
        SecureRng::new().unwrap()
    }

    #[test]
    fn wordlist_is_the_full_diceware_set() {
        assert_eq!(wordlist_len(), 7776);
        assert_eq!(WORDS[0], (11111, "abacus"));
    }

    #[test]
    fn produces_the_requested_word_count() {
        let mut rng = rng();
        let spec = PassphraseSpec {
            words: 6,
            separator: "-".into(),
            ..Default::default()
        };
        let phrase = generate(&mut rng, &spec).unwrap();
        assert_eq!(phrase.split('-').count(), 6);
    }

    #[test]
    fn separator_and_capitalization_are_applied() {
        let mut rng = rng();
        let spec = PassphraseSpec {
            words: 4,
            separator: " ".into(),
            capitalize: true,
            append_digit: false,
        };
        let phrase = generate(&mut rng, &spec).unwrap();
        let words: Vec<&str> = phrase.split(' ').collect();
        assert_eq!(words.len(), 4);
        for word in words {
            assert!(word.chars().next().unwrap().is_ascii_uppercase(), "{word}");
        }
    }

    #[test]
    fn appended_digit_lands_at_the_end() {
        let mut rng = rng();
        let spec = PassphraseSpec {
            words: 3,
            append_digit: true,
            ..Default::default()
        };
        for _ in 0..50 {
            let phrase = generate(&mut rng, &spec).unwrap();
            assert!(phrase.chars().last().unwrap().is_ascii_digit());
        }
    }

    #[test]
    fn rejects_zero_and_absurd_word_counts() {
        let mut rng = rng();
        for words in [0, MAX_WORDS + 1] {
            let spec = PassphraseSpec {
                words,
                ..Default::default()
            };
            assert!(matches!(
                generate(&mut rng, &spec),
                Err(GenError::InvalidLength { .. })
            ));
        }
    }

    #[test]
    fn entropy_matches_diceware_expectations() {
        let six = PassphraseSpec {
            words: 6,
            ..Default::default()
        };
        assert!((entropy_bits(&six) - 77.549).abs() < 0.01);

        let with_digit = PassphraseSpec {
            append_digit: true,
            ..six.clone()
        };
        // A single digit is worth log2(10) bits.
        let digit_bits = std::f64::consts::LOG2_10;
        assert!((entropy_bits(&with_digit) - entropy_bits(&six) - digit_bits).abs() < 0.01);
    }

    #[test]
    fn phrases_differ_between_calls() {
        let mut rng = rng();
        let spec = PassphraseSpec::default();
        let a = generate(&mut rng, &spec).unwrap();
        let b = generate(&mut rng, &spec).unwrap();
        assert_ne!(*a, *b);
    }
}
