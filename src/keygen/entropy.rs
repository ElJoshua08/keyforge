//! Entropy accounting.
//!
//! Every generator reports how many bits of randomness its output actually
//! carries, so length choices are informed rather than guessed. The numbers here
//! describe the *generator*, not the secret — a 128-bit key is only worth 128
//! bits if it was drawn uniformly, which is what [`crate::gen::rng`] guarantees.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::Alphabet;

/// Bits of entropy in `count` independent draws from a set of `set_size`
/// equally likely symbols.
pub fn bits(set_size: usize, count: usize) -> f64 {
    if set_size <= 1 || count == 0 {
        return 0.0;
    }
    (set_size as f64).log2() * count as f64
}

/// A coarse, human-facing reading of a bit count.
///
/// The thresholds are about resisting offline attack on a stolen hash, which is
/// the relevant threat for a stored secret:
/// - below 64 bits is brute-forceable by a well-funded attacker,
/// - 80 bits is the old SHA-1 collision ballpark — dated but not trivial,
/// - 112 bits is NIST SP 800-57's "acceptable through 2030",
/// - 128 bits is the modern symmetric-key baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    Weak,
    Fair,
    Strong,
    Excellent,
}

impl Strength {
    pub fn of(bits: f64) -> Self {
        match bits {
            b if b < 64.0 => Self::Weak,
            b if b < 80.0 => Self::Fair,
            b if b < 112.0 => Self::Strong,
            _ => Self::Excellent,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Weak => "weak",
            Self::Fair => "fair",
            Self::Strong => "strong",
            Self::Excellent => "excellent",
        }
    }
}

impl fmt::Display for Strength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Whether a bit count was *produced* or merely *inferred*.
///
/// The module comment above is the reason this type exists: the numbers here
/// describe a generator, and a value keyforge did not generate has no generator
/// we know of. Keeping the distinction in the type system means a display site
/// cannot print one as the other by accident.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Drawn by keyforge from a known uniform source. The number is what the
    /// generator actually produced.
    #[default]
    Measured,
    /// Inferred from the characters a value happens to contain. An upper bound
    /// and nothing more.
    Estimated,
}

/// Bits past which an estimate stops carrying information — everything above is
/// "more than enough", and a four-digit figure beside a pasted string reads as
/// precision that is not there.
const ESTIMATE_CAP: f64 = 256.0;

/// What [`estimate`] could work out about a value it did not generate.
///
/// Carries no part of the input: `charset` is a name from a fixed table, never a
/// slice of the value, so an `Estimate` can be logged where the value could not.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Estimate {
    /// Upper bound in bits, capped at [`ESTIMATE_CAP`]. `0.0` means *unknown*
    /// rather than *zero* — see `charset == "key material"`. The ladder in
    /// [`estimate`] never otherwise yields `0.0`, so the sentinel is unambiguous
    /// for any non-empty input.
    pub bits: f64,
    /// Size of the inferred alphabet, or the distinct-character count when
    /// nothing in the table contained the value.
    pub set_size: usize,
    /// Characters, not bytes.
    pub len: usize,
    /// The inferred alphabet's name.
    pub charset: &'static str,
}

impl Estimate {
    /// The `detail` line for an entry built from a pasted value, shaped to match
    /// a generated entry's `"base64url · 32 chars"`.
    pub fn detail(&self) -> String {
        if self.bits == 0.0 {
            format!("pasted · {}", self.charset)
        } else {
            format!("pasted · {} chars · {} observed", self.len, self.charset)
        }
    }
}

/// The armour that marks a value as structured key material rather than a
/// string of independent characters.
const ARMOUR: [(&str, &str); 4] = [
    ("-----BEGIN", "key material"),
    ("ssh-", "openssh key"),
    ("ecdsa-sha2-", "openssh key"),
    ("AGE-SECRET-KEY-1", "age key"),
];

/// The named alphabets an observed value is tested against, **smallest first**.
///
/// Order is the whole design. Assuming the largest containing set is dishonestly
/// generous — 32 hex characters would read as 210 bits rather than 128. Using
/// only the count of distinct characters observed is dishonestly stingy in the
/// other direction — `abcd` would read as 8 bits. Taking the smallest *named*
/// set that contains every character answers the question actually being asked:
/// what does this look like it was drawn from?
fn ladder() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("digits", Alphabet::Digits.charset(false)),
        ("hex", Alphabet::Hex.charset(false)),
        ("hex-upper", Alphabet::HexUpper.charset(false)),
        ("lowercase", b"abcdefghijklmnopqrstuvwxyz".to_vec()),
        ("uppercase", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec()),
        ("base32", Alphabet::Base32.charset(false)),
        ("letters", Alphabet::Letters.charset(false)),
        ("alnum", Alphabet::Alnum.charset(false)),
        ("base64url", Alphabet::Base64Url.charset(false)),
        (
            "base64",
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=".to_vec(),
        ),
        ("ascii", Alphabet::Ascii.charset(false)),
        ("printable ascii", (0x20u8..=0x7e).collect::<Vec<u8>>()),
    ]
}

/// The upper bound on what an observed string could carry, assuming every
/// character was drawn uniformly from the smallest well-known alphabet that
/// contains all of them.
///
/// This is an upper bound and usually a generous one. `password1234` and
/// `Xk7#mQ2!aB3z` observe similar character sets and this function cannot tell
/// them apart; it knows nothing about dictionaries, keyboard walks, dates, or
/// the possibility that the value is a hash of something guessable. It exists so
/// a pasted credential has *a* number beside it, clearly marked as a guess — not
/// so that number can be compared against a generated one.
pub fn estimate(value: &str) -> Estimate {
    let len = value.chars().count();

    // Armour first. An RSA private key is ~1,700 base64 characters; running it
    // through the ladder would report something like 10,000 bits, which is both
    // meaningless and an implicit claim that keyforge understands the key's
    // structure. "Unknown" is the true answer.
    let head = value.trim_start();
    for (prefix, name) in ARMOUR {
        if head.starts_with(prefix) {
            return Estimate {
                bits: 0.0,
                set_size: 0,
                len,
                charset: name,
            };
        }
    }

    let mut distinct = [false; 256];
    let mut non_ascii = false;
    for c in value.chars() {
        match u8::try_from(c as u32) {
            Ok(b) if c.is_ascii() => distinct[usize::from(b)] = true,
            _ => non_ascii = true,
        }
    }

    let (charset, set_size) = if non_ascii {
        // Nothing in the table can contain it, and guessing at the size of "the
        // alphabet Unicode text is drawn from" would be invention.
        (None, 0)
    } else {
        ladder()
            .into_iter()
            .find(|(_, set)| {
                distinct
                    .iter()
                    .enumerate()
                    .all(|(b, seen)| !seen || set.contains(&(b as u8)))
            })
            .map(|(name, set)| (Some(name), set.len()))
            .unwrap_or((None, 0))
    };

    // Falling back to the count of distinct characters is the stingy end of the
    // range, which is the right place to land when nothing named fits. The floor
    // of 2 keeps `bits` away from the 0.0 that means "unknown".
    let (charset, set_size) = match charset {
        Some(name) => (name, set_size),
        None => (
            "mixed",
            distinct.iter().filter(|seen| **seen).count().max(2),
        ),
    };

    Estimate {
        bits: bits(set_size, len).min(ESTIMATE_CAP),
        set_size,
        len,
        charset,
    }
}

/// Formats a bit count for display, e.g. `"192 bits (excellent)"`.
pub fn describe(bits: f64) -> String {
    describe_with(bits, Confidence::Measured)
}

/// Formats a bit count, saying plainly whether it was measured or guessed at.
///
/// An estimate never prints a [`Strength`] label. `Strength` maps a *measured*
/// count onto a claim about how hard something is to attack offline; attaching
/// that word to a guess launders the guess into a claim, which is precisely what
/// this module's opening comment exists to forbid. The leading `~` and the
/// missing strength word are both deliberate.
pub fn describe_with(bits: f64, confidence: Confidence) -> String {
    match confidence {
        Confidence::Measured => format!("{:.0} bits ({})", bits, Strength::of(bits)),
        Confidence::Estimated if bits <= 0.0 => "entropy unknown".to_string(),
        Confidence::Estimated => format!("~{bits:.0} bits (estimated upper bound)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_bit_counts() {
        // 32 hex characters is 4 bits each.
        assert!((bits(16, 32) - 128.0).abs() < 1e-9);
        // 64 base64url characters is 6 bits each.
        assert!((bits(64, 32) - 192.0).abs() < 1e-9);
        // The EFF large list is exactly 6^5 words, i.e. 5 dice rolls per word.
        assert!((bits(7776, 6) - 77.549).abs() < 0.01);
    }

    #[test]
    fn degenerate_inputs_carry_no_entropy() {
        assert_eq!(bits(1, 100), 0.0);
        assert_eq!(bits(0, 100), 0.0);
        assert_eq!(bits(62, 0), 0.0);
    }

    #[test]
    fn strength_thresholds() {
        assert_eq!(Strength::of(63.9), Strength::Weak);
        assert_eq!(Strength::of(64.0), Strength::Fair);
        assert_eq!(Strength::of(80.0), Strength::Strong);
        assert_eq!(Strength::of(128.0), Strength::Excellent);
        assert!(Strength::Weak < Strength::Excellent);
    }

    #[test]
    fn describe_is_readable() {
        assert_eq!(describe(bits(64, 32)), "192 bits (excellent)");
    }

    #[test]
    fn an_estimate_never_claims_a_strength() {
        // The load-bearing rule of this whole module: a guess must never borrow
        // the vocabulary of a measurement.
        let rendered = describe_with(200.0, Confidence::Estimated);
        for label in ["weak", "fair", "strong", "excellent"] {
            assert!(
                !rendered.contains(label),
                "an estimate claimed `{label}`: {rendered}"
            );
        }
    }

    #[test]
    fn an_estimate_is_visually_distinct_from_a_measurement() {
        assert_eq!(
            describe_with(128.0, Confidence::Measured),
            "128 bits (excellent)"
        );
        assert_eq!(
            describe_with(128.0, Confidence::Estimated),
            "~128 bits (estimated upper bound)"
        );
        assert_eq!(
            describe_with(0.0, Confidence::Estimated),
            "entropy unknown",
            "zero bits from an estimate means unknown, not weak"
        );
    }

    #[test]
    fn estimate_infers_the_smallest_containing_alphabet() {
        // 32 lowercase hex characters carry 128 bits, not the 210 that assuming
        // base64url would claim, and not the ~155 that counting the 16 distinct
        // characters observed in a *shorter* sample would.
        let hex = estimate("0123456789abcdef0123456789abcdef");
        assert_eq!(hex.charset, "hex");
        assert_eq!(hex.set_size, 16);
        assert!((hex.bits - 128.0).abs() < 1e-9);

        assert_eq!(estimate("8675309").charset, "digits");
        assert_eq!(estimate("hunter").charset, "lowercase");
        assert_eq!(estimate("Hunter2").charset, "alnum");
        assert_eq!(estimate("aB3-_x").charset, "base64url");
        assert_eq!(estimate("aB3+/=x").charset, "base64");
        assert_eq!(estimate("p@ssw0rd!").charset, "ascii");
        // A space is not in the generator's ASCII set — it is a quoting hazard,
        // deliberately excluded there — but it is perfectly ordinary in a value
        // somebody hands you.
        assert_eq!(estimate("correct horse").charset, "printable ascii");
        assert_eq!(estimate("café").charset, "mixed");
    }

    #[test]
    fn estimate_is_an_upper_bound_not_a_password_check() {
        // This function cannot tell a dictionary word from a random string, and
        // nobody should later "fix" it into something that claims it can. The
        // honest defence is `Confidence::Estimated`, not a cleverer estimator.
        let weak = estimate("password1234");
        let strong = estimate("Xk7mQ2aB3zPl");
        assert_eq!(weak.len, strong.len);
        assert!(
            weak.bits <= strong.bits,
            "a dictionary word must not out-score a random string"
        );
        assert!(
            weak.bits > 60.0,
            "and it will happily flatter a bad password"
        );
    }

    #[test]
    fn armoured_key_material_reports_unknown_rather_than_a_number() {
        for value in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNza\n",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5",
            "AGE-SECRET-KEY-1QQQQQQQQQQ",
        ] {
            let e = estimate(value);
            assert_eq!(e.bits, 0.0, "invented a bit count for {value:?}");
            assert_eq!(
                describe_with(e.bits, Confidence::Estimated),
                "entropy unknown"
            );
        }
    }

    #[test]
    fn a_long_paste_is_capped_rather_than_reported_in_thousands_of_bits() {
        let long = "a1B2c3D4".repeat(200);
        assert_eq!(estimate(&long).bits, ESTIMATE_CAP);
    }

    #[test]
    fn an_estimate_never_echoes_its_input() {
        // Guards against someone later adding an `observed: String` field: an
        // Estimate must be safe to put in a log line where the value is not.
        let secret = "sk_live_51H8xQ2ZzAbCdEf";
        let rendered = format!("{:?}", estimate(secret));
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("sk_live"));
    }

    #[test]
    fn the_detail_line_matches_the_shape_of_a_generated_one() {
        // A generated entry reads "base64url · 32 chars"; a pasted one should sit
        // beside it in a list without looking like a different kind of record.
        assert_eq!(
            estimate("0123456789abcdef").detail(),
            "pasted · 16 chars · hex observed"
        );
        assert_eq!(
            estimate("ssh-ed25519 AAAA").detail(),
            "pasted · openssh key"
        );
    }
}
