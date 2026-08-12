//! Entropy accounting.
//!
//! Every generator reports how many bits of randomness its output actually
//! carries, so length choices are informed rather than guessed. The numbers here
//! describe the *generator*, not the secret — a 128-bit key is only worth 128
//! bits if it was drawn uniformly, which is what [`crate::gen::rng`] guarantees.

use std::fmt;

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

/// Formats a bit count for display, e.g. `"192 bits (excellent)"`.
pub fn describe(bits: f64) -> String {
    format!("{:.0} bits ({})", bits, Strength::of(bits))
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
}
