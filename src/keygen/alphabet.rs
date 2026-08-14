//! Character sets available to the string generators.

use std::fmt;

/// Symbols usable in generated passwords.
///
/// Excludes space, `"`, `'`, `` ` `` and `\` — the characters most likely to be
/// mangled when a secret is pasted into a shell command, a JSON file, or a
/// `.env`. Everything else printable is fair game.
pub const SYMBOLS: &[u8] = b"!#$%&()*+,-./:;<=>?@[]^_{|}~";

/// Glyphs that are easy to confuse when a secret is read off a screen or a
/// printout. Removed when the caller asks for an unambiguous alphabet.
pub const AMBIGUOUS: &[u8] = b"0O1lI";

const HEX_LOWER: &[u8] = b"0123456789abcdef";
const HEX_UPPER: &[u8] = b"0123456789ABCDEF";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";

/// Serialized names are pinned to [`Alphabet::name`] — a stored [`GenSpec`] has
/// to survive in a vault file, so these strings are a format, not a detail.
/// `serde_names_match_the_display_names` fails the build's tests if they drift.
///
/// [`GenSpec`]: super::GenSpec
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Alphabet {
    /// `0-9a-f`
    Hex,
    /// `0-9A-F`
    HexUpper,
    /// RFC 4648 base32, `A-Z2-7`
    Base32,
    /// RFC 4648 URL-safe base64, `A-Za-z0-9-_`
    #[serde(rename = "base64url")]
    Base64Url,
    /// `A-Za-z0-9`
    Alnum,
    /// `A-Za-z`
    Letters,
    /// `0-9`
    Digits,
    /// `A-Za-z0-9` plus [`SYMBOLS`]
    Ascii,
    /// Caller-supplied set. Duplicates are removed so each distinct character
    /// stays equally likely and the reported entropy remains honest.
    Custom(String),
}

impl Alphabet {
    /// The character set, with duplicates removed and ambiguous glyphs dropped
    /// if requested.
    pub fn charset(&self, exclude_ambiguous: bool) -> Vec<u8> {
        let base: Vec<u8> = match self {
            Self::Hex => HEX_LOWER.to_vec(),
            Self::HexUpper => HEX_UPPER.to_vec(),
            Self::Base32 => BASE32.to_vec(),
            Self::Base64Url => BASE64URL.to_vec(),
            Self::Alnum => [UPPER, LOWER, DIGITS].concat(),
            Self::Letters => [UPPER, LOWER].concat(),
            Self::Digits => DIGITS.to_vec(),
            Self::Ascii => [UPPER, LOWER, DIGITS, SYMBOLS].concat(),
            Self::Custom(s) => s.as_bytes().to_vec(),
        };

        let mut seen = [false; 256];
        base.into_iter()
            .filter(|b| !(exclude_ambiguous && AMBIGUOUS.contains(b)))
            .filter(|&b| !std::mem::replace(&mut seen[usize::from(b)], true))
            .collect()
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Hex => "hex",
            Self::HexUpper => "hex-upper",
            Self::Base32 => "base32",
            Self::Base64Url => "base64url",
            Self::Alnum => "alnum",
            Self::Letters => "letters",
            Self::Digits => "digits",
            Self::Ascii => "ascii",
            Self::Custom(_) => "custom",
        }
    }
}

impl fmt::Display for Alphabet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for Alphabet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "hex" => Self::Hex,
            "hex-upper" | "hexupper" => Self::HexUpper,
            "base32" | "b32" => Self::Base32,
            "base64url" | "base64" | "b64" => Self::Base64Url,
            "alnum" | "alphanumeric" => Self::Alnum,
            "letters" | "alpha" => Self::Letters,
            "digits" | "numeric" => Self::Digits,
            "ascii" | "full" => Self::Ascii,
            other => {
                return Err(format!(
                    "unknown alphabet `{other}` \
                     (expected one of: hex, hex-upper, base32, base64url, alnum, \
                     letters, digits, ascii)"
                ));
            }
        })
    }
}

/// The character classes a generated password can be required to contain.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Classes {
    pub lower: bool,
    pub upper: bool,
    pub digit: bool,
    pub symbol: bool,
}

impl Classes {
    /// How many distinct classes are required. A password shorter than this
    /// cannot possibly satisfy them.
    pub fn required_count(&self) -> usize {
        usize::from(self.lower)
            + usize::from(self.upper)
            + usize::from(self.digit)
            + usize::from(self.symbol)
    }

    pub fn any(&self) -> bool {
        self.required_count() > 0
    }

    /// Whether `candidate` contains at least one character from every required
    /// class.
    pub fn satisfied_by(&self, candidate: &[u8]) -> bool {
        (!self.lower || candidate.iter().any(u8::is_ascii_lowercase))
            && (!self.upper || candidate.iter().any(u8::is_ascii_uppercase))
            && (!self.digit || candidate.iter().any(u8::is_ascii_digit))
            && (!self.symbol || candidate.iter().any(|b| SYMBOLS.contains(b)))
    }

    /// Whether `charset` can produce every required class at all. Catches
    /// impossible requests (`--digits` against a letters-only alphabet) up front
    /// rather than as a retry-limit timeout.
    pub fn reachable_from(&self, charset: &[u8]) -> bool {
        (!self.lower || charset.iter().any(u8::is_ascii_lowercase))
            && (!self.upper || charset.iter().any(u8::is_ascii_uppercase))
            && (!self.digit || charset.iter().any(u8::is_ascii_digit))
            && (!self.symbol || charset.iter().any(|b| SYMBOLS.contains(b)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charsets_have_expected_sizes() {
        assert_eq!(Alphabet::Hex.charset(false).len(), 16);
        assert_eq!(Alphabet::Base32.charset(false).len(), 32);
        assert_eq!(Alphabet::Base64Url.charset(false).len(), 64);
        assert_eq!(Alphabet::Alnum.charset(false).len(), 62);
        assert_eq!(Alphabet::Letters.charset(false).len(), 52);
        assert_eq!(Alphabet::Digits.charset(false).len(), 10);
        assert_eq!(Alphabet::Ascii.charset(false).len(), 62 + SYMBOLS.len());
    }

    #[test]
    fn excluding_ambiguous_removes_exactly_the_confusable_glyphs() {
        let set = Alphabet::Alnum.charset(true);
        assert_eq!(set.len(), 62 - AMBIGUOUS.len());
        for glyph in AMBIGUOUS {
            assert!(!set.contains(glyph), "{} survived", *glyph as char);
        }
    }

    #[test]
    fn custom_alphabets_drop_duplicates() {
        // Otherwise `aab` would make `a` twice as likely as `b` while we report
        // log2(3) bits per character.
        let set = Alphabet::Custom("aabbbc".into()).charset(false);
        assert_eq!(set, b"abc");
    }

    #[test]
    fn symbols_exclude_quoting_hazards() {
        for hazard in b" \"'`\\" {
            assert!(!SYMBOLS.contains(hazard));
        }
    }

    #[test]
    fn classes_detect_unreachable_requirements() {
        let letters = Alphabet::Letters.charset(false);
        let needs_digit = Classes {
            digit: true,
            ..Default::default()
        };
        assert!(!needs_digit.reachable_from(&letters));
        assert!(needs_digit.reachable_from(&Alphabet::Alnum.charset(false)));
    }

    #[test]
    fn classes_check_membership() {
        let all = Classes {
            lower: true,
            upper: true,
            digit: true,
            symbol: true,
        };
        assert!(all.satisfied_by(b"aA1!"));
        assert!(!all.satisfied_by(b"aA11"));
        assert_eq!(all.required_count(), 4);
    }

    #[test]
    fn alphabet_parses_from_str() {
        assert_eq!(
            "base64url".parse::<Alphabet>().unwrap(),
            Alphabet::Base64Url
        );
        assert_eq!("ALNUM".parse::<Alphabet>().unwrap(), Alphabet::Alnum);
        assert!("nonsense".parse::<Alphabet>().is_err());
    }
}
