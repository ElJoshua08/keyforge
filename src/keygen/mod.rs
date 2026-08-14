//! Secret generation.
//!
//! Named `keygen` rather than `gen` because `gen` is a reserved keyword in
//! edition 2024.
//!
//! One [`SecureRng`] feeds every generator here, and every generator reports the
//! entropy it produced. Nothing in this module touches the filesystem, the
//! clipboard, or the terminal — it is the part of keyforge worth being paranoid
//! about, kept small enough to read in one sitting.

pub mod alphabet;
pub mod entropy;
pub mod ids;
pub mod keypair;
pub mod passphrase;
pub mod rng;
pub mod strings;

use std::fmt;

use zeroize::Zeroizing;

pub use alphabet::{Alphabet, Classes};
pub use ids::IdKind;
pub use keypair::KeypairAlgorithm;
pub use passphrase::PassphraseSpec;
pub use rng::{RngError, SecureRng};
pub use strings::MAX_LEN;

#[derive(Debug, thiserror::Error)]
pub enum GenError {
    #[error(transparent)]
    Rng(#[from] RngError),

    #[error("length {len} is out of range (expected 1..={max})")]
    InvalidLength { len: usize, max: usize },

    #[error("the alphabet is empty")]
    EmptyAlphabet,

    #[error("{reason}")]
    ImpossibleConstraints { reason: String },

    #[error("could not generate the keypair: {0}")]
    Keypair(String),
}

/// Which family a secret belongs to. Used for filtering and display; the vault
/// stores it alongside each entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyKind {
    Random,
    Password,
    Passphrase,
    Id,
    Keypair,
}

impl KeyKind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Random => "random",
            Self::Password => "password",
            Self::Passphrase => "passphrase",
            Self::Id => "id",
            Self::Keypair => "keypair",
        }
    }

    pub const ALL: [KeyKind; 5] = [
        Self::Random,
        Self::Password,
        Self::Passphrase,
        Self::Id,
        Self::Keypair,
    ];
}

impl fmt::Display for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for KeyKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "random" => Self::Random,
            "password" | "pass" => Self::Password,
            "passphrase" | "phrase" => Self::Passphrase,
            "id" => Self::Id,
            "keypair" | "key" => Self::Keypair,
            other => return Err(format!("unknown key kind `{other}`")),
        })
    }
}

/// A request to generate a secret.
///
/// Stored on the entry it produced, so `keys roll` can reproduce the exact same
/// recipe years later rather than re-deriving it from the display string.
///
/// Deliberately left **externally tagged** — the plain derive. `#[serde(tag =
/// "kind")]` reads better on disk and cannot work here: `Id` and `Keypair` are
/// newtype variants wrapping enums, which serde's internally-tagged
/// representation refuses to serialize. It compiles cleanly and then fails at
/// runtime, on the vault save after `keys new id`. Leave it alone.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GenSpec {
    Random {
        len: usize,
        alphabet: Alphabet,
        exclude_ambiguous: bool,
        /// Prepended verbatim, e.g. `sk_live_`. Contributes no entropy and is
        /// excluded from the bit count.
        prefix: Option<String>,
    },
    Password {
        len: usize,
        alphabet: Alphabet,
        exclude_ambiguous: bool,
        classes: Classes,
    },
    Passphrase(PassphraseSpec),
    Id(IdKind),
    Keypair(KeypairAlgorithm),
}

impl GenSpec {
    pub fn kind(&self) -> KeyKind {
        match self {
            Self::Random { .. } => KeyKind::Random,
            Self::Password { .. } => KeyKind::Password,
            Self::Passphrase(_) => KeyKind::Passphrase,
            Self::Id(_) => KeyKind::Id,
            Self::Keypair(_) => KeyKind::Keypair,
        }
    }
}

/// A generated secret and everything worth knowing about it.
///
/// The secret is zeroized when this is dropped, and [`fmt::Debug`] redacts it so
/// it cannot reach a log through a stray `dbg!` or `{:?}`.
pub struct Generated {
    pub secret: Zeroizing<String>,
    /// The public half, for key kinds that have one.
    pub public: Option<String>,
    pub kind: KeyKind,
    /// The recipe that produced this.
    ///
    /// Carried here rather than passed alongside so that anything building an
    /// entry from a `Generated` gets the recipe for free — which makes an entry
    /// with a missing recipe structurally impossible to construct.
    pub spec: GenSpec,
    /// Short human description of how it was made, e.g. `"base64url · 32 chars"`.
    pub detail: String,
    pub entropy_bits: f64,
}

impl Generated {
    /// e.g. `"192 bits (excellent)"`.
    pub fn strength(&self) -> String {
        entropy::describe(self.entropy_bits)
    }
}

impl fmt::Debug for Generated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generated")
            .field("secret", &"<redacted>")
            .field("public", &self.public)
            .field("kind", &self.kind)
            .field("spec", &self.spec)
            .field("detail", &self.detail)
            .field("entropy_bits", &self.entropy_bits)
            .finish()
    }
}

/// Generates a secret from `spec`.
pub fn generate(rng: &mut SecureRng, spec: &GenSpec) -> Result<Generated, GenError> {
    match spec {
        GenSpec::Random {
            len,
            alphabet,
            exclude_ambiguous,
            prefix,
        } => {
            let charset = alphabet.charset(*exclude_ambiguous);
            let body = strings::random_string(rng, &charset, *len)?;

            let secret = match prefix {
                Some(p) if !p.is_empty() => {
                    let mut joined = Zeroizing::new(String::with_capacity(p.len() + body.len()));
                    joined.push_str(p);
                    joined.push_str(&body);
                    joined
                }
                _ => body,
            };

            Ok(Generated {
                secret,
                public: None,
                kind: KeyKind::Random,
                spec: spec.clone(),
                detail: format!("{} · {} chars", alphabet.name(), len),
                entropy_bits: entropy::bits(charset.len(), *len),
            })
        }

        GenSpec::Password {
            len,
            alphabet,
            exclude_ambiguous,
            classes,
        } => {
            let charset = alphabet.charset(*exclude_ambiguous);
            let secret = strings::password(rng, &charset, *len, *classes)?;
            Ok(Generated {
                secret,
                public: None,
                kind: KeyKind::Password,
                spec: spec.clone(),
                detail: format!("{} · {} chars", alphabet.name(), len),
                entropy_bits: entropy::bits(charset.len(), *len),
            })
        }

        GenSpec::Passphrase(phrase) => {
            let secret = passphrase::generate(rng, phrase)?;
            Ok(Generated {
                secret,
                public: None,
                kind: KeyKind::Passphrase,
                spec: spec.clone(),
                detail: format!("eff-large · {} words", phrase.words),
                entropy_bits: passphrase::entropy_bits(phrase),
            })
        }

        GenSpec::Id(kind) => {
            let secret = ids::generate(rng, *kind)?;
            Ok(Generated {
                secret,
                public: None,
                kind: KeyKind::Id,
                spec: spec.clone(),
                detail: kind.name().to_string(),
                entropy_bits: kind.entropy_bits(),
            })
        }

        GenSpec::Keypair(algorithm) => {
            let pair = keypair::generate(rng, *algorithm)?;
            Ok(Generated {
                secret: pair.private,
                public: Some(pair.public),
                kind: KeyKind::Keypair,
                spec: spec.clone(),
                detail: algorithm.name().to_string(),
                // Security level, not key length — see `security_bits`.
                entropy_bits: algorithm.security_bits(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> SecureRng {
        SecureRng::new().unwrap()
    }

    #[test]
    fn random_spec_reports_matching_entropy() {
        let mut rng = rng();
        let spec = GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        };
        let out = generate(&mut rng, &spec).unwrap();
        assert_eq!(out.secret.len(), 32);
        assert_eq!(out.kind, KeyKind::Random);
        assert!((out.entropy_bits - 192.0).abs() < 1e-9);
        assert_eq!(out.strength(), "192 bits (excellent)");
    }

    #[test]
    fn prefix_is_prepended_and_excluded_from_entropy() {
        let mut rng = rng();
        let spec = GenSpec::Random {
            len: 24,
            alphabet: Alphabet::Alnum,
            exclude_ambiguous: false,
            prefix: Some("sk_live_".into()),
        };
        let out = generate(&mut rng, &spec).unwrap();
        assert!(out.secret.starts_with("sk_live_"));
        assert_eq!(out.secret.len(), "sk_live_".len() + 24);
        // 24 characters of entropy, not 32 — the prefix is public knowledge.
        assert!((out.entropy_bits - entropy::bits(62, 24)).abs() < 1e-9);
    }

    #[test]
    fn excluding_ambiguous_lowers_reported_entropy() {
        let mut rng = rng();
        let make = |exclude| GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Alnum,
            exclude_ambiguous: exclude,
            prefix: None,
        };
        let full = generate(&mut rng, &make(false)).unwrap();
        let trimmed = generate(&mut rng, &make(true)).unwrap();
        assert!(trimmed.entropy_bits < full.entropy_bits);
    }

    #[test]
    fn every_spec_variant_generates() {
        let mut rng = rng();
        let specs = [
            GenSpec::Random {
                len: 16,
                alphabet: Alphabet::Hex,
                exclude_ambiguous: false,
                prefix: None,
            },
            GenSpec::Password {
                len: 20,
                alphabet: Alphabet::Ascii,
                exclude_ambiguous: true,
                classes: Classes {
                    lower: true,
                    upper: true,
                    digit: true,
                    symbol: true,
                },
            },
            GenSpec::Passphrase(PassphraseSpec::default()),
            GenSpec::Id(IdKind::UuidV7),
        ];

        for spec in &specs {
            let out = generate(&mut rng, spec).unwrap();
            assert!(!out.secret.is_empty());
            assert_eq!(out.kind, spec.kind());
            assert!(out.entropy_bits > 0.0);
        }
    }

    #[test]
    fn a_generated_secret_carries_the_recipe_that_made_it() {
        let mut rng = rng();
        for spec in [
            GenSpec::Random {
                len: 16,
                alphabet: Alphabet::Hex,
                exclude_ambiguous: true,
                prefix: Some("sk_live_".into()),
            },
            GenSpec::Passphrase(PassphraseSpec::default()),
            GenSpec::Id(IdKind::Ulid),
        ] {
            let out = generate(&mut rng, &spec).unwrap();
            assert_eq!(out.spec, spec, "the recipe did not survive generation");
        }
    }

    #[test]
    fn every_spec_variant_round_trips_through_json() {
        // The recipe lives in the vault file, so this is a format check, not a
        // convenience check. `Keypair` and `Id` are the ones that matter: an
        // internally-tagged representation would fail on them at *runtime*.
        for spec in [
            GenSpec::Random {
                len: 32,
                alphabet: Alphabet::Custom("abc".into()),
                exclude_ambiguous: false,
                prefix: None,
            },
            GenSpec::Password {
                len: 20,
                alphabet: Alphabet::Ascii,
                exclude_ambiguous: true,
                classes: Classes {
                    lower: true,
                    upper: true,
                    digit: true,
                    symbol: true,
                },
            },
            GenSpec::Passphrase(PassphraseSpec::default()),
            GenSpec::Id(IdKind::TotpSecret),
            GenSpec::Keypair(KeypairAlgorithm::Rsa4096),
        ] {
            let json = serde_json::to_string(&spec).expect("serialize");
            let back: GenSpec = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, spec, "round-trip changed the recipe: {json}");
        }
    }

    #[test]
    fn serde_names_match_the_display_names() {
        // A stored recipe is read back by a future build, so these strings are a
        // file format. Keeping them equal to `name()` means there is one string
        // per concept in the project instead of two that can drift apart.
        fn tag(value: &impl serde::Serialize) -> String {
            serde_json::to_value(value)
                .unwrap()
                .as_str()
                .expect("these enums serialize as bare strings")
                .to_string()
        }

        for alphabet in [
            Alphabet::Hex,
            Alphabet::HexUpper,
            Alphabet::Base32,
            Alphabet::Base64Url,
            Alphabet::Alnum,
            Alphabet::Letters,
            Alphabet::Digits,
            Alphabet::Ascii,
        ] {
            assert_eq!(tag(&alphabet), alphabet.name(), "{alphabet:?}");
        }
        for id in [
            IdKind::UuidV4,
            IdKind::UuidV7,
            IdKind::Ulid,
            IdKind::NanoId,
            IdKind::TotpSecret,
        ] {
            assert_eq!(tag(&id), id.name(), "{id:?}");
        }
        for algorithm in KeypairAlgorithm::ALL {
            assert_eq!(tag(&algorithm), algorithm.name(), "{algorithm:?}");
        }
    }

    #[test]
    fn debug_does_not_leak_the_secret() {
        let mut rng = rng();
        let out = generate(
            &mut rng,
            &GenSpec::Random {
                len: 32,
                alphabet: Alphabet::Hex,
                exclude_ambiguous: false,
                prefix: None,
            },
        )
        .unwrap();

        let rendered = format!("{out:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(&*out.secret));
    }
}
