//! Asymmetric key generation.
//!
//! SSH keys come out in OpenSSH format, ready to drop into `~/.ssh` or paste
//! into a "deploy keys" box. age identities come out in the format the `age` CLI
//! expects.
//!
//! Private keys here are **not** passphrase-protected on their own: the vault's
//! DPAPI sealing is what protects them at rest. Exporting one writes it in the
//! clear, same as any other secret.

use ssh_key::private::{Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_key::{LineEnding, PrivateKey};
use zeroize::Zeroizing;

use super::GenError;
use super::rng::SecureRng;

/// Comment embedded in generated OpenSSH keys, in place of the usual
/// `user@host`, which would leak the machine a key was made on.
const COMMENT: &str = "keyforge";

/// Serialized names are pinned to [`KeypairAlgorithm::name`]; see the note on
/// [`Alphabet`](super::Alphabet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeypairAlgorithm {
    /// Fast, small, and the sensible default for SSH.
    Ed25519,
    /// Only worth choosing for systems that still refuse Ed25519.
    #[serde(rename = "rsa-2048")]
    Rsa2048,
    #[serde(rename = "rsa-3072")]
    Rsa3072,
    #[serde(rename = "rsa-4096")]
    Rsa4096,
    /// An `age` encryption identity (X25519 under the hood).
    Age,
}

impl KeypairAlgorithm {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Rsa2048 => "rsa-2048",
            Self::Rsa3072 => "rsa-3072",
            Self::Rsa4096 => "rsa-4096",
            Self::Age => "age",
        }
    }

    /// Effective security level in bits.
    ///
    /// Deliberately *not* the key size. An RSA-4096 key is 4096 bits long but
    /// buys about 152 bits of security, and an Ed25519 key is 256 bits long and
    /// buys 128. Reporting key length next to the raw entropy of a random string
    /// would invite a meaningless comparison, so this reports what the two
    /// actually have in common: how hard the key is to break.
    ///
    /// RSA figures follow NIST SP 800-57 Part 1 Rev. 5, Table 2.
    pub fn security_bits(&self) -> f64 {
        match self {
            Self::Ed25519 | Self::Age => 128.0,
            Self::Rsa2048 => 112.0,
            Self::Rsa3072 => 128.0,
            Self::Rsa4096 => 152.0,
        }
    }

    fn rsa_bits(&self) -> Option<usize> {
        match self {
            Self::Rsa2048 => Some(2048),
            Self::Rsa3072 => Some(3072),
            Self::Rsa4096 => Some(4096),
            _ => None,
        }
    }

    /// Whether generation takes long enough to be worth warning about. RSA has
    /// to search for primes, so a 4096-bit key can take several seconds.
    pub fn is_slow(&self) -> bool {
        matches!(self, Self::Rsa3072 | Self::Rsa4096)
    }

    pub const ALL: [KeypairAlgorithm; 5] = [
        Self::Ed25519,
        Self::Rsa2048,
        Self::Rsa3072,
        Self::Rsa4096,
        Self::Age,
    ];
}

impl std::fmt::Display for KeypairAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for KeypairAlgorithm {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_ascii_lowercase().replace('_', "-").as_str() {
            "ed25519" | "ssh" => Self::Ed25519,
            "rsa-2048" | "rsa2048" => Self::Rsa2048,
            "rsa-3072" | "rsa3072" => Self::Rsa3072,
            "rsa" | "rsa-4096" | "rsa4096" => Self::Rsa4096,
            "age" | "x25519" => Self::Age,
            other => {
                return Err(format!(
                    "unknown keypair algorithm `{other}` \
                     (expected one of: ed25519, rsa-2048, rsa-3072, rsa-4096, age)"
                ));
            }
        })
    }
}

/// A generated keypair: the private half, and the public half to hand out.
pub struct Keypair {
    pub private: Zeroizing<String>,
    pub public: String,
}

pub fn generate(rng: &mut SecureRng, algorithm: KeypairAlgorithm) -> Result<Keypair, GenError> {
    if algorithm == KeypairAlgorithm::Age {
        let identity = age::x25519::Identity::generate();
        let public = identity.to_public().to_string();
        // age hands back its own secret wrapper; move it into ours immediately.
        let private = {
            use age::secrecy::ExposeSecret;
            Zeroizing::new(identity.to_string().expose_secret().to_string())
        };
        return Ok(Keypair { private, public });
    }

    let mut adapter = RngAdapter(rng);
    let key_data = match algorithm.rsa_bits() {
        Some(bits) => KeypairData::from(
            RsaKeypair::random(&mut adapter, bits).map_err(|e| GenError::Keypair(e.to_string()))?,
        ),
        None => KeypairData::from(Ed25519Keypair::random(&mut adapter)),
    };

    let key = PrivateKey::new(key_data, COMMENT).map_err(|e| GenError::Keypair(e.to_string()))?;

    // LF rather than CRLF even on Windows: these files are consumed by OpenSSH
    // and by Linux servers, which do not tolerate carriage returns here.
    let private = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| GenError::Keypair(e.to_string()))?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|e| GenError::Keypair(e.to_string()))?;

    Ok(Keypair { private, public })
}

/// Bridges [`SecureRng`] to the `rand_core` traits the crypto crates expect, so
/// keypairs draw from the same OS entropy as everything else rather than from a
/// second, independently seeded generator.
struct RngAdapter<'a>(&'a mut SecureRng);

impl rand_core::RngCore for RngAdapter<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // `RngCore::fill_bytes` cannot report failure. A failing OS CSPRNG is
        // unrecoverable and must never be papered over with weaker randomness,
        // so the only honest options are panic or abort.
        self.0
            .fill_bytes(dest)
            .expect("the operating system random number generator failed");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0
            .fill_bytes(dest)
            .map_err(|_| rand_core::Error::from(core::num::NonZeroU32::new(1).unwrap()))
    }
}

impl rand_core::CryptoRng for RngAdapter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> SecureRng {
        SecureRng::new().unwrap()
    }

    #[test]
    fn ed25519_is_valid_openssh() {
        let mut rng = rng();
        let pair = generate(&mut rng, KeypairAlgorithm::Ed25519).unwrap();

        assert!(
            pair.private
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
        );
        assert!(
            pair.private
                .ends_with("-----END OPENSSH PRIVATE KEY-----\n")
        );
        assert!(pair.public.starts_with("ssh-ed25519 "));
        assert!(pair.public.ends_with(COMMENT));

        // Round-trip through the parser: proves we emitted something OpenSSH
        // will actually accept, not just something shaped like it.
        let parsed = PrivateKey::from_openssh(pair.private.as_str()).unwrap();
        assert_eq!(parsed.algorithm().as_str(), "ssh-ed25519");
        assert_eq!(parsed.public_key().to_openssh().unwrap(), pair.public);
    }

    #[test]
    fn private_keys_use_unix_line_endings() {
        let mut rng = rng();
        let pair = generate(&mut rng, KeypairAlgorithm::Ed25519).unwrap();
        assert!(
            !pair.private.contains('\r'),
            "CRLF would break OpenSSH on the far end"
        );
    }

    /// RSA prime search is roughly two orders of magnitude slower in a debug
    /// build, enough to add a minute to `cargo test`. Run it with
    /// `cargo test --release -- --ignored`, which is part of the verification
    /// pass.
    #[test]
    #[ignore = "RSA keygen is slow in debug builds; run with --release -- --ignored"]
    fn rsa_is_valid_openssh_at_every_size() {
        let mut rng = rng();
        for algorithm in [
            KeypairAlgorithm::Rsa2048,
            KeypairAlgorithm::Rsa3072,
            KeypairAlgorithm::Rsa4096,
        ] {
            let pair = generate(&mut rng, algorithm).unwrap();
            assert!(pair.public.starts_with("ssh-rsa "), "{algorithm}");

            let parsed = PrivateKey::from_openssh(pair.private.as_str()).unwrap();
            assert_eq!(parsed.algorithm().as_str(), "ssh-rsa");
            assert_eq!(parsed.public_key().to_openssh().unwrap(), pair.public);
        }
    }

    #[test]
    fn age_identities_use_the_documented_format() {
        let mut rng = rng();
        let pair = generate(&mut rng, KeypairAlgorithm::Age).unwrap();

        assert!(
            pair.private.starts_with("AGE-SECRET-KEY-1"),
            "{}",
            *pair.private
        );
        assert!(pair.public.starts_with("age1"), "{}", pair.public);

        // The identity must parse back, and yield the same recipient.
        let parsed: age::x25519::Identity = pair.private.parse().unwrap();
        assert_eq!(parsed.to_public().to_string(), pair.public);
    }

    #[test]
    fn every_algorithm_produces_a_distinct_key() {
        let mut rng = rng();
        // The RSA sizes are covered by the ignored test above; generating six
        // RSA keys in a debug build would dominate the suite's runtime.
        for algorithm in [KeypairAlgorithm::Ed25519, KeypairAlgorithm::Age] {
            let a = generate(&mut rng, algorithm).unwrap();
            let b = generate(&mut rng, algorithm).unwrap();
            assert_ne!(*a.private, *b.private, "{algorithm} repeated a key");
            assert_ne!(a.public, b.public);
        }
    }

    #[test]
    fn security_bits_are_reported_not_key_length() {
        assert_eq!(KeypairAlgorithm::Ed25519.security_bits(), 128.0);
        assert_eq!(KeypairAlgorithm::Rsa2048.security_bits(), 112.0);
        assert!(
            KeypairAlgorithm::Rsa4096.security_bits() < 4096.0,
            "key length is not security level"
        );
    }

    #[test]
    fn parses_from_str() {
        assert_eq!(
            "ed25519".parse::<KeypairAlgorithm>().unwrap(),
            KeypairAlgorithm::Ed25519
        );
        assert_eq!(
            "RSA".parse::<KeypairAlgorithm>().unwrap(),
            KeypairAlgorithm::Rsa4096
        );
        assert_eq!(
            "x25519".parse::<KeypairAlgorithm>().unwrap(),
            KeypairAlgorithm::Age
        );
        assert!("dsa".parse::<KeypairAlgorithm>().is_err());
    }
}
