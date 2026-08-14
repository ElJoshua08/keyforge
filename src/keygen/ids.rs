//! Structured identifiers and seeds.
//!
//! These are not all secrets — a UUID is an identifier, not a key — but they come
//! from the same OS entropy as everything else. The `uuid` and `ulid` crates can
//! source their own randomness; keyforge supplies bytes from
//! [`SecureRng`] instead so there is exactly one entropy path in the crate to
//! audit.

use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use zeroize::Zeroizing;

use super::GenError;
use super::rng::SecureRng;

/// Length of a generated nanoid, matching the reference implementation.
const NANOID_LEN: usize = 21;

/// The nanoid alphabet: URL-safe and exactly 64 characters, so sampling it is
/// bias-free by construction.
const NANOID_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";

/// A TOTP shared secret is 160 bits, per RFC 4226's recommendation for HMAC-SHA1.
const TOTP_SECRET_BYTES: usize = 20;

/// Serialized names are pinned to [`IdKind::name`]; see the note on
/// [`Alphabet`](super::Alphabet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IdKind {
    /// 122 random bits in the RFC 9562 v4 layout.
    UuidV4,
    /// 48-bit millisecond timestamp + 74 random bits, sortable by creation time.
    UuidV7,
    /// 48-bit timestamp + 80 random bits, Crockford base32, sortable.
    Ulid,
    /// 21 characters from a 64-symbol URL-safe alphabet: 126 bits.
    #[serde(rename = "nanoid")]
    NanoId,
    /// 160-bit base32 secret for an authenticator app.
    #[serde(rename = "totp")]
    TotpSecret,
}

impl IdKind {
    pub fn name(&self) -> &'static str {
        match self {
            Self::UuidV4 => "uuid-v4",
            Self::UuidV7 => "uuid-v7",
            Self::Ulid => "ulid",
            Self::NanoId => "nanoid",
            Self::TotpSecret => "totp",
        }
    }

    /// Bits of randomness in the output. Timestamp bits are excluded — they are
    /// predictable and contribute nothing against an attacker.
    pub fn entropy_bits(&self) -> f64 {
        match self {
            Self::UuidV4 => 122.0,
            Self::UuidV7 => 74.0,
            Self::Ulid => 80.0,
            Self::NanoId => super::entropy::bits(NANOID_ALPHABET.len(), NANOID_LEN),
            Self::TotpSecret => (TOTP_SECRET_BYTES * 8) as f64,
        }
    }
}

impl std::str::FromStr for IdKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_ascii_lowercase().replace('_', "-").as_str() {
            "uuid" | "uuid-v4" | "uuidv4" | "v4" => Self::UuidV4,
            "uuid-v7" | "uuidv7" | "v7" => Self::UuidV7,
            "ulid" => Self::Ulid,
            "nanoid" | "nano-id" => Self::NanoId,
            "totp" | "totp-secret" => Self::TotpSecret,
            other => {
                return Err(format!(
                    "unknown id kind `{other}` \
                     (expected one of: uuid-v4, uuid-v7, ulid, nanoid, totp)"
                ));
            }
        })
    }
}

pub fn generate(rng: &mut SecureRng, kind: IdKind) -> Result<Zeroizing<String>, GenError> {
    let value = match kind {
        IdKind::UuidV4 => {
            let mut bytes = [0u8; 16];
            rng.fill_bytes(&mut bytes)?;
            // Stamps the version and variant bits over the random ones, which is
            // why v4 carries 122 bits rather than 128.
            uuid::Builder::from_random_bytes(bytes)
                .into_uuid()
                .to_string()
        }
        IdKind::UuidV7 => {
            let mut bytes = [0u8; 10];
            rng.fill_bytes(&mut bytes)?;
            uuid::Builder::from_unix_timestamp_millis(unix_millis(), &bytes)
                .into_uuid()
                .to_string()
        }
        IdKind::Ulid => {
            let mut bytes = [0u8; 16];
            rng.fill_bytes(&mut bytes)?;
            // A ULID's random field is 80 bits; the high bits are the timestamp.
            let random = u128::from_be_bytes(bytes) >> 48;
            ulid::Ulid::from_parts(unix_millis(), random).to_string()
        }
        IdKind::NanoId => {
            let mut out = String::with_capacity(NANOID_LEN);
            let len = NANOID_ALPHABET.len() as u32;
            for _ in 0..NANOID_LEN {
                let index = rng.uniform_below(len)? as usize;
                out.push(char::from(NANOID_ALPHABET[index]));
            }
            out
        }
        IdKind::TotpSecret => {
            let mut bytes = Zeroizing::new([0u8; TOTP_SECRET_BYTES]);
            rng.fill_bytes(&mut bytes[..])?;
            BASE32_NOPAD.encode(&bytes[..])
        }
    };

    Ok(Zeroizing::new(value))
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        // A clock set before 1970 is not worth failing a generation over.
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> SecureRng {
        SecureRng::new().unwrap()
    }

    #[test]
    fn uuid_v4_is_well_formed() {
        let mut rng = rng();
        let id = generate(&mut rng, IdKind::UuidV4).unwrap();
        let parsed = uuid::Uuid::parse_str(&id).unwrap();
        assert_eq!(parsed.get_version_num(), 4);
    }

    #[test]
    fn uuid_v7_is_well_formed_and_time_ordered() {
        let mut rng = rng();
        let first = generate(&mut rng, IdKind::UuidV7).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = generate(&mut rng, IdKind::UuidV7).unwrap();

        assert_eq!(uuid::Uuid::parse_str(&first).unwrap().get_version_num(), 7);
        // v7 sorts lexicographically by creation time; that is its whole point.
        assert!(
            *first < *second,
            "{} should sort before {}",
            *first,
            *second
        );
    }

    #[test]
    fn ulid_round_trips_and_sorts() {
        let mut rng = rng();
        let first = generate(&mut rng, IdKind::Ulid).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = generate(&mut rng, IdKind::Ulid).unwrap();

        assert_eq!(first.len(), 26);
        assert!(first.parse::<ulid::Ulid>().is_ok());
        assert!(*first < *second);
    }

    #[test]
    fn nanoid_has_the_reference_shape() {
        let mut rng = rng();
        let id = generate(&mut rng, IdKind::NanoId).unwrap();
        assert_eq!(id.len(), NANOID_LEN);
        assert!(id.bytes().all(|b| NANOID_ALPHABET.contains(&b)));
    }

    #[test]
    fn totp_secret_is_decodable_base32() {
        let mut rng = rng();
        let secret = generate(&mut rng, IdKind::TotpSecret).unwrap();
        let decoded = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
        assert_eq!(decoded.len(), TOTP_SECRET_BYTES);
    }

    #[test]
    fn every_kind_produces_distinct_values() {
        let mut rng = rng();
        for kind in [
            IdKind::UuidV4,
            IdKind::UuidV7,
            IdKind::Ulid,
            IdKind::NanoId,
            IdKind::TotpSecret,
        ] {
            let a = generate(&mut rng, kind).unwrap();
            let b = generate(&mut rng, kind).unwrap();
            assert_ne!(*a, *b, "{} repeated itself", kind.name());
        }
    }

    #[test]
    fn parses_from_str() {
        assert_eq!("uuid".parse::<IdKind>().unwrap(), IdKind::UuidV4);
        assert_eq!("uuid_v7".parse::<IdKind>().unwrap(), IdKind::UuidV7);
        assert_eq!("TOTP".parse::<IdKind>().unwrap(), IdKind::TotpSecret);
        assert!("guid".parse::<IdKind>().is_err());
    }
}
