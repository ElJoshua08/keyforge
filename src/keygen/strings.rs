//! Random string and password generation.

use zeroize::Zeroizing;

use super::GenError;
use super::alphabet::Classes;
use super::rng::SecureRng;

/// Upper bound on generated length. Not a security limit — it just keeps a typo
/// like `--len 100000000` from trying to allocate the machine.
pub const MAX_LEN: usize = 4096;

/// How many whole-string attempts a constrained password gets before giving up.
/// Reaching this means the request is effectively impossible rather than merely
/// unlucky; at length 12 over the ASCII set, all four classes are satisfied on
/// the first try well over 90% of the time.
const MAX_ATTEMPTS: usize = 10_000;

/// Draws `len` characters uniformly from `charset`.
pub fn random_string(
    rng: &mut SecureRng,
    charset: &[u8],
    len: usize,
) -> Result<Zeroizing<String>, GenError> {
    validate(charset, len)?;

    let mut out = Zeroizing::new(String::with_capacity(len));
    let set_len = u32::try_from(charset.len()).expect("charset length exceeds u32");
    for _ in 0..len {
        let index = rng.uniform_below(set_len)? as usize;
        out.push(char::from(charset[index]));
    }
    Ok(out)
}

/// Draws a password of `len` characters from `charset`, retrying until every
/// required character class appears.
///
/// Rejecting and redrawing the *whole* string is the point. The usual shortcut —
/// generate, then overwrite position 0 with a digit and position 1 with a symbol
/// — pins known classes to known offsets and shrinks the real search space. Whole
/// string rejection instead samples uniformly from exactly the set of passwords
/// that satisfy the constraints.
///
/// The reported entropy (`len * log2(charset)`) is therefore an upper bound, over
/// by `-log2(P(valid))`. For any sensible length that is a small fraction of one
/// bit.
pub fn password(
    rng: &mut SecureRng,
    charset: &[u8],
    len: usize,
    classes: Classes,
) -> Result<Zeroizing<String>, GenError> {
    validate(charset, len)?;

    if !classes.any() {
        return random_string(rng, charset, len);
    }
    if len < classes.required_count() {
        return Err(GenError::ImpossibleConstraints {
            reason: format!(
                "length {len} cannot contain {} distinct character classes",
                classes.required_count()
            ),
        });
    }
    if !classes.reachable_from(charset) {
        return Err(GenError::ImpossibleConstraints {
            reason: "the chosen alphabet does not contain every required character class"
                .to_string(),
        });
    }

    for _ in 0..MAX_ATTEMPTS {
        let candidate = random_string(rng, charset, len)?;
        if classes.satisfied_by(candidate.as_bytes()) {
            return Ok(candidate);
        }
    }

    Err(GenError::ImpossibleConstraints {
        reason: format!("no valid password found in {MAX_ATTEMPTS} attempts; loosen the rules"),
    })
}

fn validate(charset: &[u8], len: usize) -> Result<(), GenError> {
    if charset.is_empty() {
        return Err(GenError::EmptyAlphabet);
    }
    if len == 0 || len > MAX_LEN {
        return Err(GenError::InvalidLength { len, max: MAX_LEN });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::alphabet::{Alphabet, SYMBOLS};

    fn rng() -> SecureRng {
        SecureRng::new().unwrap()
    }

    #[test]
    fn output_has_the_requested_length_and_alphabet() {
        let mut rng = rng();
        let charset = Alphabet::Alnum.charset(false);
        for len in [1usize, 7, 32, 128] {
            let s = random_string(&mut rng, &charset, len).unwrap();
            assert_eq!(s.len(), len);
            assert!(s.bytes().all(|b| charset.contains(&b)));
        }
    }

    #[test]
    fn repeated_calls_differ() {
        let mut rng = rng();
        let charset = Alphabet::Base64Url.charset(false);
        let a = random_string(&mut rng, &charset, 32).unwrap();
        let b = random_string(&mut rng, &charset, 32).unwrap();
        assert_ne!(*a, *b);
    }

    #[test]
    fn rejects_degenerate_lengths() {
        let mut rng = rng();
        let charset = Alphabet::Hex.charset(false);
        assert!(matches!(
            random_string(&mut rng, &charset, 0),
            Err(GenError::InvalidLength { .. })
        ));
        assert!(matches!(
            random_string(&mut rng, &charset, MAX_LEN + 1),
            Err(GenError::InvalidLength { .. })
        ));
        assert!(matches!(
            random_string(&mut rng, &[], 8),
            Err(GenError::EmptyAlphabet)
        ));
    }

    #[test]
    fn password_satisfies_every_required_class() {
        let mut rng = rng();
        let charset = Alphabet::Ascii.charset(false);
        let classes = Classes {
            lower: true,
            upper: true,
            digit: true,
            symbol: true,
        };
        for _ in 0..200 {
            let p = password(&mut rng, &charset, 16, classes).unwrap();
            let bytes = p.as_bytes();
            assert!(bytes.iter().any(u8::is_ascii_lowercase));
            assert!(bytes.iter().any(u8::is_ascii_uppercase));
            assert!(bytes.iter().any(u8::is_ascii_digit));
            assert!(bytes.iter().any(|b| SYMBOLS.contains(b)));
        }
    }

    #[test]
    fn password_rejects_impossible_requests_immediately() {
        let mut rng = rng();
        let classes = Classes {
            lower: true,
            upper: true,
            digit: true,
            symbol: true,
        };

        // Too short to hold four classes.
        assert!(matches!(
            password(&mut rng, &Alphabet::Ascii.charset(false), 3, classes),
            Err(GenError::ImpossibleConstraints { .. })
        ));

        // Alphabet cannot produce digits or symbols at all.
        assert!(matches!(
            password(&mut rng, &Alphabet::Letters.charset(false), 20, classes),
            Err(GenError::ImpossibleConstraints { .. })
        ));
    }

    #[test]
    fn password_without_constraints_is_a_plain_random_string() {
        let mut rng = rng();
        let charset = Alphabet::Alnum.charset(false);
        let p = password(&mut rng, &charset, 24, Classes::default()).unwrap();
        assert_eq!(p.len(), 24);
    }
}
