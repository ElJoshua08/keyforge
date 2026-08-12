//! The single source of randomness for the whole crate.
//!
//! Every byte of secret material this crate produces originates here, from the
//! operating system CSPRNG (`BCryptGenRandom` on Windows) by way of `getrandom`.
//! There is no seeded PRNG anywhere in this crate: no output is reproducible, and
//! nothing is derived from a clock, a PID, or a hash.

use zeroize::Zeroizing;

/// Bytes drawn from the OS per refill. Amortizes the syscall across many draws
/// without keeping a large window of unused entropy sitting in memory.
const BUF_LEN: usize = 256;

#[derive(Debug, thiserror::Error)]
#[error("the operating system random number generator failed: {0}")]
pub struct RngError(#[from] getrandom::Error);

/// A buffered reader over the OS entropy source.
///
/// The buffer is zeroized on drop, so consumed entropy does not linger in freed
/// heap memory.
pub struct SecureRng {
    buf: Zeroizing<[u8; BUF_LEN]>,
    pos: usize,
}

impl SecureRng {
    pub fn new() -> Result<Self, RngError> {
        let mut rng = Self {
            buf: Zeroizing::new([0u8; BUF_LEN]),
            pos: BUF_LEN,
        };
        rng.refill()?;
        Ok(rng)
    }

    fn refill(&mut self) -> Result<(), RngError> {
        getrandom::fill(&mut self.buf[..])?;
        self.pos = 0;
        Ok(())
    }

    fn next_byte(&mut self) -> Result<u8, RngError> {
        if self.pos == BUF_LEN {
            self.refill()?;
        }
        let byte = self.buf[self.pos];
        self.pos += 1;
        Ok(byte)
    }

    fn next_u32(&mut self) -> Result<u32, RngError> {
        let mut bytes = [0u8; 4];
        for slot in &mut bytes {
            *slot = self.next_byte()?;
        }
        Ok(u32::from_le_bytes(bytes))
    }

    /// Fills `dest` directly from the OS, bypassing the buffer.
    ///
    /// Used for bulk material (key seeds, TOTP secrets) where buffering buys
    /// nothing and would only spread the bytes across two places in memory.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        getrandom::fill(dest)?;
        Ok(())
    }

    /// Returns a uniformly distributed value in `0..n`.
    ///
    /// Rejection sampling, deliberately. The obvious `byte % n` biases toward the
    /// start of the range whenever `n` is not a power of two — which is true of
    /// every alphabet worth using (62 alphanumerics, 90 ASCII, 7776 EFF words).
    /// With `n = 62`, the first 8 characters would each come up 25% more often
    /// than the rest. That is invisible in output you eyeball, so it is pinned
    /// down by a chi-square test in `tests/uniformity.rs` instead.
    ///
    /// Masking to the next power of two and redrawing on overflow keeps every
    /// value equally likely, at an expected cost of under two draws per value.
    ///
    /// # Panics
    /// If `n` is zero or exceeds `1 << 31`.
    pub fn uniform_below(&mut self, n: u32) -> Result<u32, RngError> {
        assert!(n > 0, "uniform_below requires a non-empty range");
        assert!(n <= 1 << 31, "uniform_below range too large: {n}");

        let mask = n.next_power_of_two() - 1;
        loop {
            let value = if mask <= u32::from(u8::MAX) {
                u32::from(self.next_byte()?) & mask
            } else {
                self.next_u32()? & mask
            };
            if value < n {
                return Ok(value);
            }
        }
    }

    /// Picks one element of `items` uniformly at random.
    ///
    /// # Panics
    /// If `items` is empty.
    pub fn choose<'a, T>(&mut self, items: &'a [T]) -> Result<&'a T, RngError> {
        assert!(!items.is_empty(), "choose requires a non-empty slice");
        let len = u32::try_from(items.len()).expect("slice length exceeds u32");
        let index = self.uniform_below(len)? as usize;
        Ok(&items[index])
    }
}

impl std::fmt::Debug for SecureRng {
    /// Redacted on purpose — the buffer holds unconsumed entropy.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureRng").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_below_stays_in_range() {
        let mut rng = SecureRng::new().unwrap();
        for n in [1u32, 2, 3, 5, 16, 62, 90, 7776] {
            for _ in 0..2_000 {
                assert!(rng.uniform_below(n).unwrap() < n);
            }
        }
    }

    #[test]
    fn uniform_below_one_is_always_zero() {
        let mut rng = SecureRng::new().unwrap();
        assert_eq!(rng.uniform_below(1).unwrap(), 0);
    }

    #[test]
    fn refill_is_transparent_across_the_buffer_boundary() {
        // Draw well past BUF_LEN to prove the refill path is exercised and does
        // not stall or repeat the previous buffer.
        let mut rng = SecureRng::new().unwrap();
        let drawn: Vec<u8> = (0..BUF_LEN * 4).map(|_| rng.next_byte().unwrap()).collect();
        let first = &drawn[..BUF_LEN];
        let second = &drawn[BUF_LEN..BUF_LEN * 2];
        assert_ne!(first, second, "buffer repeated instead of refilling");
    }

    #[test]
    fn separate_instances_do_not_agree() {
        // A seeded or otherwise deterministic RNG would fail this.
        let mut a = SecureRng::new().unwrap();
        let mut b = SecureRng::new().unwrap();
        let left: Vec<u8> = (0..64).map(|_| a.next_byte().unwrap()).collect();
        let right: Vec<u8> = (0..64).map(|_| b.next_byte().unwrap()).collect();
        assert_ne!(left, right);
    }

    #[test]
    fn fill_bytes_writes_the_whole_buffer() {
        let mut rng = SecureRng::new().unwrap();
        let mut buf = [0u8; 128];
        rng.fill_bytes(&mut buf).unwrap();
        assert!(buf.iter().any(|&b| b != 0), "buffer left untouched");
    }

    #[test]
    fn choose_returns_a_member() {
        let mut rng = SecureRng::new().unwrap();
        let items = ['a', 'b', 'c', 'd', 'e'];
        for _ in 0..500 {
            assert!(items.contains(rng.choose(&items).unwrap()));
        }
    }
}
