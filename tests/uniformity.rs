//! Statistical tests for the random generator.
//!
//! Modulo bias is the classic way a "random" password generator is quietly
//! broken: `byte % 62` makes the first eight characters of the alphabet 25% more
//! likely than the rest, and the output still looks perfectly random to a human.
//! These tests measure the distribution instead of eyeballing it.

use keyforge::keygen::{alphabet::Alphabet, rng::SecureRng, strings::random_string};

/// Samples per test. Large enough to make real bias overwhelming, small enough
/// to stay well under a second.
const SAMPLES: usize = 200_000;

/// Rejects when the chi-square statistic sits more than six standard deviations
/// above its mean.
///
/// A chi-square variable with `df` degrees of freedom has mean `df` and variance
/// `2 * df`. Six sigma puts the false-failure rate far below anything that would
/// make this test flaky, while genuine modulo bias lands hundreds of sigma out —
/// there is no meaningful gap between "clean" and "broken" to worry about.
fn assert_uniform(counts: &[usize], label: &str) {
    let categories = counts.len();
    assert!(categories > 1, "need at least two categories");

    let total: usize = counts.iter().sum();
    let expected = total as f64 / categories as f64;
    assert!(
        expected >= 5.0,
        "chi-square needs an expected count of at least 5 per category, got {expected:.2}"
    );

    let chi_square: f64 = counts
        .iter()
        .map(|&observed| {
            let diff = observed as f64 - expected;
            diff * diff / expected
        })
        .sum();

    let df = (categories - 1) as f64;
    let threshold = df + 6.0 * (2.0 * df).sqrt();

    assert!(
        chi_square < threshold,
        "{label}: distribution is not uniform \
         (chi-square {chi_square:.1} over {categories} categories, \
         expected below {threshold:.1})"
    );
}

#[test]
fn uniform_below_is_unbiased_across_awkward_ranges() {
    let mut rng = SecureRng::new().unwrap();

    // Deliberately non-power-of-two, including the sizes real alphabets use.
    for n in [3u32, 5, 7, 10, 26, 62, 90, 100] {
        let mut counts = vec![0usize; n as usize];
        for _ in 0..SAMPLES {
            counts[rng.uniform_below(n).unwrap() as usize] += 1;
        }
        assert_uniform(&counts, &format!("uniform_below({n})"));
    }
}

#[test]
fn generated_strings_use_every_character_equally() {
    let mut rng = SecureRng::new().unwrap();

    for alphabet in [
        Alphabet::Hex,
        Alphabet::Base32,
        Alphabet::Base64Url,
        Alphabet::Alnum,
        Alphabet::Ascii,
    ] {
        let charset = alphabet.charset(false);

        // Byte value -> index, so counting is O(1) per character.
        let mut index_of = [usize::MAX; 256];
        for (i, &byte) in charset.iter().enumerate() {
            index_of[usize::from(byte)] = i;
        }

        let mut counts = vec![0usize; charset.len()];
        let chunk = 4096;
        let mut drawn = 0usize;
        while drawn < SAMPLES {
            let sample = random_string(&mut rng, &charset, chunk).unwrap();
            for byte in sample.bytes() {
                let index = index_of[usize::from(byte)];
                assert_ne!(
                    index,
                    usize::MAX,
                    "generated character outside the {} alphabet",
                    alphabet.name()
                );
                counts[index] += 1;
            }
            drawn += chunk;
        }

        assert_uniform(&counts, &format!("{} strings", alphabet.name()));
    }
}

#[test]
fn passphrase_words_are_drawn_uniformly() {
    use keyforge::keygen::passphrase::{PassphraseSpec, generate, wordlist, wordlist_len};
    use std::collections::HashMap;

    let mut rng = SecureRng::new().unwrap();
    let index_of: HashMap<&str, usize> = wordlist()
        .iter()
        .enumerate()
        .map(|(i, (_, word))| (*word, i))
        .collect();

    let mut counts = vec![0usize; wordlist_len()];

    // 7776 categories, so this needs proportionally more samples than the
    // alphabet tests to keep the expected count per category above 5.
    let spec = PassphraseSpec {
        words: 64,
        separator: " ".into(),
        capitalize: false,
        append_digit: false,
    };

    let mut drawn = 0usize;
    let target = wordlist_len() * 20;
    while drawn < target {
        let phrase = generate(&mut rng, &spec).unwrap();
        for word in phrase.split(' ') {
            let index = index_of[word];
            counts[index] += 1;
            drawn += 1;
        }
    }

    assert_uniform(&counts, "eff wordlist");
}

/// A control: this is what the tests above are designed to catch.
///
/// If `assert_uniform` ever stops failing here, it has stopped being able to
/// detect bias anywhere else either.
#[test]
fn the_test_detects_modulo_bias() {
    let mut rng = SecureRng::new().unwrap();
    let mut counts = vec![0usize; 62];

    let mut bytes = vec![0u8; SAMPLES];
    rng.fill_bytes(&mut bytes).unwrap();
    for byte in bytes {
        // The broken implementation: 256 is not a multiple of 62, so indices
        // 0..8 come up 5 times per 256 values while the rest come up 4.
        counts[usize::from(byte) % 62] += 1;
    }

    let result = std::panic::catch_unwind(|| assert_uniform(&counts, "deliberately biased"));
    assert!(
        result.is_err(),
        "the uniformity check failed to detect textbook modulo bias"
    );
}
