//! Performance benchmarks.
//!
//! The three numbers that decide whether keyforge feels instant:
//!
//! - **search** runs on every keystroke in the TUI, so it has to finish inside a
//!   frame. Budget: well under a millisecond at 10k entries.
//! - **load** is the cold-start cost — DPAPI unseal plus JSON parse — and gates
//!   how long `keys get` takes before it can print anything.
//! - **generate** is the actual work the tool exists to do.
//!
//! Run with `cargo bench`.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use keyforge::keygen::{Alphabet, GenSpec, SecureRng, generate};
use keyforge::search::SearchIndex;
use keyforge::vault::{Entry, Vault, VaultStore};

/// Roughly a hundred times more keys than anyone will actually store, which is
/// the point: the numbers should still be boring at this size.
const ENTRY_COUNT: usize = 10_000;

fn build_vault(count: usize) -> Vault {
    let mut rng = SecureRng::new().unwrap();
    let mut vault = Vault::new();

    // Names shaped like real ones, so fuzzy matching does comparable work.
    let services = [
        "stripe",
        "supabase",
        "github",
        "aws",
        "cloudflare",
        "sentry",
        "vercel",
        "postgres",
    ];
    let environments = ["prod", "staging", "dev", "test"];

    for i in 0..count {
        let spec = GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        };
        let generated = generate(&mut rng, &spec).unwrap();
        let name = format!(
            "{}-{}-{i}",
            services[i % services.len()],
            environments[i % environments.len()]
        );
        let mut entry = Entry::from_generated(&mut rng, name, &generated).unwrap();
        entry.tags = vec!["api".to_string(), services[i % services.len()].to_string()];
        vault.add(entry).unwrap();
    }
    vault
}

fn bench_search(c: &mut Criterion) {
    let vault = build_vault(ENTRY_COUNT);
    let mut index = SearchIndex::build(&vault.entries);

    // The size an actual vault reaches, for the number that describes real use.
    let small = build_vault(100);
    let mut small_index = SearchIndex::build(&small.entries);

    let mut group = c.benchmark_group("search");
    group.bench_function("full word, 100 entries", |b| {
        b.iter(|| black_box(small_index.search(black_box("stripe"))))
    });
    // The realistic worst case is an early keystroke: one character matches
    // nearly everything, so almost every candidate has to be scored *and*
    // sorted.
    group.bench_function("one character, 10k entries", |b| {
        b.iter(|| black_box(index.search(black_box("s"))))
    });
    group.bench_function("full word, 10k entries", |b| {
        b.iter(|| black_box(index.search(black_box("stripe"))))
    });
    group.bench_function("no matches, 10k entries", |b| {
        b.iter(|| black_box(index.search(black_box("zzzqqqxx"))))
    });
    group.finish();
}

fn bench_index_build(c: &mut Criterion) {
    let vault = build_vault(ENTRY_COUNT);
    c.bench_function("index build, 10k entries", |b| {
        b.iter(|| black_box(SearchIndex::build(black_box(&vault.entries))))
    });
}

fn bench_vault_io(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let mut group = c.benchmark_group("vault");
    group.sample_size(20);

    // Both the realistic size and the stress size: cold start is what you feel
    // on every `keys get`, and it is dominated by whichever of DPAPI, file I/O,
    // or JSON parsing turns out to be slowest.
    for count in [100usize, ENTRY_COUNT] {
        let store = VaultStore::at(dir.path().join(format!("vault-{count}.bin")));
        let vault = build_vault(count);
        store.save(&vault).unwrap();

        group.bench_function(format!("load {count} entries"), |b| {
            b.iter(|| black_box(store.load().unwrap()))
        });
        group.bench_function(format!("save {count} entries"), |b| {
            b.iter(|| store.save(black_box(&vault)).unwrap())
        });
    }
    group.finish();
}

/// Splits the cold-start cost into its parts, so a slow load points at a cause
/// rather than a mystery.
fn bench_load_breakdown(c: &mut Criterion) {
    use keyforge::vault::{DpapiBox, SecretBox};

    let vault = build_vault(ENTRY_COUNT);
    let json = serde_json::to_vec(&vault).unwrap();
    let sealed = DpapiBox.seal(&json).unwrap();

    let mut group = c.benchmark_group("load breakdown");
    group.sample_size(20);
    group.bench_function(format!("dpapi open ({} KiB)", sealed.len() / 1024), |b| {
        b.iter(|| black_box(DpapiBox.open(black_box(&sealed)).unwrap()))
    });
    group.bench_function(format!("json parse ({} KiB)", json.len() / 1024), |b| {
        b.iter(|| {
            let vault: Vault = serde_json::from_slice(black_box(&json)).unwrap();
            black_box(vault)
        })
    });
    group.finish();
}

fn bench_generate(c: &mut Criterion) {
    let mut rng = SecureRng::new().unwrap();

    let mut group = c.benchmark_group("generate");
    group.bench_function("32 chars base64url", |b| {
        let spec = GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        };
        b.iter(|| black_box(generate(&mut rng, black_box(&spec)).unwrap()))
    });
    group.bench_function("32 chars alnum (rejection sampling)", |b| {
        // 62 is not a power of two, so this is the path that actually redraws.
        let spec = GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Alnum,
            exclude_ambiguous: false,
            prefix: None,
        };
        b.iter(|| black_box(generate(&mut rng, black_box(&spec)).unwrap()))
    });
    group.bench_function("6-word passphrase", |b| {
        let spec = GenSpec::Passphrase(Default::default());
        b.iter(|| black_box(generate(&mut rng, black_box(&spec)).unwrap()))
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_search,
    bench_index_build,
    bench_vault_io,
    bench_load_breakdown,
    bench_generate
);
criterion_main!(benches);
