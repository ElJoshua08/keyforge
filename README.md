# keyforge

[![ci](https://github.com/ElJoshua08/keyforge/actions/workflows/ci.yml/badge.svg)](https://github.com/ElJoshua08/keyforge/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A local secret generator and manager for Windows. Generates cryptographically
strong secrets, keeps them in a DPAPI-sealed vault, and finds them again with
fuzzy search. One binary, no runtime, no network.

```
keys                    # interactive interface
keys new random --len 32 --name stripe-prod --copy
keys get stripe-prod --show
keys search stripe
```

## Install

```powershell
winget install ElJoshua08.KeyForge
```

or, with Scoop:

```powershell
scoop bucket add joshua https://github.com/ElJoshua08/scoop-bucket
scoop install keyforge
```

Either way you get one exe on your PATH and nothing else — no service, no
scheduled task, nothing written outside your user profile. `winget uninstall
ElJoshua08.KeyForge` takes it back out.

Binaries are **unsigned**, so a direct download from the releases page will make
SmartScreen ask. Every release ships a `SHA256SUMS.txt`; check against it:

```powershell
(Get-FileHash .\keyforge-0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash
```

### From source

Released binaries are built for `x86_64-pc-windows-msvc`. If you have the Visual
Studio C++ build tools and the Windows SDK, that is the whole story:

```powershell
cargo build --release      # -> target\release\keys.exe
```

Without them, build for the GNU target instead — but `getrandom` and the `windows`
crate use raw-dylib imports, and rustup's bundled `dlltool` ships without a
companion `as`, so you need real mingw-w64 binutils on PATH as well:

```powershell
winget install Rustlang.Rustup
winget install BrechtSanders.WinLibs.POSIX.UCRT
rustup default stable-x86_64-pc-windows-gnu
cargo build --release
```

## Key types

| Command | Produces |
|---|---|
| `keys new random` | Random string over hex, base32, base64url, alnum, letters, digits, or full ASCII. `--prefix sk_live_`, `--no-ambiguous` |
| `keys new password` | Password with optional `--strict` mixing of upper, lower, digit, and symbol |
| `keys new passphrase` | EFF large-wordlist diceware, ~12.9 bits per word |
| `keys new id` | UUIDv4, UUIDv7, ULID, nanoid, or a base32 TOTP seed |
| `keys new keypair` | ed25519, RSA 2048/3072/4096 (OpenSSH format), or an age identity |

Every generator reports the entropy it produced, so `--len` is an informed
choice rather than a guess.

## Managing keys

```
keys ls [--tag api] [--kind random] [--json]   # never prints secrets
keys search <query>                            # fuzzy, over names/tags/kinds
keys get <query> [--show|--copy] [--field public]
keys rm <query>
keys export --out backup.json                  # plaintext; asks first
keys import backup.json [--overwrite]
keys where                                     # vault location and protection
```

Output adapts to its destination. In a terminal you get a labelled block; in a
pipe you get the bare secret, so `keys new random --len 32 > .env` works.

`--vault <path>` or the `KEYFORGE_VAULT` environment variable relocates the
vault.

### Interactive

`keys` with no arguments opens the full-screen interface: `/` to search, `n` to
create, `enter` to copy, `r` to reveal, `d` to delete, `?` for the full key list.
Secrets stay masked until revealed, re-mask after 15 seconds, and a copied secret
is cleared from the clipboard after 30 seconds (only if it has not been replaced
in the meantime).

## How it protects things

Randomness comes from the OS CSPRNG via `getrandom`, and only from there — no
seeded PRNG appears anywhere in the crate. Values are drawn by **rejection
sampling**, never `byte % n`, which would make the first eight characters of a
62-symbol alphabet 25% more likely than the rest. `tests/uniformity.rs` holds
chi-square tests over the generators and a control test that deliberately
introduces modulo bias to prove the check can detect it.

Secrets live in `zeroize` buffers that wipe on drop, and `Debug` is implemented
by hand to redact them so a stray `{:?}` cannot leak one into a log.

At rest, the vault is sealed with **Windows DPAPI** under your login:

- Another Windows user, or the same file on another machine, cannot read it.
- **Any process running as you can.** DPAPI unwraps on demand with no prompt, so
  malware in your session can call `CryptUnprotectData` as easily as keyforge
  does. That is the trade for never typing a master password.

If that trade stops being acceptable, `vault::crypto::SecretBox` is a two-method
trait; a passphrase-derived implementation drops in without touching anything
else.

Saves are atomic: a temp file is flushed, the current vault is renamed to
`vault.bak`, then the temp file is renamed into place. An interruption can cost
the newest save, never the vault.

Search only ever sees names, tags, and kinds — secret material is not indexed,
scored, or compared against a query, and there is a test asserting it.

## Performance

Measured on this machine with `cargo bench`, release profile:

| | 100 entries | 10,000 entries |
|---|---|---|
| search, per keystroke | 19 µs | 0.5–2.1 ms |
| vault load (cold start) | 1.1 ms | 227 ms |
| vault save | 4.4 ms | 225 ms |

Generation is ~0.8 µs for a 32-character secret. Release binary is about 2 MB
and starts in roughly 20 ms.

The 10k-entry load is dominated by DPAPI, not by parsing: sealing 3 MB costs
206 ms of that 227 ms, while JSON accounts for 17 ms. Changing serialization
format would not help. Sealing a 32-byte data key with DPAPI and encrypting the
payload with ChaCha20-Poly1305 would cut it to roughly 20 ms — worth doing only
if a vault ever grows to thousands of entries.

## Development

```powershell
cargo test                                 # 130 tests, ~1s
cargo test --release -- --ignored          # RSA keygen; also touches the clipboard
cargo clippy --all-targets -- -D warnings
cargo bench
```

Layout: `keygen/` generates (and is the part worth being paranoid about),
`vault/` stores, `search.rs` ranks, `cli.rs` and `tui/` are the two front ends
over the same core. The module is `keygen` rather than `gen` because `gen` is a
reserved keyword in edition 2024.

CI runs the same checks on `windows-latest` against the MSVC toolchain, which is
the one releases are built with — so the shipping build is exercised on every push
rather than first thing on a release day.

Packaging lives in `packaging/`, and cutting a version is documented in
[RELEASING.md](RELEASING.md).

## License

MIT. See [LICENSE](LICENSE).
