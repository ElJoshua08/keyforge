# Changelog

Notable changes per release. The section for a version becomes that version's
GitHub release notes, so write it for someone deciding whether to upgrade.

This project follows [semantic versioning](https://semver.org/). While the major
version is 0, breaking changes may land in a minor bump.

## [Unreleased]

### Changed

- `keys where` now reports which binary is answering, and its version. `keys` can
  be installed more than once — an installer copy, a Scoop shim and a
  `cargo install` build can all sit on PATH together, and whichever comes first
  silently wins. That presents as `keys --version` reporting a version you are
  certain you upgraded past, with nothing to point at.

### Fixed

- `cargo run` worked again. Adding the `keys-notify` binary in 0.2.0 made it
  ambiguous; `default-run` picks the one people actually mean.

## [0.2.0]

First release. (0.1.0 was prepared but never tagged; its contents are folded in
below.)

### Generate

- Random strings over hex, base32, base64url, alnum, letters, digits, or printable
  ASCII, with an optional literal prefix and an option to drop ambiguous glyphs.
- Passwords, optionally required to mix lowercase, uppercase, digits, and symbols.
- Diceware passphrases from the EFF large wordlist, about 12.9 bits per word.
- Structured identifiers: UUIDv4, UUIDv7, ULID, nanoid, and base32 TOTP seeds.
- Keypairs: ed25519 and RSA 2048/3072/4096 in OpenSSH format, and age identities.
- Every generator reports the entropy it produced and a strength rating.

All randomness comes from the OS CSPRNG and is drawn by rejection sampling, never
`byte % n`. The test suite includes chi-square tests over the generators plus a
control test that deliberately introduces modulo bias to prove the check detects
it.

### Store keys from somewhere else

- `keys add <name>` stores a credential something else issued — an API key from a
  provider's dashboard, a token you were sent, a keypair you were given. The value
  is read from a prompt that echoes nothing, or from stdin with `--stdin` for
  multi-line values such as a PEM.
- There is deliberately no flag that takes the value. A secret passed as a
  command-line argument lands in your shell history and in the process list, and
  cannot be taken back out of either.
- keyforge cannot measure the strength of something it did not generate, and says
  so: a pasted key reads `~128 bits (estimated upper bound)` rather than borrowing
  the vocabulary used for generated output.

### Roll any key, keeping its identity

- `keys roll <name>` replaces a value while the id, name, creation date, tags, and
  notes stay put. A generated key is reproduced from the recipe now stored
  alongside it, so a key created with `--prefix sk_live_` comes back with it.
- The outgoing value is retained — exactly one generation — so you can roll before
  you have finished updating everything that used the old value, instead of after.
  `keys prev <name>` reads it; `--forget` drops it.
- `keys rotate <name> --every 90` flags a key as overdue once it has gone that long
  without changing. Counted from the last roll, not the last edit, so renaming a
  key does not reset its clock. `keys ls --due` lists what is overdue.
- `keys notifier enable` registers a daily check that raises a Windows toast when
  something falls due. It runs as you, needs no elevation, and names the keys that
  are due without ever showing one.

### Store and find

- Vault sealed with Windows DPAPI under your login, at
  `%APPDATA%\keyforge\vault.bin`. Relocatable with `--vault` or `KEYFORGE_VAULT`.
- Atomic saves with backup rotation: an interruption can cost the newest save,
  never the vault.
- Fuzzy search over names, tags, and kinds. Neither current nor retired secret
  material is ever indexed.
- Secrets held in buffers that zero on drop, with `Debug` implemented by hand to
  redact them.

### Interfaces

- Full-screen interactive interface (`keys` with no arguments): search, generate,
  store an existing key, roll, read the previous value, set a reminder, reveal,
  copy, delete. Secrets stay masked until revealed and re-mask after 15 seconds;
  copied secrets clear from the clipboard after 30 seconds. Revealing a current
  secret never reveals the retired one.
- CLI subcommands for everything: `new`, `add`, `roll`, `prev`, `rotate`, `get`,
  `ls`, `search`, `rm`, `export`, `import`, `notifier`, `where`. Output adapts to
  its destination — a labelled block in a terminal, the bare secret in a pipe.

### Installing

- A real installer, `keyforge-<version>-setup.exe`, is what `winget install`
  fetches. It installs to your user profile, needs no administrator rights, and
  offers to put `keys` on your PATH.
- Scoop continues to install the portable zip.
- **Uninstalling keeps your vault.** The uninstaller asks and defaults to No; a
  silent or automated uninstall never asks and never deletes.
- Nothing is code-signed, so Windows SmartScreen will warn on first run. Every
  release ships `SHA256SUMS.txt` to check against; see the README for why a
  published hash is preferred to a signing key reachable from CI.

[Unreleased]: https://github.com/ElJoshua08/keyforge/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/ElJoshua08/keyforge/releases/tag/v0.2.0
