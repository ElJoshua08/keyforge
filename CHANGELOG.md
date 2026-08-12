# Changelog

Notable changes per release. The section for a version becomes that version's
GitHub release notes, so write it for someone deciding whether to upgrade.

This project follows [semantic versioning](https://semver.org/). While the major
version is 0, breaking changes may land in a minor bump.

## [Unreleased]

## [0.1.0]

First release.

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

### Store and find

- Vault sealed with Windows DPAPI under your login, at
  `%APPDATA%\keyforge\vault.bin`. Relocatable with `--vault` or `KEYFORGE_VAULT`.
- Atomic saves with backup rotation: an interruption can cost the newest save,
  never the vault.
- Fuzzy search over names, tags, and kinds. Secret material is never indexed.
- Secrets held in buffers that zero on drop, with `Debug` implemented by hand to
  redact them.

### Interfaces

- Full-screen interactive interface (`keys` with no arguments): search, generate,
  reveal, copy, delete. Secrets stay masked until revealed and re-mask after 15
  seconds; copied secrets clear from the clipboard after 30 seconds.
- CLI subcommands for everything: `new`, `get`, `ls`, `search`, `rm`, `export`,
  `import`, `where`. Output adapts to its destination — a labelled block in a
  terminal, the bare secret in a pipe.

[Unreleased]: https://github.com/ElJoshua08/keyforge/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ElJoshua08/keyforge/releases/tag/v0.1.0
