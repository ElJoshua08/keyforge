# Security

## Reporting a vulnerability

Open a [private security advisory](https://github.com/ElJoshua08/keyforge/security/advisories/new).
Please do not open a public issue for something exploitable.

## What this tool does and does not protect against

The full threat model is in the [README](README.md#how-it-protects-things). The
short version, because it is the thing people most often assume wrongly:

The vault is sealed with **Windows DPAPI under your login**. Another Windows user,
or the same file copied to another machine, cannot read it. **Any process running
as you can.** DPAPI unwraps on demand with no prompt, so malware in your session can
call `CryptUnprotectData` exactly as easily as keyforge does. That is the trade for
never typing a master password. If it stops being an acceptable one,
`vault::crypto::SecretBox` is a two-method trait and a passphrase-derived
implementation drops in without touching the rest of the code.

`keys export` writes secrets in the clear, on purpose, after asking. Anything you
do with that file is outside what the vault can protect.

## Verifying a download

Release binaries are **not code-signed**, so Windows SmartScreen will warn on a
direct download. Every release publishes `SHA256SUMS.txt`:

```powershell
(Get-FileHash .\keyforge-<version>-x86_64-pc-windows-msvc.zip -Algorithm SHA256).Hash.ToLower()
```

Compare it against the line for that filename. Installing through winget or Scoop
does this check for you — both refuse to install on a hash mismatch.

Binaries are built by the release workflow on a GitHub-hosted runner, from a tagged
commit, and nothing third-party touches the artifact between `cargo build` and the
upload.

## Supported versions

While the major version is 0, only the latest release gets fixes.
