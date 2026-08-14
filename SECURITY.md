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
do with that file is outside what the vault can protect. Since 0.2.0 an export
also contains any **retained previous values** — the warning says how many.

## Rolling keeps one generation

`keys roll` retains the value it replaced, so there is a second live-ish secret
at rest until you roll again or run `keys prev <name> --forget`. That is a
deliberate trade: the alternative is a rotation window during which the only copy
of the still-valid credential has already been destroyed.

The retained value gets the same handling as the current one. It is sealed by the
same DPAPI blob, wiped from memory on drop, never indexed by search, never
included in `keys ls --json`, and never shown by the reveal key — reading it is a
separate, deliberate action.

## Verifying a download

Release binaries are **not code-signed**. This is more visible from 0.2.0
onwards, not less: an *installer* triggers SmartScreen's reputation check more
prominently than an archive does, so expect the blue *"Windows protected your
PC"* box on first run.

The reason there is no certificate is not cost. Signing from CI means a signing
key a compromised runner could use to sign anything, and for a tool whose job is
holding secrets, a reproducible public build plus a published hash is the more
auditable trade.

Every release publishes `SHA256SUMS.txt`:

```powershell
(Get-FileHash .\keyforge-<version>-setup.exe -Algorithm SHA256).Hash.ToLower()
```

Compare it against the line for that filename. Installing through winget or Scoop
does this check for you — both refuse to install on a hash mismatch.

Binaries are built by the release workflow on a GitHub-hosted runner, from a tagged
commit, and nothing third-party touches the artifact between `cargo build` and the
upload.

## What the installer does

It runs as you, without elevation, and touches five things — all inside your user
profile:

| | |
|---|---|
| `%LOCALAPPDATA%\Programs\keyforge` | the binaries, licence, and readme |
| `HKCU\...\Uninstall\{ABC0E6B6-...}_is1` | the Add/Remove Programs entry |
| `HKCU\Environment\Path` | one appended entry, only if you tick the box |
| Start Menu | one shortcut, carrying the app identity notifications need |
| Desktop | one shortcut, off by default |

It installs no service, starts nothing at boot, and makes no network call. The
Inno Setup script that produces it is in the repository at
[`packaging/inno/keyforge.iss`](packaging/inno/keyforge.iss) and is compiled by
the same public workflow that builds the binaries.

`keys notifier enable` additionally registers a per-user scheduled task named
`keyforge\notifier`, running daily as you with no elevation. `keys notifier
disable` removes it, and so does uninstalling.

**Uninstalling never destroys the vault without an explicit yes.** The
uninstaller offers to delete `%APPDATA%\keyforge` with *No* preselected, so
Enter, Space and Escape all keep it. A silent or automated uninstall — which is
how winget does it — never asks and therefore never deletes. A vault relocated
with `KEYFORGE_VAULT` is never touched at all.

## Supported versions

While the major version is 0, only the latest release gets fixes.
