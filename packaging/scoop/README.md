# Scoop packaging

`keyforge.json` is the bucket manifest. Scoop buckets are just git repos with no
review queue, which makes this the same-day install path while a winget PR sits in
moderation.

The manifest is kept here rather than in a bucket repo because its `hash` must
match a release asset, and **a bucket manifest pointing at a release that does not
exist yet is a broken bucket** — worse than no bucket at all. The zeros in `hash`
are a deliberate placeholder.

## Scoop gets the zip; winget gets the installer

As of 0.2.0 the release also ships `keyforge-<version>-setup.exe`, and that is
what winget installs. Scoop stays on the portable zip on purpose: its whole model
is unpack-into-a-versioned-folder-and-shim, and an installer that writes to
Program Files, edits PATH, and registers itself in Add/Remove Programs fights
every part of that — `scoop uninstall` would leave the install behind.

Two consequences worth knowing:

- The zip contains `keys-notify.exe` alongside `keys.exe`, but only `keys.exe` is
  shimmed. The notifier is an internal helper that `keys` locates next to itself;
  it is not something to run by hand.
- **No `shortcuts` block.** Scoop can create a Start Menu shortcut but cannot
  write `System.AppUserModel.ID` into it, and without that property Windows
  refuses to show a notification from an unpackaged program. A shortcut that
  exists and does not work is worse than none, because there is then nothing to
  diagnose. `keys notifier enable` writes a correct one itself, which is what the
  manifest's notes point at.

Uninstalling with Scoop leaves `%APPDATA%\keyforge` alone, which matches what the
installer does — both paths keep your vault unless you remove it yourself.

## Creating the bucket, once, after v0.2.0 ships

```powershell
gh repo create ElJoshua08/scoop-bucket --public --description "Scoop bucket for keyforge"
git clone https://github.com/ElJoshua08/scoop-bucket
mkdir scoop-bucket\bucket
copy packaging\scoop\keyforge.json scoop-bucket\bucket\
```

Fill in the real hash from the release's `SHA256SUMS.txt` (the line for the `.zip`),
commit, push. Then:

```powershell
scoop bucket add joshua https://github.com/ElJoshua08/scoop-bucket
scoop install keyforge
```

## Keeping it current

`checkver` watches GitHub releases and `autoupdate` reads the new hash straight out
of `SHA256SUMS.txt`, which is why the release workflow publishes that file in
`sha256sum` format — LF-terminated and without a BOM, since `autoupdate` matches
it with a regex that a BOM on the first line would break. The `hash.regex` is
written out rather than left to Scoop's default pattern list, because that file
now carries a line for the setup.exe too and the match should be unambiguous.

Adding the standard [excavator
workflow](https://github.com/ScoopInstaller/BucketTemplate) to the bucket repo makes
version bumps automatic — no cross-repo push token needed, since the bucket updates
itself.

To bump by hand instead:

```powershell
.\bin\checkver.ps1 keyforge -Update
```
