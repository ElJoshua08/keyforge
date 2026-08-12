# Releasing

Cutting a version is one push. Everything below the tag happens in CI.

```powershell
git tag v0.1.0
git push origin v0.1.0
```

## Before the tag

1. **Bump `version` in `Cargo.toml`.** The release workflow refuses to build if the
   tag and the manifest disagree — a mismatch would ship a binary whose
   `keys --version` contradicts the package version, which then propagates into
   both the winget and Scoop manifests, since both key off it.
2. **Move the `CHANGELOG.md` entries** from `[Unreleased]` into a new
   `## [x.y.z]` section, and add the compare/tag links at the bottom. That section
   becomes the release notes verbatim.
3. **Commit and let CI go green.** CI builds and smoke-tests the MSVC release
   binary on every push, so a red CI is a release that would have failed anyway.
4. **Run the interactive interface in a real terminal.** Its state machine has unit
   tests, but nothing in CI ever watches it draw. Search, reveal, copy, delete,
   resize the window, Ctrl-C mid-render.

## What the tag triggers

`.github/workflows/release.yml`:

1. Checks the tag against `Cargo.toml`.
2. Builds `--release --locked --target x86_64-pc-windows-msvc`.
3. Checks the binary reports the tagged version.
4. Packages `keyforge-<version>-x86_64-pc-windows-msvc.zip` (containing `keys.exe`,
   `LICENSE`, `README.md`), the bare `keys.exe`, and `SHA256SUMS.txt`.
5. Publishes the GitHub release with notes from the changelog.

Then `.github/workflows/winget.yml` fires on the published release and opens a
pull request against winget-pkgs — **once the one-time setup in
[packaging/winget/README.md](packaging/winget/README.md) is done.** Until then it
fails on the missing `WINGET_TOKEN` secret, which is loud but harmless: the release
itself has already succeeded.

If something goes wrong after the tag is pushed, fix it, delete the tag locally and
remotely, and re-tag. Nothing is published until step 5.

## After the release

- **First release only:** submit the winget manifest by hand and create the Scoop
  bucket. Both are one-time and both are documented where they live —
  [packaging/winget/README.md](packaging/winget/README.md) and
  [packaging/scoop/README.md](packaging/scoop/README.md). Neither can be automated
  away, because winget-pkgs requires a package to exist before the action can update
  it, and a Scoop bucket cannot reference assets that do not exist yet.
- **Every release:** update `PackageVersion`, `InstallerUrl`, and `ReleaseNotesUrl`
  in `packaging/winget/*.yaml` so the in-repo reference copy does not drift from
  what Komac actually published.
- Verify the end result the way a user would:

  ```powershell
  winget install ElJoshua08.KeyForge
  keys --version        # in a NEW shell — PATH changes do not reach an open one
  ```

## Testing a manifest without publishing

```powershell
winget validate --manifest packaging\winget
```

And, against a real released asset, an actual install from the local manifest
(needs `winget settings` with `LocalManifestFiles` enabled, and an elevated shell):

```powershell
winget install --manifest packaging\winget
```
