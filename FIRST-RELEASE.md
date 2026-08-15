# Shipping v0.2.0 — the first release

A one-time runbook. Later releases are much shorter and live in
[RELEASING.md](RELEASING.md); this file exists because the *first* release of a
package has steps that can never happen again — winget will not accept an
automated update to a package that does not exist yet, and a Scoop bucket cannot
reference assets that have not been published.

Work top to bottom. Every step says what you should see, so you know whether to
carry on. **Delete this file once v0.2.0 is out.**

---

## Status

| Phase | | |
|---|---|---|
| 1 | Local checks | **done** — 210 tests, installer built and verified against a real install |
| 2.1 | Fork `winget-pkgs` | **done** — `ElJoshua08/winget-pkgs` |
| 2.2 | Create the token | **you** — browser only, `gh` cannot mint classic tokens |
| 2.3 | Create the Scoop bucket repo | **done** |
| 3 | Merge and tag | **done** — PR #1 merged, `v0.2.0` tagged |
| 4 | Check the release | **done** — four assets, setup.exe hash verified |
| 5 | Submit to winget | **you** — the branch is staged; one click opens the PR |
| 6 | Publish the Scoop bucket | **done** — live, hash verified against the published zip |
| 7 | Turn on the automation | **you** — after the winget PR merges |

So: **open the winget PR, create the token, then flip the variable.** Everything
else is finished.

The manifests for 0.2.0 are already committed to
[`ElJoshua08/winget-pkgs@ElJoshua08.KeyForge-0.2.0`](https://github.com/ElJoshua08/winget-pkgs/tree/ElJoshua08.KeyForge-0.2.0/manifests/e/ElJoshua08/KeyForge/0.2.0),
validated, with the real installer hash. Opening the pull request is a click:

**<https://github.com/microsoft/winget-pkgs/compare/master...ElJoshua08:winget-pkgs:ElJoshua08.KeyForge-0.2.0?expand=1>**

The token (2.2) is *not* needed for that — it is only needed by the GitHub Action
that submits *later* versions automatically.

---

Estimated time for what remains: about 15 minutes, then a few days waiting on a
winget moderator.

---

## Before you start

You need `gh` (installed, logged in as `ElJoshua08`), a working Rust toolchain,
and Inno Setup:

```powershell
cd C:\Users\Joshua\code\keyforge

gh auth status                                  # should say: Logged in ... ElJoshua08
rustup show active-toolchain
Test-Path "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
```

If Inno Setup is missing:

```powershell
winget install JRSoftware.InnoSetup
```

And install Komac now, so the first time you use it is not also the first time
you meet it:

```powershell
winget install RussellBanks.Komac
```

### About the MSVC target

Releases are built for `x86_64-pc-windows-msvc`, and **you cannot build that
locally on this machine.** `rustup target add` is not enough — the MSVC target
needs `link.exe`, which comes from Visual Studio Build Tools with the C++
workload, and this machine has the GNU toolchain instead (the README explains
why).

That is fine and changes nothing about the release: CI builds the MSVC binary,
which is the whole reason the release workflow exists. Locally you build with the
default toolchain and point the installer at it with `KEYFORGE_BUILD`, which is
what Phase 1.3 does.

The local installer is for *testing the installer* — PATH handling, the
ProductCode, the shortcut, uninstall behaviour. None of that depends on which
toolchain compiled the exe inside it. **Do not distribute a locally built
installer**; the published one comes from CI.

If you would rather be able to reproduce a release build locally, this is the
(large, optional, ~2–7 GB) way:

```powershell
winget install Microsoft.VisualStudio.2022.BuildTools --override `
  "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
rustup target add x86_64-pc-windows-msvc
```

---

## Phase 1 — check it locally

### 1.1 The test suite

```powershell
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

**Expect:** no output from the first two, `210 passed` from the third.

### 1.2 The interactive interface

Nothing in CI ever watches it draw. Run it in a real terminal for a minute:

```powershell
$env:KEYFORGE_VAULT = "$env:TEMP\kf-trial.bin"
cargo run --release
```

Try: `n` to generate one, `a` to add a pasted one, `R` to roll, `p` to read the
previous value, `t` to set a reminder, `/` to search, `?` for the key list.
Resize the window while it is open. Press `q`.

```powershell
Remove-Item "$env:TEMP\kf-trial.bin","$env:TEMP\kf-trial.bak" -ErrorAction SilentlyContinue
Remove-Item Env:\KEYFORGE_VAULT
```

### 1.3 The installer — the step everything downstream depends on

The winget manifest hardcodes a `ProductCode` that only a real install can
confirm. Build it — with the default toolchain, pointing the installer at that
output:

```powershell
cargo build --release

$env:KEYFORGE_VERSION = '0.2.0'
$env:KEYFORGE_BUILD   = "$PWD\target\release"
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" packaging\inno\keyforge.iss
```

**Expect:** `dist\keyforge-0.2.0-setup.exe`.

(If you did install the MSVC build tools, drop `KEYFORGE_BUILD` and use
`cargo build --release --target x86_64-pc-windows-msvc` instead — the script
defaults to that path.)

Now install it. Run it normally the first time — you want to see the wizard the
way a user will, and confirm the licence page renders as wrapped text rather than
one long line:

```powershell
.\dist\keyforge-0.2.0-setup.exe
```

Tick **Add keys to my PATH**. Then check all five of these:

```powershell
# 1. The ProductCode. This must match packaging\winget\...installer.yaml.
Get-ChildItem HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall |
  Where-Object { $_.GetValue('DisplayName') -like '*keyforge*' } |
  Select-Object @{n='ProductCode';e={$_.PSChildName}},
                @{n='DisplayName';e={$_.GetValue('DisplayName')}},
                @{n='DisplayVersion';e={$_.GetValue('DisplayVersion')}}

# 2. PATH gained exactly one entry, and the value is still REG_EXPAND_SZ.
$p = (Get-ItemProperty HKCU:\Environment -Name Path).Path
($p -split ';' | Where-Object { $_ -like '*keyforge*' }).Count
[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment').GetValueKind('Path')

# 3. Windows resolves the app identity (this is what makes toasts possible).
Get-StartApps | Where-Object AppID -like '*KeyForge*'

# 4. It runs, from a NEW shell.
#    (Open a new terminal, then:)   keys --version
```

**Expect:**

| | |
|---|---|
| ProductCode | `{ABC0E6B6-6933-4B98-BC47-065A34D87D1B}_is1` |
| DisplayName | `keyforge` — not `keyforge 0.2.0` |
| DisplayVersion | `0.2.0` |
| PATH entries | `1` |
| Path kind | `ExpandString` |
| Get-StartApps | `keyforge` / `ElJoshua08.KeyForge` |

If the ProductCode differs from the one in
`packaging\winget\ElJoshua08.KeyForge.installer.yaml`, **stop** and fix the
manifest to match what you just read. Getting this wrong means winget can never
correlate an installed copy with an available upgrade.

### 1.4 Uninstall, and confirm your vault survives

Back it up first. This is the one step that could cost you real data if something
is wrong:

```powershell
Copy-Item "$env:APPDATA\keyforge" "$env:TEMP\vault-backup" -Recurse -Force
(Get-FileHash "$env:APPDATA\keyforge\vault.bin").Hash
```

Then uninstall through Settings → Apps, or:

```powershell
& "$env:LOCALAPPDATA\Programs\keyforge\unins000.exe"
```

When it asks whether to also delete your vault, **press Enter** — No is
preselected, and confirming that is the point of the test.

```powershell
(Get-FileHash "$env:APPDATA\keyforge\vault.bin").Hash    # same as above
(( Get-ItemProperty HKCU:\Environment -Name Path).Path -split ';' |
  Where-Object { $_ -like '*keyforge*' }).Count          # 0
```

**Expect:** identical hash, zero PATH entries. Once both check out:

```powershell
Remove-Item "$env:TEMP\vault-backup" -Recurse -Force
```

---

## Phase 2 — one-time GitHub setup

None of this depends on the release, so it can all be done now.

### 2.1 Fork winget-pkgs

The automation pushes its branch to your fork before opening a PR.

```powershell
gh repo fork microsoft/winget-pkgs --clone=false
```

**Expect:** `✓ Created fork ElJoshua08/winget-pkgs`. If it says the fork already
exists, that is fine.

### 2.2 Create the token

This one cannot be done from the CLI — `gh` does not mint classic tokens, and
`winget-releaser` does not accept fine-grained ones.

Open <https://github.com/settings/tokens/new?scopes=public_repo&description=keyforge%20winget-releaser>,
set the expiry you want, and click **Generate token**. Copy it, then:

```powershell
gh secret set WINGET_TOKEN --repo ElJoshua08/keyforge
```

Paste the token when prompted.

```powershell
gh secret list --repo ElJoshua08/keyforge
```

**Expect:** `WINGET_TOKEN` listed.

### 2.3 Create the Scoop bucket repository — empty

Create the repo but **do not add the manifest yet**. A bucket whose manifest
points at a release that does not exist is a broken bucket, which is worse than
no bucket at all.

```powershell
gh repo create ElJoshua08/scoop-bucket --public `
  --description "Scoop bucket for keyforge"
```

**Expect:** the repo URL. Leave it empty for now.

---

## Phase 3 — merge and tag

### 3.1 Push the branch and open a PR

```powershell
git push -u origin feat/external-credentials-and-installer
gh pr create --fill --base main
```

Wait for CI:

```powershell
gh pr checks --watch
```

**Expect:** the `check` job green. It runs fmt, clippy, the tests, an RSA keygen
test in release, a release build, and a smoke test that exercises
`add`/`roll`/`prev`/`rotate`/`ls` against a throwaway vault.

### 3.2 Merge

```powershell
gh pr merge --squash --delete-branch
git checkout main
git pull
```

### 3.3 Tag

Everything after this is automatic. Check the version one last time — the
workflow will refuse to build if the tag and `Cargo.toml` disagree, but it is
cheaper to look:

```powershell
Select-String -Path Cargo.toml -Pattern '^version'
```

**Expect:** `version = "0.2.0"`.

```powershell
git tag v0.2.0
git push origin v0.2.0
```

### 3.4 Watch it build

```powershell
gh run watch
```

Takes roughly 6–10 minutes; `lto = "fat"` is most of it. The `winget` job inside
the release workflow will be **skipped** — that is correct and deliberate, see
Phase 5.

> The winget step is a *job of the release workflow*, not a workflow listening
> for a `release` event. It has to be: GitHub does not start new workflow runs
> from events raised using `GITHUB_TOKEN`, and the release is created with
> `github.token`. An `on: release` workflow therefore never runs at all — not
> skipped, not failed, simply absent. That was found the hard way on v0.2.0,
> whose release fired no winget run whatsoever.

If it fails, nothing has been published. Fix the problem, then:

```powershell
git tag -d v0.2.0
git push origin :refs/tags/v0.2.0
# ...commit the fix, then tag again
```

---

## Phase 4 — check the release

```powershell
gh release view v0.2.0
```

**Expect four assets:**

```
keyforge-0.2.0-setup.exe
keyforge-0.2.0-x86_64-pc-windows-msvc.zip
keys.exe
SHA256SUMS.txt
```

Download the installer and confirm its hash matches the published one:

```powershell
gh release download v0.2.0 --pattern "keyforge-0.2.0-setup.exe" --dir "$env:TEMP\rel"
gh release download v0.2.0 --pattern "SHA256SUMS.txt" --dir "$env:TEMP\rel"

(Get-FileHash "$env:TEMP\rel\keyforge-0.2.0-setup.exe" -Algorithm SHA256).Hash.ToLower()
Get-Content "$env:TEMP\rel\SHA256SUMS.txt"
```

**Expect:** the hash appears on the `keyforge-0.2.0-setup.exe` line.

Also read the release notes on the page and check the changelog section came
through — if it says *"See the commit history for changes in 0.2.0"*, the
`## [0.2.0]` heading in `CHANGELOG.md` did not match and is worth fixing before
the next release.

---

## Phase 5 — submit to winget, by hand

The GitHub Action publishes *updates* only, which is why it skipped in Phase 3.
Version one goes in manually.

**Do not let Komac open the PR unattended.** It reads the installer's type from
the binary but never runs it, so it cannot know the `ProductCode` — and without
that, winget cannot tell an installed copy from an available upgrade.

```powershell
komac new https://github.com/ElJoshua08/keyforge/releases/download/v0.2.0/keyforge-0.2.0-setup.exe `
  --dry-run --output .\winget-out
```

Answer its prompts using the values in `packaging\winget\*.yaml`. Then open
`.\winget-out\...installer.yaml` and make sure these are present, copying from
`packaging\winget\ElJoshua08.KeyForge.installer.yaml`:

```yaml
Scope: user
UpgradeBehavior: install
InstallModes:
  - interactive
  - silent
  - silentWithProgress
Installers:
  - Architecture: x64
    ProductCode: '{ABC0E6B6-6933-4B98-BC47-065A34D87D1B}_is1'
    AppsAndFeaturesEntries:
      - DisplayName: keyforge
        DisplayVersion: 0.2.0
        Publisher: Joshua
        ProductCode: '{ABC0E6B6-6933-4B98-BC47-065A34D87D1B}_is1'
        InstallerType: inno
```

Leave `InstallerSwitches` out — winget already knows the right switches for an
Inno installer, and restating them by hand is how a modal gets reintroduced into
a silent install.

Then submit:

```powershell
komac submit .\winget-out
```

**Expect:** a PR against `microsoft/winget-pkgs`. A human moderator reviews it;
allow a few days. Automated validation runs first — if it complains, fix and
push to the same branch.

```powershell
Remove-Item .\winget-out -Recurse -Force
```

---

## Phase 6 — publish the Scoop bucket

Now that the release exists, the manifest can point at it.

```powershell
$hash = (Select-String -Path "$env:TEMP\rel\SHA256SUMS.txt" `
  -Pattern 'keyforge-0\.2\.0-x86_64-pc-windows-msvc\.zip').Line.Split(' ')[0]
$hash

git clone https://github.com/ElJoshua08/scoop-bucket "$env:TEMP\scoop-bucket"
New-Item -ItemType Directory "$env:TEMP\scoop-bucket\bucket" -Force | Out-Null

(Get-Content packaging\scoop\keyforge.json -Raw).Replace(
  '0000000000000000000000000000000000000000000000000000000000000000', $hash) |
  Set-Content "$env:TEMP\scoop-bucket\bucket\keyforge.json" -Encoding utf8

cd "$env:TEMP\scoop-bucket"
git add -A
git commit -m "Add keyforge 0.2.0"
git push
cd C:\Users\Joshua\code\keyforge
```

Test it the way a user would:

```powershell
scoop bucket add joshua https://github.com/ElJoshua08/scoop-bucket
scoop install keyforge
keys --version
```

**Expect:** `keys 0.2.0`. If Scoop reports a hash mismatch, the zip line was
copied wrong — recheck `$hash`.

Then add the [excavator
workflow](https://github.com/ScoopInstaller/BucketTemplate) to the bucket repo so
future version bumps happen without you. The `checkver` and `autoupdate` blocks
in the manifest are already set up for it.

---

## Phase 7 — turn on the automation

Once the winget PR from Phase 5 has **merged**:

```powershell
gh variable set WINGET_PUBLISHED --body true --repo ElJoshua08/keyforge
gh variable list --repo ElJoshua08/keyforge
```

From now on every published release opens its own winget-pkgs PR automatically.

Confirm the whole thing works end to end:

```powershell
winget install ElJoshua08.KeyForge
# in a NEW terminal:
keys --version
```

Finally, re-sync the in-repo reference manifests to whatever Komac actually
published. Komac targets a newer `ManifestVersion` than the `1.6.0` pinned in
`packaging\winget\`, and a reference copy documenting a schema nobody publishes
is worse than none:

```powershell
gh api repos/microsoft/winget-pkgs/contents/manifests/e/ElJoshua08/KeyForge/0.2.0 `
  --jq '.[].name'
```

Copy the published files' shape back into `packaging\winget\`, commit, and delete
this file.

---

## If something goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| Release job: `tag v0.2.0 does not match Cargo.toml version` | The tag and the manifest disagree | Delete the tag, fix `Cargo.toml`, re-tag |
| Release job: `ISCC.exe not found` | The runner image dropped Inno Setup | Uncomment the `choco install innosetup` line in `release.yml`'s *Locate Inno Setup* step |
| Release job: `the installer is stamped '...'` | `KEYFORGE_VERSION` did not reach the preprocessor | Check the `env:` block on the *Build the installer* step |
| Release notes say "See the commit history" | No `## [0.2.0]` section matched | Fix the heading in `CHANGELOG.md`; the release can be edited in place |
| winget CI: `ProductCode` complaints | It does not match the real uninstall key | Re-read it (Phase 1.3) and correct the manifest |
| `winget upgrade` does not offer a new version later | `ProductCode` or `DisplayVersion` wrong in the published manifest | Fix in the next version's PR |
| Scoop: hash mismatch | Wrong line copied from `SHA256SUMS.txt` | Use the `.zip` line, not the `setup.exe` one |
| Toasts never appear | No Start Menu shortcut carrying the AUMID | `keys notifier enable`, then wait a few minutes — Windows indexes new shortcuts lazily |

Nothing is published until the release job's final step, so a failure before that
point costs nothing but a re-tag.

---

## Every release after this one

For reference, the whole of a normal release:

```powershell
# bump version in Cargo.toml, move CHANGELOG entries into a new section
git commit -am "Release 0.3.0"
git push
git tag v0.3.0
git push origin v0.3.0
```

winget and Scoop then update themselves. The details are in
[RELEASING.md](RELEASING.md).
