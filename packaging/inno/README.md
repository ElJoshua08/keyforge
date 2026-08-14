# The installer

`keyforge.iss` builds `keyforge-<version>-setup.exe` — the artifact winget
installs. Scoop keeps the portable zip instead; its model is unpack-and-shim,
and handing it an installer would fight the tool.

## Building it

```powershell
$env:KEYFORGE_VERSION = '0.2.0'
cargo build --release --target x86_64-pc-windows-msvc
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" packaging\inno\keyforge.iss
```

Output lands in `dist\`, which is gitignored. Four environment variables steer
it, all with sensible fallbacks except the first:

| Variable | Default | Notes |
|---|---|---|
| `KEYFORGE_VERSION` | **none — compile fails** | No default on purpose. There is no version this could pick that would not be a lie. |
| `KEYFORGE_BUILD` | `target\x86_64-pc-windows-msvc\release` | Point it at `target\release` to package a GNU-toolchain build locally. |
| `KEYFORGE_OUTDIR` | `dist` | |
| `KEYFORGE_LICENSE` | `LICENSE` | CI stages a CRLF copy; see below. |

`GetEnv` rather than `ISCC /D`: the preprocessor treats `/D` values as
*expressions*, so a two-component version like `1.2` is parsed as a float and
silently becomes `AppVersion = 1.2`.

Inno Setup itself installs per-user via `winget install JRSoftware.InnoSetup`,
which puts `ISCC.exe` under `%LOCALAPPDATA%\Programs\Inno Setup 6\` rather than
Program Files. The release workflow probes all three locations.

## The AppId is permanent

```
AppId={{ABC0E6B6-6933-4B98-BC47-065A34D87D1B}
```

Never change it, for any version, ever. Changing it orphans every existing
install: a second Add/Remove Programs entry, a second copy in a second folder, a
duplicate PATH entry, and a winget upgrade that can no longer correlate the old
install with the new one.

Inno's uninstall registry key is that value with `_is1` appended, and **that
string is the winget manifest's `ProductCode`**:

```
{ABC0E6B6-6933-4B98-BC47-065A34D87D1B}_is1
```

Do not derive it — read it back after an install and confirm:

```powershell
Get-ChildItem HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall |
  Where-Object { $_.GetValue('DisplayName') -like '*keyforge*' } |
  Select-Object @{n='ProductCode';e={$_.PSChildName}},
                @{n='DisplayVersion';e={$_.GetValue('DisplayVersion')}}
```

`DisplayName` is `keyforge` rather than `keyforge 0.2.0` only because
`UninstallDisplayName` is set; without it Inno writes `AppVerName` there and the
winget manifest would need editing every release.

## Per-user, and why that is not adjustable

`PrivilegesRequired=lowest` installs to `%LOCALAPPDATA%\Programs\keyforge` with
no UAC prompt. The vault is DPAPI-sealed under one login, so a machine-wide
install of a strictly per-user tool buys nothing — and these binaries are
unsigned, so elevating would put a yellow-shield *"Publisher: Unknown"* dialog on
top of the SmartScreen warning the user already has to click through.

`PrivilegesRequiredOverridesAllowed=` (empty) forbids `/ALLUSERS`. If the same
AppId could land in both HKCU and HKLM there would be two possible locations for
one ProductCode, and winget's upgrade detection would depend on scope.

Changing this later is a migration, not a config tweak: it moves the uninstall
key between hives, invalidates the published `ProductCode` and `Scope`, and
strands every existing per-user install.

## PATH — the part that goes wrong

Four things in the `[Registry]` section are load-bearing:

1. **No `uninsdeletevalue`.** On a `Path` value that flag deletes the user's
   *entire* PATH on uninstall. Removal happens in `[Code]` instead.
2. **`expandsz` + `preservestringtype`.** The catastrophic direction is
   `REG_EXPAND_SZ → REG_SZ`: it turns every *other* entry's `%JAVA_HOME%\bin`
   into an uninterpreted literal.
3. **`{olddata}` is substituted raw, before expansion.** This is exactly why the
   append is declarative and not hand-rolled in Pascal — `RegQueryStringValue`
   *expands* `%VARS%`, so a read-modify-write would permanently bake today's
   values into the user's PATH.
4. **Two entries, not one.** `"{olddata};{app}"` against a profile with no user
   PATH at all would leave a leading semicolon.

`ChangesEnvironment=yes` makes Inno broadcast `WM_SETTINGCHANGE` itself. Do not
add a `SendMessageTimeout` call in `[Code]`; it duplicates that and usually ends
up hanging Setup behind some frozen application. The broadcast reaches Explorer
and therefore new shells — **an already-open terminal never sees it**, which is
why the finish page and the README both say to open a new one.

Known wart: the uninstall path reads through `RegQueryStringValue`, which
expands `%VARS%`, so uninstalling flattens any `%VAR%` references in the user
PATH. Reading the raw value needs `DoNotExpandEnvironmentNames`, which Pascal
Script cannot reach. Uninstalling is rare and the blast radius is "variables
became literals", not "PATH lost".

## The Start Menu shortcut is not optional

It carries `AppUserModelID: ElJoshua08.KeyForge`, and on Windows an unpackaged
program cannot raise a toast without one indexed in the Start Menu — the call
succeeds and nothing appears. Making it a `[Tasks]` checkbox would mean a user
who unticked it got a rotation reminder feature that silently never fired, with
no error and nothing to diagnose.

That string must stay equal to `AUMID` in `src/notify.rs` and to the winget
`PackageIdentifier`. One identity for the project, and no version in it: a
versioned AUMID orphans the user's per-app notification settings on every
upgrade.

The shortcut points at `keys.exe` directly, never at `wt.exe`. As a console
program it picks up the user's own *Default terminal application* setting for
free — and pointing at Windows Terminal would apply the AppUserModelID to
*Terminal's* process, leaving `keys.exe` a grandchild that inherits none of it.

`src/notify.rs` writes an equivalent shortcut itself when one is missing, so a
Scoop or `cargo install` copy gets notifications too. This one is an
optimisation, not a dependency.

## Uninstalling never destroys the vault by accident

`CurUninstallStepChanged` asks, with `MB_DEFBUTTON2` so **No** is focused —
Enter, Space and Escape all keep the vault, and only a deliberate click destroys
anything. A silent uninstall (`UninstallSilent`, which covers both `/SILENT` and
the `/VERYSILENT` winget uses) never asks and therefore never deletes. A
relocated vault (`KEYFORGE_VAULT`) is never touched at all.

There must be no `[UninstallDelete]` entry for `{userappdata}\keyforge` — that
is unconditional and would defeat all of the above.

## Verified behaviour

Checked by hand against a real install of 0.2.0, and worth re-checking whenever
this file changes:

- ProductCode reads back as `{ABC0E6B6-6933-4B98-BC47-065A34D87D1B}_is1`.
- PATH gains exactly one entry; a reinstall adds no second one.
- The `Path` value stays `REG_EXPAND_SZ` and unexpanded `%VAR%` references
  survive.
- The `.lnk` contains the AUMID and `Get-StartApps` resolves it.
- A silent uninstall leaves `%APPDATA%\keyforge\vault.bin` byte-identical, and
  the PATH ends up with exactly the entries it had before installing.
- The install directory, Start Menu shortcut, and Add/Remove Programs entry are
  all gone afterwards.
