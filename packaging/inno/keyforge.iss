; keyforge — Windows installer.
;
; Produces keyforge-<version>-setup.exe: a per-user install that needs no
; administrator rights, puts `keys` on PATH if asked, and leaves a Start Menu
; shortcut carrying the app identity that rotation notifications require.
;
; Build it with:
;
;   $env:KEYFORGE_VERSION = '0.2.0'
;   cargo build --release --target x86_64-pc-windows-msvc
;   & "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" packaging\inno\keyforge.iss
;
; See packaging/inno/README.md for what each of the awkward parts is guarding
; against. Two rules worth stating up front:
;
;   * AppId below is permanent. Changing it orphans every existing install —
;     a second entry in Add/Remove Programs, a second copy in a second folder,
;     a duplicate PATH entry, and a winget upgrade that can no longer correlate.
;   * The uninstaller must never delete the vault without being told to.

#define AppVersion GetEnv('KEYFORGE_VERSION')
#if AppVersion == ""
  #error KEYFORGE_VERSION is not set. There is deliberately no default: shipping keyforge-0.0.0-setup.exe silently would be worse than failing here.
#endif

#define SourceDir GetEnv('KEYFORGE_BUILD')
#if SourceDir == ""
  #define SourceDir "..\..\target\x86_64-pc-windows-msvc\release"
#endif

#define OutDir GetEnv('KEYFORGE_OUTDIR')
#if OutDir == ""
  #define OutDir "..\..\dist"
#endif

; The repo is LF-only by .gitattributes, and Inno renders a plain-text licence
; into a RichEdit control where LF-only text can come out as one unwrapped line.
; CI stages a CRLF copy and points this at it.
#define LicenseFile GetEnv('KEYFORGE_LICENSE')
#if LicenseFile == ""
  #define LicenseFile "..\..\LICENSE"
#endif

#define AppName "keyforge"
#define AppPublisher "Joshua"
#define AppUrl "https://github.com/ElJoshua08/keyforge"
; Must equal the AUMID in src/notify.rs and the winget PackageIdentifier.
; One identity string for the whole project.
#define AppUserModelId "ElJoshua08.KeyForge"

[Setup]
; Generated once with [guid]::NewGuid(). Never changes, for any version, ever.
; The doubled brace is Inno's escape for a literal '{', so the stored value is
; {ABC0E6B6-...}. The Add/Remove Programs key becomes that value with "_is1"
; appended, and *that* string is what the winget manifest's ProductCode must be,
; character for character.
AppId={{ABC0E6B6-6933-4B98-BC47-065A34D87D1B}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
VersionInfoVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppUrl}
AppSupportURL={#AppUrl}/issues
AppUpdatesURL={#AppUrl}/releases

; Per-user, and not negotiable. The vault is DPAPI-sealed under one login, so a
; machine-wide install of a strictly per-user tool buys nothing — and since
; these binaries are unsigned, elevating would show a yellow-shield "Publisher:
; Unknown" prompt on top of the SmartScreen warning the user already has to get
; past. One frightening dialog is better than two.
;
; The empty PrivilegesRequiredOverridesAllowed forbids /ALLUSERS. If the same
; AppId could land in both HKCU and HKLM there would be two possible locations
; for one ProductCode, and winget's upgrade detection would depend on scope.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=

; Resolves to %LOCALAPPDATA%\Programs\keyforge under `lowest`. Written as
; {autopf} rather than hardcoded so it stays correct if the scope is ever
; revisited.
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
AllowNoIcons=yes

LicenseFile={#LicenseFile}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763

OutputDir={#OutDir}
OutputBaseFilename=keyforge-{#AppVersion}-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=keyforge.ico
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\keyforge.ico
SetupLogging=yes

; Broadcasts WM_SETTINGCHANGE at the end of install and uninstall, so the PATH
; edit below is picked up without a reboot. Hand-rolling SendMessageTimeout in
; [Code] is the classic mistake here: it duplicates this and usually ends up
; hanging Setup behind some frozen application.
ChangesEnvironment=yes

; Restart Manager cannot gracefully close a full-screen terminal program, and
; its "the following applications are using files" page is confusing for a
; single-exe tool. If keys.exe is running during an upgrade the copy fails with
; a plain "file in use" error, which is the honest outcome.
CloseApplications=no
RestartApplications=no

; Deliberately unsigned — see SECURITY.md. Do not add SignTool without a plan
; for key custody: a signing key reachable from CI is a key a compromised runner
; can sign anything with, which for a tool that holds secrets is a worse trade
; than a published SHA-256.

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
; ignoreversion is load-bearing, not decorative: the binary is built with
; strip = true and carries no VERSIONINFO resource, so Inno's default version
; comparison has nothing to compare and an upgrade could skip replacing it.
Source: "{#SourceDir}\keys.exe";        DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\keys-notify.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE";                DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\README.md";              DestDir: "{app}"; Flags: ignoreversion
Source: "keyforge.ico";                 DestDir: "{app}"; Flags: ignoreversion

[Tasks]
; The Check hides this entirely when {app} is already on PATH, so a reinstall
; does not offer to do something already done.
Name: "addtopath"; Description: "Add &keys to my PATH"; \
  GroupDescription: "Command line:"; Check: NeedsAddPath(ExpandConstant('{app}'))

Name: "desktopicon"; Description: "Create a &desktop shortcut"; \
  GroupDescription: "Shortcuts:"; Flags: unchecked

[Icons]
; The Start Menu shortcut is unconditional, deliberately. It carries the
; AppUserModelID, and on Windows an unpackaged program cannot raise a toast
; without one indexed in the Start Menu. Making it a checkbox would mean a user
; who unticked it got a rotation reminder feature that silently never fired,
; with no error and nothing to diagnose. One .lnk is not worth that.
;
; Target is keys.exe directly, never wt.exe. As a console program it gets the
; user's own "Default terminal application" setting for free — and pointing at
; Windows Terminal would apply this AppUserModelID to *Terminal's* process,
; leaving keys.exe a grandchild that inherits none of it.
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\keys.exe"; \
  WorkingDir: "{userdocs}"; IconFilename: "{app}\keyforge.ico"; \
  Comment: "Generate and manage secrets locally"; \
  AppUserModelID: "{#AppUserModelId}"

Name: "{autodesktop}\{#AppName}"; Filename: "{app}\keys.exe"; \
  WorkingDir: "{userdocs}"; IconFilename: "{app}\keyforge.ico"; \
  AppUserModelID: "{#AppUserModelId}"; Tasks: desktopicon

; When the notifier needs toast *activation* — buttons, or clicking through to
; the app — rather than just display, an unpackaged app also needs:
;   [Icons]    ... AppUserModelToastActivatorCLSID: "{{SECOND-GUID}"
;   [Registry] Root: HKCU; Subkey: "Software\Classes\CLSID\{{SECOND-GUID}\LocalServer32"; \
;                ValueType: string; ValueData: """{app}\keys.exe"""; Flags: uninsdeletekey
; Left here so that is an edit rather than a redesign.

[Registry]
; PATH, and the four things that go wrong with it:
;
;  1. There is no uninsdeletevalue. On a Path value that flag deletes the user's
;     *entire* PATH on uninstall. Removal is done in [Code] instead.
;  2. expandsz + preservestringtype. The catastrophic direction is
;     REG_EXPAND_SZ -> REG_SZ, which turns every *other* entry's %JAVA_HOME%\bin
;     into an uninterpreted literal.
;  3. {olddata} is substituted raw, before expansion, so existing %VAR%
;     references survive. This is exactly why the append is done declaratively
;     here and not in Pascal: RegQueryStringValue *expands* %VARS%, so a
;     read-modify-write would permanently bake today's values into the PATH.
;  4. Two entries rather than one, because "{olddata};{app}" against a profile
;     with no user PATH at all would leave a leading semicolon.
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{app}"; Flags: preservestringtype; Tasks: addtopath; \
  Check: not UserPathExists

Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{olddata};{app}"; Flags: preservestringtype; Tasks: addtopath; \
  Check: UserPathExists and NeedsAddPath(ExpandConstant('{app}'))

[UninstallRun]
; Runs at usUninstall, before files are removed, so keys.exe is still there to
; retract its own registration. RunOnceId is mandatory on these in Inno 6.
Filename: "{app}\keys.exe"; Parameters: "notifier disable"; \
  Flags: runhidden skipifdoesntexist; RunOnceId: "keyforge-notifier-off"

; Belt and braces, in case the app is already gone or the subcommand moved.
; schtasks exits non-zero when the task does not exist, which is harmless here.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""keyforge\notifier"" /F"; \
  Flags: runhidden; RunOnceId: "keyforge-notifier-task"

[Run]
; skipifsilent is not optional: without it `winget install` would spawn an
; interactive full-screen program behind a silent install and block forever.
Filename: "{app}\keys.exe"; Description: "{cm:LaunchProgram,keyforge}"; \
  Flags: nowait postinstall skipifsilent

[Code]

function UserPathExists: Boolean;
var
  Dummy: string;
begin
  Result := RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Dummy);
end;

{ Whether Dir still needs adding. Both sides are padded with ';' so that
  'C:\foo' cannot match inside 'C:\foobar', and so a match at the very start or
  the very end is still found. }
function NeedsAddPath(Param: string): Boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    Exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;

{ Takes Dir back out of the user PATH, leaving everything else alone.

  Known wart: RegQueryStringValue expands %VARS%, so writing the result back
  flattens any %VAR% references the user had. Reading the raw value needs
  RegOpenKeyEx with DoNotExpandEnvironmentNames, which Pascal Script cannot
  reach. Uninstalling is rare and the blast radius is "variables became
  literals", not "PATH lost", so this is accepted rather than worked around. }
procedure RemoveFromUserPath(const Dir: string);
var
  Path, Padded: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Path) then
    Exit;

  Padded := ';' + Path + ';';
  P := Pos(';' + Uppercase(Dir) + ';', Uppercase(Padded));
  if P = 0 then
    Exit;

  { P points at the leading ';'. Removing Length(Dir)+1 characters takes ';Dir'
    and leaves the following ';' as the separator between the neighbours. }
  Delete(Padded, P, Length(Dir) + 1);
  Path := Copy(Padded, 2, Length(Padded) - 2);

  if Path = '' then
    RegDeleteValue(HKEY_CURRENT_USER, 'Environment', 'Path')
  else
    RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', Path);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  VaultDir: string;
begin
  { usPostUninstall, so the PATH edit lands before Inno's end-of-uninstall
    WM_SETTINGCHANGE broadcast. }
  if CurUninstallStep <> usPostUninstall then
    Exit;

  RemoveFromUserPath(ExpandConstant('{app}'));

  { A relocated vault is never touched. We only ever offer to delete the path
    this program chose, never one the user chose. }
  if GetEnv('KEYFORGE_VAULT') <> '' then
    Exit;

  VaultDir := ExpandConstant('{userappdata}\keyforge');
  if not DirExists(VaultDir) then
    Exit;

  { winget uninstalls with /VERYSILENT, and a modal here would hang the whole
    uninstall behind a window nobody can see. Silent means never ask, and
    therefore never delete. }
  if UninstallSilent then
    Exit;

  { MB_DEFBUTTON2 focuses No, so Enter, Space and Escape all keep the vault.
    Only a deliberate click or Alt+Y destroys anything. }
  if MsgBox(
       'Also delete your keyforge vault?' + #13#10#13#10 +
       VaultDir + #13#10#13#10 +
       'This permanently destroys every secret stored in it, including the ' +
       'vault.bak backup. There is no undo, and nothing else on this machine ' +
       'holds a copy.' + #13#10#13#10 +
       'Choose No to keep it — reinstalling keyforge later will find it again.',
       mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
    DelTree(VaultDir, True, True, True);
end;
