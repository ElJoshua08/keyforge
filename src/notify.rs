//! Rotation reminders, delivered as a Windows toast.
//!
//! Three pieces have to line up before an unpackaged program can raise a toast
//! that looks like it belongs to anything:
//!
//! 1. An **app identity** — the AUMID below. It is the same string as the winget
//!    `PackageIdentifier`, so the project has one identity rather than two, and
//!    it carries no version: baking one in would orphan the user's per-app
//!    notification settings on every upgrade.
//! 2. A **Start Menu shortcut carrying that identity.** This is how Windows
//!    resolves an AUMID to a display name and icon. Without one, an unpackaged
//!    app cannot raise a toast *at all* — the call succeeds and nothing appears.
//!    The installer writes it; [`ensure_shortcut`] writes it too, so a Scoop or
//!    `cargo install` copy behaves the same as an installed one.
//! 3. The **process adopting that identity** at startup. A shortcut's AUMID
//!    applies only to the process the shortcut launches, and `keys` is normally
//!    typed into a terminal that is already open.
//!
//! Nothing here ever puts secret material in a notification. A toast names keys;
//! it never shows one.

use std::path::PathBuf;

use crate::vault::{Due, Vault, VaultStore};

/// The application identity. See the module comment — do not put a version in
/// it, and keep it equal to the winget `PackageIdentifier`.
pub const AUMID: &str = "ElJoshua08.KeyForge";

/// Task Scheduler path. Namespaced under a folder of our own so that
/// `/Delete /TN` can never match somebody else's task.
pub const TASK_NAME: &str = "keyforge\\notifier";

/// How many keys a toast names before it stops listing them.
const NAMES_SHOWN: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("could not determine a Start Menu location for this user")]
    NoStartMenu,

    #[error("{action}: {source}")]
    Windows {
        action: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("{action} `{path}`: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("schtasks failed ({code}): {message}")]
    Schtasks { code: i32, message: String },
}

type Result<T> = std::result::Result<T, NotifyError>;

// ---- what to say --------------------------------------------------------

/// Escapes text for inclusion in the toast's XML payload.
///
/// Entry names are chosen by the user, and the payload is XML, so a key called
/// `Q&A <prod>` would otherwise produce a document that either fails to parse or
/// carries markup the user did not write.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// The toast payload for a set of overdue keys.
///
/// Names only. A notification is rendered by the shell, cached by it, and shown
/// on a lock screen — it is the last place secret material should go.
pub fn toast_xml(due: &[Due<'_>]) -> String {
    let headline = match due.len() {
        1 => "1 key is due for rotation".to_string(),
        n => format!("{n} keys are due for rotation"),
    };

    let mut names: Vec<String> = due
        .iter()
        .take(NAMES_SHOWN)
        .map(|d| escape(&d.entry.name))
        .collect();
    if due.len() > NAMES_SHOWN {
        names.push(format!("and {} more", due.len() - NAMES_SHOWN));
    }

    format!(
        "<toast duration=\"short\">\
           <visual><binding template=\"ToastGeneric\">\
             <text>{}</text>\
             <text>{}</text>\
             <text placement=\"attribution\">keyforge</text>\
           </binding></visual>\
         </toast>",
        escape(&headline),
        names.join(", "),
    )
}

// ---- raising it ---------------------------------------------------------

/// Adopts the app identity for this process.
///
/// Call once, early, before anything that might raise a notification. Failure is
/// not worth propagating — the only consequence is a toast that shows up
/// unattributed.
pub fn set_process_identity() {
    use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
    use windows::core::HSTRING;

    let id = HSTRING::from(AUMID);
    // SAFETY: `id` outlives the call, and the function only reads it.
    unsafe {
        let _ = SetCurrentProcessExplicitAppUserModelID(&id);
    }
}

/// Shows a toast for the given keys. Does nothing when there are none.
pub fn show(due: &[Due<'_>]) -> Result<()> {
    if due.is_empty() {
        return Ok(());
    }

    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    use windows::core::HSTRING;

    let document = XmlDocument::new().map_err(|source| NotifyError::Windows {
        action: "creating the notification document",
        source,
    })?;
    document
        .LoadXml(&HSTRING::from(toast_xml(due)))
        .map_err(|source| NotifyError::Windows {
            action: "building the notification",
            source,
        })?;

    let toast = ToastNotification::CreateToastNotification(&document).map_err(|source| {
        NotifyError::Windows {
            action: "creating the notification",
            source,
        }
    })?;

    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))
        .map_err(|source| NotifyError::Windows {
            action: "finding the app identity — is the Start Menu shortcut there?",
            source,
        })?
        .Show(&toast)
        .map_err(|source| NotifyError::Windows {
            action: "showing the notification",
            source,
        })
}

// ---- the identity shortcut ----------------------------------------------

/// `%APPDATA%\Microsoft\Windows\Start Menu\Programs\keyforge.lnk`.
pub fn shortcut_path() -> Result<PathBuf> {
    let dirs = directories::BaseDirs::new().ok_or(NotifyError::NoStartMenu)?;
    Ok(dirs
        .config_dir()
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("keyforge.lnk"))
}

/// Creates the Start Menu shortcut that carries the AUMID, if it is missing.
///
/// The installer already writes one, which is why this only fills a gap: it
/// exists so that a copy installed by Scoop, by `cargo install`, or by
/// unpacking the zip can raise notifications too. Returns whether it wrote one.
pub fn ensure_shortcut(target: &std::path::Path) -> Result<bool> {
    let path = shortcut_path()?;
    if path.exists() {
        return Ok(false);
    }
    write_shortcut(&path, target)?;
    Ok(true)
}

fn write_shortcut(path: &std::path::Path, target: &std::path::Path) -> Result<()> {
    use std::mem::ManuallyDrop;

    use windows::Win32::Storage::EnhancedStorage::PKEY_AppUserModel_ID;
    use windows::Win32::System::Com::StructuredStorage::{
        PROPVARIANT, PROPVARIANT_0, PROPVARIANT_0_0, PROPVARIANT_0_0_0,
    };
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoTaskMemAlloc, IPersistFile,
    };
    use windows::Win32::System::Variant::VT_LPWSTR;
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{HSTRING, Interface, PWSTR};

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| NotifyError::Io {
            action: "creating",
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let windows = |action: &'static str| move |source| NotifyError::Windows { action, source };

    // SAFETY: every call below is a plain COM call with parameters that outlive
    // it. The one genuinely delicate part is the PROPVARIANT, commented there.
    unsafe {
        // Succeeds with S_FALSE when the apartment is already initialized, so
        // this is deliberately not `?`-ed.
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);

        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(windows("creating a shell link"))?;

        link.SetPath(&HSTRING::from(target.as_os_str()))
            .map_err(windows("setting the shortcut target"))?;
        link.SetDescription(&HSTRING::from("Generate and manage secrets locally"))
            .map_err(windows("setting the shortcut description"))?;
        if let Some(parent) = target.parent() {
            let _ = link.SetWorkingDirectory(&HSTRING::from(parent.as_os_str()));
        }

        // The whole point of the shortcut. Without this property Windows has no
        // way to resolve the AUMID, and every toast is silently dropped.
        let store: IPropertyStore = link
            .cast()
            .map_err(windows("opening the link's properties"))?;

        // VT_LPWSTR is what the shell documents for this property. Built by hand
        // because `InitPropVariantFromString` is not exposed by the `windows`
        // crate, and because `PROPVARIANT::from(&str)` would produce a VT_BSTR.
        // `PROPVARIANT`'s own Drop calls PropVariantClear, which frees this.
        let wide: Vec<u16> = AUMID.encode_utf16().chain(std::iter::once(0)).collect();
        let bytes = std::mem::size_of_val(wide.as_slice());
        let buffer = CoTaskMemAlloc(bytes) as *mut u16;
        if buffer.is_null() {
            return Err(NotifyError::Windows {
                action: "allocating the app identity",
                source: windows::core::Error::from_hresult(
                    windows::Win32::Foundation::E_OUTOFMEMORY,
                ),
            });
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), buffer, wide.len());

        let value = PROPVARIANT {
            Anonymous: PROPVARIANT_0 {
                Anonymous: ManuallyDrop::new(PROPVARIANT_0_0 {
                    vt: VT_LPWSTR,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: PROPVARIANT_0_0_0 {
                        pwszVal: PWSTR(buffer),
                    },
                }),
            },
        };

        store
            .SetValue(&PKEY_AppUserModel_ID, &value)
            .map_err(windows("setting the app identity"))?;
        store.Commit().map_err(windows("saving the app identity"))?;

        let file: IPersistFile = link
            .cast()
            .map_err(windows("preparing to save the shortcut"))?;
        file.Save(&HSTRING::from(path.as_os_str()), true)
            .map_err(windows("writing the shortcut"))?;
    }

    Ok(())
}

// ---- scheduling ---------------------------------------------------------

/// The XML task definition. `Hidden` is what keeps a console window from
/// blinking once a day; the task runs `keys-notify.exe`, which is a
/// windows-subsystem binary for the same reason.
fn task_xml(command: &std::path::Path, start: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Checks whether any keyforge key is due for rotation.</Description>
    <URI>\{task}</URI>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>{start}</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Hidden>true</Hidden>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{command}</Command></Exec>
  </Actions>
</Task>"#,
        task = escape(TASK_NAME),
        start = start,
        command = escape(&command.display().to_string()),
    )
}

/// Where the notifier binary lives, alongside whichever `keys.exe` is running.
pub fn notifier_binary() -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|source| NotifyError::Io {
        action: "locating",
        path: PathBuf::from("the running executable"),
        source,
    })?;
    Ok(exe.with_file_name("keys-notify.exe"))
}

/// Registers the daily check. Returns whether a Start Menu shortcut was created.
pub fn enable() -> Result<bool> {
    let binary = notifier_binary()?;
    if !binary.exists() {
        return Err(NotifyError::Io {
            action: "finding",
            path: binary,
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "the notifier binary should sit next to keys.exe",
            ),
        });
    }

    // 10:00 tomorrow, local. Late enough to have started work, early enough to
    // act on before the day is gone.
    let start = next_morning();

    let xml = task_xml(&binary, &start);
    let temp = std::env::temp_dir().join("keyforge-notifier-task.xml");
    // UTF-16LE with a BOM: schtasks /XML is documented to want it, and guesses
    // wrong often enough on UTF-8 to be worth not relying on.
    let mut bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&temp, &bytes).map_err(|source| NotifyError::Io {
        action: "writing",
        path: temp.clone(),
        source,
    })?;

    let result = schtasks(&[
        "/Create",
        "/TN",
        TASK_NAME,
        "/XML",
        &temp.display().to_string(),
        "/F",
    ]);
    let _ = std::fs::remove_file(&temp);
    result?;

    let target = std::env::current_exe().map_err(|source| NotifyError::Io {
        action: "locating",
        path: PathBuf::from("the running executable"),
        source,
    })?;
    ensure_shortcut(&target)
}

/// Removes the scheduled task. Succeeds whether or not one was registered, so
/// the uninstaller can call it unconditionally.
pub fn disable() -> Result<()> {
    match schtasks(&["/Delete", "/TN", TASK_NAME, "/F"]) {
        Ok(_) => Ok(()),
        // schtasks exits non-zero when the task does not exist, which is the
        // state the caller wanted anyway.
        Err(NotifyError::Schtasks { .. }) => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn is_enabled() -> bool {
    schtasks(&["/Query", "/TN", TASK_NAME]).is_ok()
}

fn schtasks(args: &[&str]) -> Result<String> {
    let output = std::process::Command::new("schtasks")
        .args(args)
        .output()
        .map_err(|source| NotifyError::Io {
            action: "running",
            path: PathBuf::from("schtasks.exe"),
            source,
        })?;

    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }

    let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(NotifyError::Schtasks {
        code: output.status.code().unwrap_or(-1),
        message: if message.is_empty() {
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        } else {
            message
        },
    })
}

/// `YYYY-MM-DDT10:00:00` for tomorrow, in the task-scheduler's local format.
fn next_morning() -> String {
    let now = time::OffsetDateTime::now_local()
        .unwrap_or_else(|_| time::OffsetDateTime::now_utc())
        .saturating_add(time::Duration::days(1));
    format!(
        "{:04}-{:02}-{:02}T10:00:00",
        now.year(),
        u8::from(now.month()),
        now.day()
    )
}

// ---- the scheduled check ------------------------------------------------

/// Loads the vault and raises a toast if anything is overdue.
///
/// This is what the scheduled task runs. It is quiet when nothing is due, so a
/// daily check that finds nothing costs the user no attention at all.
pub fn check(store: &VaultStore) -> Result<usize> {
    set_process_identity();

    let vault: Vault = match store.load() {
        Ok(vault) => vault,
        // A vault that cannot be opened is not a reminder problem, and a daily
        // background task is the worst possible place to report it.
        Err(_) => return Ok(0),
    };

    let due = vault.due_for_rotation(crate::vault::unix_seconds());
    show(&due)?;
    Ok(due.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{Alphabet, GenSpec, SecureRng, generate};
    use crate::vault::{Entry, unix_seconds};

    fn overdue_vault(names: &[&str]) -> Vault {
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        for name in names {
            let generated = generate(
                &mut rng,
                &GenSpec::Random {
                    len: 32,
                    alphabet: Alphabet::Base64Url,
                    exclude_ambiguous: false,
                    prefix: None,
                },
            )
            .unwrap();
            let mut entry = Entry::from_generated(&mut rng, *name, &generated).unwrap();
            entry.rotate_every_days = Some(1);
            entry.created_at = unix_seconds() - 400 * 86_400;
            vault.add(entry).unwrap();
        }
        vault
    }

    #[test]
    fn a_toast_never_contains_a_secret() {
        let vault = overdue_vault(&["stripe-prod", "gh-pat"]);
        let secrets: Vec<String> = vault
            .entries
            .iter()
            .map(|e| e.secret.expose().to_string())
            .collect();

        let xml = toast_xml(&vault.due_for_rotation(unix_seconds()));
        for secret in &secrets {
            assert!(!xml.contains(secret), "a secret reached the notification");
        }
        assert!(xml.contains("stripe-prod"), "{xml}");
        assert!(xml.contains("2 keys are due"), "{xml}");
    }

    #[test]
    fn the_toast_xml_escapes_entry_names() {
        // Names are user-chosen and the payload is XML. Without escaping, a key
        // called `Q&A <prod>` either breaks the document or injects markup.
        let vault = overdue_vault(&["Q&A <prod>"]);
        let xml = toast_xml(&vault.due_for_rotation(unix_seconds()));

        assert!(xml.contains("Q&amp;A &lt;prod&gt;"), "{xml}");
        assert!(!xml.contains("<prod>"), "raw markup survived: {xml}");
        assert!(xml.contains("1 key is due for rotation"), "{xml}");

        // The document must still be well formed with the name embedded: every
        // element we wrote is paired, so half of all `<` are closing tags. A
        // stray `<` from an entry name would break the equality.
        assert_eq!(
            xml.matches('<').count(),
            xml.matches("</").count() * 2,
            "unbalanced markup: {xml}"
        );
    }

    #[test]
    fn a_long_list_is_summarised_rather_than_enumerated() {
        let vault = overdue_vault(&["a", "b", "c", "d", "e"]);
        let xml = toast_xml(&vault.due_for_rotation(unix_seconds()));

        assert!(xml.contains("5 keys are due"), "{xml}");
        assert!(xml.contains("and 2 more"), "{xml}");
    }

    #[test]
    fn nothing_due_produces_no_notification() {
        let vault = Vault::new();
        let due = vault.due_for_rotation(unix_seconds());
        assert!(due.is_empty());
        // `show` returns early rather than raising an empty toast.
        assert!(show(&due).is_ok());
    }

    #[test]
    fn the_task_definition_escapes_its_command_path() {
        let xml = task_xml(
            std::path::Path::new(r"C:\Program & Files\keys-notify.exe"),
            "2026-01-01T10:00:00",
        );
        assert!(xml.contains("Program &amp; Files"), "{xml}");
        assert!(
            xml.contains("<Hidden>true</Hidden>"),
            "no console flash: {xml}"
        );
        assert!(
            xml.contains("LeastPrivilege"),
            "must not need elevation: {xml}"
        );
    }

    #[test]
    fn the_task_name_is_namespaced() {
        // A bare name in the root folder is a collision waiting to happen, and
        // `/Delete /TN` must never be able to match somebody else's task.
        assert!(TASK_NAME.contains('\\'), "{TASK_NAME}");
        assert!(TASK_NAME.starts_with("keyforge"));
    }

    #[test]
    fn the_identity_carries_no_version() {
        // A versioned AUMID would orphan the user's notification settings on
        // every upgrade, and must stay equal to the winget PackageIdentifier.
        assert_eq!(AUMID, "ElJoshua08.KeyForge");
        assert!(AUMID.contains('.'), "an AUMID needs at least one dot");
        assert!(
            !AUMID
                .rsplit('.')
                .next()
                .unwrap()
                .starts_with(|c: char| c.is_ascii_digit()),
            "the last segment looks like a version: {AUMID}"
        );
        assert!(!AUMID.contains('!'), "`!` is reserved in an AUMID");
        assert!(!AUMID.contains(' '));
        assert!(AUMID.len() <= 128);
    }
}
