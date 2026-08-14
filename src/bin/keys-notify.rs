//! The rotation notifier, run once a day by a scheduled task.
//!
//! A separate binary from `keys` for exactly one reason: this one is compiled
//! for the Windows subsystem, so waking it from Task Scheduler does not flash a
//! console window on screen. It has no command line and no output — it checks
//! the vault, raises a toast if anything is overdue, and exits.
//!
//! Register it with `keys notifier enable`; remove it with `keys notifier
//! disable`.

#![windows_subsystem = "windows"]

use std::process::ExitCode;

use keyforge::notify;
use keyforge::vault::VaultStore;

fn main() -> ExitCode {
    // Nothing here can report an error to anybody — there is no console and no
    // user watching. A failed check is silent by design; `keys notifier status`
    // is where a person goes to find out whether it is working.
    let Ok(store) = VaultStore::discover() else {
        return ExitCode::FAILURE;
    };

    match notify::check(&store) {
        Ok(_) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
