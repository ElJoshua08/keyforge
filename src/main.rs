//! `keys` — entry point.
//!
//! With no arguments this opens the interactive interface; with a subcommand it
//! runs one shot and exits. Both paths go through the same core in [`keyforge`].

use clap::Parser;

use keyforge::cli::{Cli, run};

fn main() -> std::process::ExitCode {
    // Adopt the app identity before anything can raise a notification. A Start
    // Menu shortcut's identity only applies to the process the shortcut
    // launches, and `keys` is usually typed into a terminal that is already
    // open — so without this a toast would appear unattributed.
    keyforge::notify::set_process_identity();

    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // Errors are printed with their full context chain — `anyhow`'s
            // `{:#}` renders "saving the vault: access denied" rather than
            // leaving you with just the innermost cause.
            eprintln!("error: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
