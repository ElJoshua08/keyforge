//! `keys` — entry point.
//!
//! With no arguments this opens the interactive interface; with a subcommand it
//! runs one shot and exits. Both paths go through the same core in [`keyforge`].

use clap::Parser;

use keyforge::cli::{Cli, run};

fn main() -> std::process::ExitCode {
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
