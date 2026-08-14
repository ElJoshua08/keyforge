//! Reading a secret the user supplies, without leaving it anywhere.
//!
//! There is deliberately no `--secret`, `--value`, `--token` or `--password`
//! flag anywhere in keyforge, and there never should be. A secret passed as a
//! command-line argument lands in the shell's history file, in the command-line
//! column of Task Manager and `Get-CimInstance Win32_Process`, and in whatever
//! the parent process happens to log about what it spawned. None of those are
//! places a credential can be taken back out of.
//!
//! So a supplied secret arrives one of two ways: piped in, or typed at a prompt
//! that does not echo. Which one is chosen by where stdin points, the same
//! predicate [`crate::cli`] already uses to decide whether it can ask a
//! question.
//!
//! Built on `crossterm`, which the TUI already depends on, rather than adding a
//! password-prompt crate for forty lines of key handling.

use std::io::{IsTerminal, Read, Write};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error)]
pub enum PromptError {
    #[error("the two entries did not match — nothing was stored")]
    Mismatch,

    #[error("cancelled")]
    Cancelled,

    #[error("an empty secret is not a secret")]
    Empty,

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Restores the terminal when it goes out of scope.
///
/// The sharpest edge in this module. Raw mode turns off echo and line editing;
/// a `?` or a panic between enabling it and disabling it again would hand the
/// user back a shell that shows nothing they type. Tying the restore to a drop
/// means every exit path is covered, including the ones that have not been
/// written yet — the same reasoning behind `ratatui::run` installing a panic
/// hook for the TUI.
struct RawGuard;

impl RawGuard {
    fn enter() -> Result<Self, PromptError> {
        enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
    }
}

/// Reads a secret, choosing its source from where stdin points.
///
/// - stdin is a terminal: a prompt that echoes nothing, optionally confirmed by
///   retyping.
/// - stdin is a pipe or a file: all of it, minus one trailing line ending. No
///   prompt is written and no confirmation asked, because nobody is there to
///   answer.
///
/// `force_stdin` takes the piped branch either way, so a script behaves the same
/// however it was invoked.
pub fn read_secret(
    label: &str,
    confirm: bool,
    force_stdin: bool,
) -> Result<Zeroizing<String>, PromptError> {
    if force_stdin || !std::io::stdin().is_terminal() {
        return read_piped();
    }

    let first = read_masked(label)?;
    if confirm {
        let again = read_masked(&format!("{label} (again)"))?;
        // Both values are already in our own memory, so there is no timing
        // oracle to worry about here.
        if first.as_str() != again.as_str() {
            return Err(PromptError::Mismatch);
        }
    }
    Ok(first)
}

fn read_piped() -> Result<Zeroizing<String>, PromptError> {
    let mut raw = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut raw)?;
    from_piped(&raw)
}

/// The half of the piped path with no terminal in it, so it can be tested.
///
/// Strips exactly one trailing line ending and nothing else. It deliberately
/// does not trim: a secret may legitimately begin or end with a space, and
/// silently storing a different value than the one supplied is worse than
/// storing an awkward one.
pub fn from_piped(raw: &str) -> Result<Zeroizing<String>, PromptError> {
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);

    if trimmed.is_empty() {
        return Err(PromptError::Empty);
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

/// One no-echo line, read straight from key events.
///
/// Nothing is echoed — not even a `*` per character. That matches `sudo` and
/// `ssh`, and follows the same reasoning as `SecretString::masked`: the length
/// of a secret is itself worth not showing to somebody standing behind you.
fn read_masked(label: &str) -> Result<Zeroizing<String>, PromptError> {
    // On stderr, never stdout, so a caller redirecting stdout still gets clean
    // data and not a prompt wedged into the middle of it.
    eprint!("{label}: ");
    std::io::stderr().flush()?;

    let _raw = RawGuard::enter();
    let mut buffer = Zeroizing::new(String::new());

    loop {
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            // Under raw mode Ctrl-C arrives as a key event rather than a signal.
            // Without this arm the prompt cannot be left at all.
            KeyCode::Char('c') if ctrl => {
                eprintln!("\r");
                return Err(PromptError::Cancelled);
            }
            KeyCode::Esc => {
                eprintln!("\r");
                return Err(PromptError::Cancelled);
            }
            KeyCode::Char('u') if ctrl => {
                // `String::clear` truncates without wiping. A line the user
                // deliberately cleared should actually be gone.
                buffer.zeroize();
                buffer.clear();
            }
            KeyCode::Backspace => {
                buffer.pop();
            }
            KeyCode::Enter => {
                eprintln!("\r");
                break;
            }
            KeyCode::Char(c) if !ctrl => buffer.push(c),
            _ => {}
        }
    }

    if buffer.is_empty() {
        return Err(PromptError::Empty);
    }
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn piped_input_strips_exactly_one_trailing_newline() {
        assert_eq!(from_piped("value\n").unwrap().as_str(), "value");
        assert_eq!(from_piped("value\r\n").unwrap().as_str(), "value");
        assert_eq!(from_piped("value").unwrap().as_str(), "value");
        assert_eq!(
            from_piped("value\n\n").unwrap().as_str(),
            "value\n",
            "only the line ending the shell added should come off"
        );
    }

    #[test]
    fn piped_input_is_not_trimmed() {
        // A leading or trailing space can be part of the credential. Quietly
        // storing a different value than the one supplied is the worst kind of
        // helpful.
        assert_eq!(from_piped("  spaced  ").unwrap().as_str(), "  spaced  ");
        assert_eq!(from_piped("\ttabbed\n").unwrap().as_str(), "\ttabbed");
    }

    #[test]
    fn a_multi_line_piped_secret_survives_verbatim() {
        // `keys add deploy-key --stdin < id_ed25519` has to work.
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1r\nZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n";
        assert_eq!(
            from_piped(pem).unwrap().as_str(),
            pem.strip_suffix('\n').unwrap()
        );
    }

    #[test]
    fn an_empty_piped_secret_is_rejected() {
        for raw in ["", "\n", "\r\n"] {
            assert!(
                matches!(from_piped(raw), Err(PromptError::Empty)),
                "{raw:?} was accepted"
            );
        }
    }
}
