//! keyforge — a local secret generator and vault.
//!
//! The crate is split so the TUI and the CLI drive exactly the same core:
//!
//! - [`keygen`] turns a request into a secret, using OS entropy and nothing else.
//! - [`vault`] stores those secrets, sealed with Windows DPAPI.
//! - [`search`] ranks entries by metadata — never by their contents.
//! - [`prompt`] reads a secret the user supplies, without it touching argv.
//! - [`notify`] raises a Windows toast when a key is overdue for rotation.
//! - [`cli`] and [`tui`] are the two front ends, both driving the modules above.
//!
//! Nothing here logs, prints, or transmits secret material. Generated secrets
//! live in [`zeroize::Zeroizing`] buffers and are wiped when dropped.
//!
//! (The module is `keygen` rather than the more obvious `gen` because `gen` is a
//! reserved keyword in edition 2024.)

pub mod cli;
pub mod clip;
pub mod keygen;
pub mod notify;
pub mod prompt;
pub mod search;
pub mod tui;
pub mod vault;

pub use keygen::{GenError, GenSpec, Generated, KeyKind, SecureRng, generate};
pub use vault::{Entry, Vault, VaultError, VaultStore};
