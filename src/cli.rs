//! The one-shot command line: everything the TUI does, scriptably.
//!
//! Output adapts to where it is going. When stdout is a terminal you get a
//! labelled block with entropy and strength; when it is a pipe you get the bare
//! secret and nothing else, so `keys new random --len 32 > .env` does the
//! obvious thing.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::clip;
use crate::keygen::{
    Alphabet, Classes, GenSpec, Generated, IdKind, KeyKind, KeypairAlgorithm, PassphraseSpec,
    SecureRng, entropy, generate,
};
use crate::search::SearchIndex;
use crate::vault::{Entry, Vault, VaultStore, format_date, store};

#[derive(Parser, Debug)]
#[command(
    name = "keys",
    version,
    about = "Generate and manage secrets locally",
    long_about = "Generate cryptographically strong secrets and keep them in a \
                  DPAPI-sealed local vault.\n\nRun with no arguments to open the \
                  interactive interface."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Use a vault at this path instead of the default.
    #[arg(long, global = true, value_name = "PATH")]
    pub vault: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Generate a new secret.
    New {
        #[command(subcommand)]
        kind: NewCommand,
    },

    /// Retrieve a stored secret.
    Get {
        /// Name, or a unique part of one.
        query: String,

        /// Print the secret instead of a mask.
        #[arg(long)]
        show: bool,

        /// Copy the secret to the clipboard.
        #[arg(long)]
        copy: bool,

        /// Which field to return.
        #[arg(long, value_enum, default_value_t = Field::Secret)]
        field: Field,
    },

    /// List stored keys. Never prints secrets.
    Ls {
        /// Only keys carrying this tag.
        #[arg(long)]
        tag: Option<String>,

        /// Only keys of this kind.
        #[arg(long)]
        kind: Option<KeyKind>,

        /// Emit JSON metadata (still without secrets).
        #[arg(long)]
        json: bool,
    },

    /// Fuzzy-search stored keys by name, tag, or kind.
    Search {
        query: String,

        /// Maximum results to show.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },

    /// Delete a stored key.
    Rm {
        query: String,

        /// Skip the confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },

    /// Write every key, including secrets, to a plaintext JSON file.
    Export {
        #[arg(long, value_name = "PATH")]
        out: PathBuf,

        /// Confirm that you want unencrypted secrets on disk.
        #[arg(long, short)]
        yes: bool,
    },

    /// Merge keys from a JSON file produced by `export`.
    Import {
        path: PathBuf,

        /// Overwrite entries whose name already exists.
        #[arg(long)]
        overwrite: bool,
    },

    /// Show where the vault lives and how it is protected.
    Where,
}

#[derive(Subcommand, Debug)]
pub enum NewCommand {
    /// A random string over a chosen alphabet.
    Random {
        #[arg(long, default_value_t = 32)]
        len: usize,

        /// hex, hex-upper, base32, base64url, alnum, letters, digits, ascii
        #[arg(long, default_value = "base64url")]
        alphabet: Alphabet,

        /// Literal prefix, e.g. `sk_live_`. Adds no entropy.
        #[arg(long)]
        prefix: Option<String>,

        /// Drop easily confused glyphs (0 O 1 l I).
        #[arg(long)]
        no_ambiguous: bool,

        #[command(flatten)]
        save: SaveOpts,
    },

    /// A password, optionally required to mix character classes.
    Password {
        #[arg(long, default_value_t = 20)]
        len: usize,

        #[arg(long, default_value = "ascii")]
        alphabet: Alphabet,

        #[arg(long)]
        no_ambiguous: bool,

        /// Require at least one of each: lowercase, uppercase, digit, symbol.
        #[arg(long)]
        strict: bool,

        #[command(flatten)]
        save: SaveOpts,
    },

    /// A diceware passphrase from the EFF large wordlist.
    Passphrase {
        #[arg(long, default_value_t = 6)]
        words: usize,

        #[arg(long, default_value = "-")]
        sep: String,

        /// Capitalize each word.
        #[arg(long)]
        capitalize: bool,

        /// Append a random digit.
        #[arg(long)]
        digit: bool,

        #[command(flatten)]
        save: SaveOpts,
    },

    /// A structured identifier or seed.
    Id {
        /// uuid-v4, uuid-v7, ulid, nanoid, totp
        #[arg(long, default_value = "uuid-v4")]
        kind: IdKind,

        #[command(flatten)]
        save: SaveOpts,
    },

    /// An asymmetric keypair, in OpenSSH or age format.
    Keypair {
        /// ed25519, rsa-2048, rsa-3072, rsa-4096, age
        #[arg(long, default_value = "ed25519")]
        algo: KeypairAlgorithm,

        #[command(flatten)]
        save: SaveOpts,
    },
}

/// Options shared by every `new` subcommand.
#[derive(Args, Debug, Clone)]
pub struct SaveOpts {
    /// Store the result in the vault under this name.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Store the result. Implied by --name.
    #[arg(long)]
    pub save: bool,

    /// Tag the stored entry. Repeatable.
    #[arg(long, value_name = "TAG")]
    pub tag: Vec<String>,

    /// Note to store alongside the entry.
    #[arg(long)]
    pub note: Option<String>,

    /// Copy the secret to the clipboard.
    #[arg(long)]
    pub copy: bool,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Secret,
    Public,
    Name,
}

pub fn run(cli: Cli) -> Result<()> {
    let store = match &cli.vault {
        Some(path) => VaultStore::at(path),
        None => VaultStore::discover().context("locating the vault")?,
    };

    match cli.command {
        Some(Command::New { kind }) => cmd_new(&store, kind),
        Some(Command::Get {
            query,
            show,
            copy,
            field,
        }) => cmd_get(&store, &query, show, copy, field),
        Some(Command::Ls { tag, kind, json }) => cmd_ls(&store, tag.as_deref(), kind, json),
        Some(Command::Search { query, limit }) => cmd_search(&store, &query, limit),
        Some(Command::Rm { query, yes }) => cmd_rm(&store, &query, yes),
        Some(Command::Export { out, yes }) => cmd_export(&store, &out, yes),
        Some(Command::Import { path, overwrite }) => cmd_import(&store, &path, overwrite),
        Some(Command::Where) => cmd_where(&store),
        // The interactive interface is the default; `Cli::command` is only
        // `None` when no subcommand was given.
        None => crate::tui::run(store),
    }
}

fn cmd_new(store: &VaultStore, kind: NewCommand) -> Result<()> {
    let (spec, opts) = match kind {
        NewCommand::Random {
            len,
            alphabet,
            prefix,
            no_ambiguous,
            save,
        } => (
            GenSpec::Random {
                len,
                alphabet,
                exclude_ambiguous: no_ambiguous,
                prefix,
            },
            save,
        ),
        NewCommand::Password {
            len,
            alphabet,
            no_ambiguous,
            strict,
            save,
        } => (
            GenSpec::Password {
                len,
                alphabet,
                exclude_ambiguous: no_ambiguous,
                classes: if strict {
                    Classes {
                        lower: true,
                        upper: true,
                        digit: true,
                        symbol: true,
                    }
                } else {
                    Classes::default()
                },
            },
            save,
        ),
        NewCommand::Passphrase {
            words,
            sep,
            capitalize,
            digit,
            save,
        } => (
            GenSpec::Passphrase(PassphraseSpec {
                words,
                separator: sep,
                capitalize,
                append_digit: digit,
            }),
            save,
        ),
        NewCommand::Id { kind, save } => (GenSpec::Id(kind), save),
        NewCommand::Keypair { algo, save } => {
            if algo.is_slow() {
                // RSA has to hunt for primes; without this the process looks hung.
                eprintln!("generating an {algo} key, this takes a few seconds…");
            }
            (GenSpec::Keypair(algo), save)
        }
    };

    let mut rng = SecureRng::new()?;
    let generated = generate(&mut rng, &spec)?;

    let stored_as = if opts.save || opts.name.is_some() {
        let name = opts
            .name
            .clone()
            .context("--save needs a --name to store the key under")?;

        let mut vault = store.load().context("loading the vault")?;
        let mut entry = Entry::from_generated(&mut rng, name.clone(), &generated)?;
        entry.tags = opts.tag.clone();
        entry.notes = opts.note.clone().unwrap_or_default();
        vault.add(entry)?;
        store.save(&vault).context("saving the vault")?;
        Some(name)
    } else {
        None
    };

    if opts.copy {
        clip::copy(generated.secret.as_str()).context("copying to the clipboard")?;
    }

    report(&generated, stored_as.as_deref(), opts.copy);
    Ok(())
}

/// Prints a generated secret, adapting to terminal versus pipe.
fn report(generated: &Generated, stored_as: Option<&str>, copied: bool) {
    let mut stdout = std::io::stdout();

    if !stdout.is_terminal() {
        // Piped or redirected: emit the secret alone so it can be consumed
        // directly. Anything else here would corrupt the caller's data.
        let _ = writeln!(stdout, "{}", generated.secret.as_str());
        return;
    }

    println!("{} · {}", generated.kind.name(), generated.detail);
    println!("{}", generated.strength());
    println!();
    println!("  {}", generated.secret.as_str());
    if let Some(public) = &generated.public {
        println!("  {public}");
    }
    println!();

    if let Some(name) = stored_as {
        println!("saved as `{name}`");
    }
    if copied {
        println!("copied to the clipboard (it stays there until overwritten)");
    }
}

fn cmd_get(store: &VaultStore, query: &str, show: bool, copy: bool, field: Field) -> Result<()> {
    let mut vault = store.load().context("loading the vault")?;
    // Cloned so the immutable borrow ends here and `touch` can run below. The
    // clone's secret is zeroized with it.
    let entry = vault.resolve(query)?.clone();

    let value = zeroize::Zeroizing::new(match field {
        Field::Secret => entry.secret.expose().to_string(),
        Field::Name => entry.name.clone(),
        Field::Public => entry
            .public
            .clone()
            .with_context(|| format!("`{}` has no public half", entry.name))?,
    });

    if copy {
        clip::copy(value.as_str()).context("copying to the clipboard")?;
    }

    let piped = !std::io::stdout().is_terminal();
    if piped || show || field != Field::Secret {
        println!("{}", value.as_str());
    } else {
        // Interactive and no --show: describe rather than reveal, so a secret
        // does not land in scrollback by accident.
        println!("{}  {}", entry.name, entry.secret.masked());
        println!("{} · {}", entry.kind.name(), entry.detail);
        println!("{}", entropy::describe(entry.entropy_bits));
        if !copy {
            println!("\nuse --show to print it, or --copy to put it on the clipboard");
        }
    }

    if copy && !piped {
        println!("copied to the clipboard");
    }

    // Recording the read is what makes "recently used" ordering possible; it is
    // the only reason a read touches the file.
    vault.touch(entry.id);
    store.save(&vault).context("recording last use")?;
    Ok(())
}

fn cmd_ls(store: &VaultStore, tag: Option<&str>, kind: Option<KeyKind>, json: bool) -> Result<()> {
    let vault = store.load().context("loading the vault")?;
    let matches: Vec<&Entry> = vault
        .entries
        .iter()
        .filter(|e| tag.is_none_or(|t| e.tags.iter().any(|x| x == t)))
        .filter(|e| kind.is_none_or(|k| e.kind == k))
        .collect();

    if json {
        // Metadata only. Exporting secrets is `export`, which asks first.
        let rows: Vec<serde_json::Value> = matches
            .iter()
            .map(|e| {
                serde_json::json!({
                    "id": e.id,
                    "name": e.name,
                    "kind": e.kind,
                    "detail": e.detail,
                    "entropy_bits": e.entropy_bits,
                    "tags": e.tags,
                    "created_at": e.created_at,
                    "last_used_at": e.last_used_at,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if matches.is_empty() {
        println!("no keys stored yet — try `keys new random --name my-key`");
        return Ok(());
    }

    print_table(&matches);
    Ok(())
}

fn print_table(entries: &[&Entry]) {
    let name_width = entries
        .iter()
        .map(|e| e.name.chars().count())
        .max()
        .unwrap_or(4)
        .max(4);
    let kind_width = entries
        .iter()
        .map(|e| e.kind.name().len())
        .max()
        .unwrap_or(4)
        .max(4);

    println!(
        "{:<name_width$}  {:<kind_width$}  {:<10}  DETAIL",
        "NAME", "KIND", "CREATED"
    );
    for entry in entries {
        println!(
            "{:<name_width$}  {:<kind_width$}  {:<10}  {}",
            entry.name,
            entry.kind.name(),
            format_date(entry.created_at),
            entry.detail,
        );
    }
}

fn cmd_search(store: &VaultStore, query: &str, limit: usize) -> Result<()> {
    let vault = store.load().context("loading the vault")?;
    let mut index = SearchIndex::build(&vault.entries);
    let hits = index.search(query);

    if hits.is_empty() {
        println!("nothing matched `{query}`");
        return Ok(());
    }

    let matches: Vec<&Entry> = hits
        .iter()
        .take(limit)
        .map(|hit| &vault.entries[hit.index])
        .collect();
    print_table(&matches);

    if hits.len() > limit {
        println!("\n… {} more (use --limit)", hits.len() - limit);
    }
    Ok(())
}

fn cmd_rm(store: &VaultStore, query: &str, yes: bool) -> Result<()> {
    let mut vault = store.load().context("loading the vault")?;
    let entry = vault.resolve(query)?;
    let (id, name) = (entry.id, entry.name.clone());

    if !yes && !confirm(&format!("delete `{name}`? this cannot be undone"))? {
        println!("cancelled");
        return Ok(());
    }

    vault.remove(id);
    store.save(&vault).context("saving the vault")?;
    println!("deleted `{name}`");
    Ok(())
}

fn cmd_export(store: &VaultStore, out: &PathBuf, yes: bool) -> Result<()> {
    let vault = store.load().context("loading the vault")?;
    if vault.is_empty() {
        bail!("the vault is empty — nothing to export");
    }

    if !yes {
        println!(
            "This writes {} secret(s) to `{}` in plaintext.\n\
             Anyone who reads that file has your keys, and it is not covered by \
             DPAPI once written.",
            vault.len(),
            out.display()
        );
        if !confirm("continue")? {
            println!("cancelled");
            return Ok(());
        }
    }

    let json = serde_json::to_string_pretty(&vault).context("serializing the vault")?;
    std::fs::write(out, json).with_context(|| format!("writing `{}`", out.display()))?;
    println!(
        "exported {} key(s) to `{}` — delete it once you are done",
        vault.len(),
        out.display()
    );
    Ok(())
}

fn cmd_import(store: &VaultStore, path: &PathBuf, overwrite: bool) -> Result<()> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("reading `{}`", path.display()))?;
    let incoming: Vault =
        serde_json::from_str(&raw).with_context(|| format!("parsing `{}`", path.display()))?;

    let mut vault = store.load().context("loading the vault")?;
    let (mut added, mut replaced, mut skipped) = (0usize, 0usize, 0usize);

    for entry in incoming.entries {
        match vault.by_name(&entry.name).map(|e| e.id) {
            Some(existing) if overwrite => {
                vault.remove(existing);
                vault.add(entry)?;
                replaced += 1;
            }
            Some(_) => skipped += 1,
            None => {
                vault.add(entry)?;
                added += 1;
            }
        }
    }

    store.save(&vault).context("saving the vault")?;
    println!("imported {added} new, replaced {replaced}, skipped {skipped}");
    if skipped > 0 && !overwrite {
        println!("(name collisions were skipped; pass --overwrite to replace them)");
    }
    Ok(())
}

fn cmd_where(store: &VaultStore) -> Result<()> {
    println!("vault:     {}", store.path().display());
    println!("backup:    {}", store.backup_path().display());
    println!("protected: {}", store.sealer_description());
    println!("override:  set {} to relocate", store::VAULT_PATH_ENV);

    match store.load() {
        Ok(vault) if store.exists() => println!("entries:   {}", vault.len()),
        Ok(_) => println!("entries:   none yet"),
        Err(e) => println!("entries:   unreadable ({e})"),
    }
    Ok(())
}

fn confirm(prompt: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("`{prompt}` needs confirmation, but stdin is not a terminal — pass --yes");
    }

    print!("{prompt}? [y/N] ");
    std::io::stdout().flush()?;

    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_tree_is_valid() {
        // Catches conflicting flags, duplicate short options, and bad defaults
        // at test time rather than on first run.
        Cli::command().debug_assert();
    }

    #[test]
    fn defaults_match_the_documented_behaviour() {
        let cli = Cli::try_parse_from(["keys", "new", "random"]).unwrap();
        match cli.command {
            Some(Command::New {
                kind: NewCommand::Random { len, alphabet, .. },
            }) => {
                assert_eq!(len, 32);
                assert_eq!(alphabet, Alphabet::Base64Url);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
    }

    #[test]
    fn no_subcommand_means_the_interactive_interface() {
        let cli = Cli::try_parse_from(["keys"]).unwrap();
        assert!(cli.command.is_none());
    }

    #[test]
    fn alphabet_and_id_kind_parse_from_flags() {
        let cli = Cli::try_parse_from(["keys", "new", "random", "--alphabet", "hex"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::New {
                kind: NewCommand::Random {
                    alphabet: Alphabet::Hex,
                    ..
                }
            })
        ));

        let cli = Cli::try_parse_from(["keys", "new", "id", "--kind", "uuid-v7"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::New {
                kind: NewCommand::Id {
                    kind: IdKind::UuidV7,
                    ..
                }
            })
        ));
    }

    #[test]
    fn an_unknown_alphabet_is_rejected_with_a_helpful_message() {
        let err = Cli::try_parse_from(["keys", "new", "random", "--alphabet", "rot13"])
            .unwrap_err()
            .to_string();
        assert!(err.contains("rot13"), "{err}");
    }

    #[test]
    fn save_options_are_available_on_every_new_subcommand() {
        for args in [
            vec!["keys", "new", "random", "--name", "a"],
            vec!["keys", "new", "password", "--name", "a"],
            vec!["keys", "new", "passphrase", "--name", "a"],
            vec!["keys", "new", "id", "--name", "a"],
        ] {
            assert!(Cli::try_parse_from(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn the_vault_flag_is_global() {
        let cli = Cli::try_parse_from(["keys", "--vault", "C:/tmp/v.bin", "ls"]).unwrap();
        assert_eq!(cli.vault, Some(PathBuf::from("C:/tmp/v.bin")));

        // ...and accepted after the subcommand too.
        let cli = Cli::try_parse_from(["keys", "ls", "--vault", "C:/tmp/v.bin"]).unwrap();
        assert_eq!(cli.vault, Some(PathBuf::from("C:/tmp/v.bin")));
    }
}
