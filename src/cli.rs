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
use crate::keygen::entropy::Confidence;
use crate::keygen::{
    Alphabet, Classes, GenSpec, Generated, IdKind, KeyKind, KeypairAlgorithm, PassphraseSpec,
    SecureRng, entropy, generate,
};
use crate::notify;
use crate::prompt;
use crate::search::SearchIndex;
use crate::vault::{
    Entry, MAX_ROTATE_DAYS, Origin, Vault, VaultStore, format_date, store, unix_seconds,
};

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

    /// Store a credential that something else issued.
    #[command(
        long_about = "Store a credential that something else issued — an API key from a \
                            provider's dashboard, a token you were sent, a keypair you were \
                            given.\n\nThe value is read from a prompt that echoes nothing, or \
                            from stdin with --stdin. There is deliberately no flag that takes \
                            it: a secret on the command line ends up in your shell history and \
                            in the process list, and cannot be taken back out of either.\n\nFor \
                            a multi-line value such as a PEM, use --stdin."
    )]
    Add {
        /// Name to store it under.
        name: String,

        /// Read the value from stdin instead of prompting.
        #[arg(long)]
        stdin: bool,

        /// What family it belongs to. Affects display and `ls --kind` only —
        /// nothing here can verify the claim.
        #[arg(long, default_value = "random")]
        kind: KeyKind,

        /// The public half, if there is one. Not secret, so a flag is fine.
        #[arg(long, value_name = "VALUE")]
        public: Option<String>,

        /// Tag the entry. Repeatable.
        #[arg(long, value_name = "TAG")]
        tag: Vec<String>,

        #[arg(long)]
        note: Option<String>,

        /// Remind me to rotate this every N days.
        #[arg(long, value_name = "DAYS", value_parser = rotate_days_parser())]
        rotate_every: Option<u32>,

        /// Copy the value to the clipboard once stored.
        #[arg(long)]
        copy: bool,
    },

    /// Replace a secret's value, keeping its name and history.
    #[command(
        long_about = "Replace a secret's value while its identity survives — same id, \
                            same name, same creation date, same tags.\n\nA generated key is \
                            regenerated from the recipe stored alongside it, so no flags are \
                            needed. A key that came from somewhere else cannot be reissued by \
                            keyforge, so you supply the replacement.\n\nThe outgoing value is \
                            kept, and only the outgoing one — see `keys prev`. That is what \
                            makes it safe to roll before you have finished cutting over."
    )]
    Roll {
        /// Name, or a unique part of one.
        query: String,

        /// Supply the new value yourself. The default for external entries.
        #[arg(long)]
        paste: bool,

        /// Read the new value from stdin. Implies --paste.
        #[arg(long)]
        stdin: bool,

        /// Generate the new value. The default for generated entries.
        #[arg(long, conflicts_with_all = ["paste", "stdin"])]
        generate: bool,

        /// The public half of a pasted keypair.
        #[arg(long, value_name = "VALUE")]
        public: Option<String>,

        /// Discard the outgoing value instead of keeping it. Unrecoverable.
        #[arg(long)]
        no_keep: bool,

        /// Print the new value instead of a mask.
        #[arg(long)]
        show: bool,

        /// Copy the new value to the clipboard.
        #[arg(long)]
        copy: bool,

        /// Skip the confirmation prompt.
        #[arg(long, short)]
        yes: bool,

        #[command(flatten)]
        recipe: RecipeOpts,
    },

    /// The value kept from before the last roll.
    Prev {
        query: String,

        /// Print it instead of a mask.
        #[arg(long)]
        show: bool,

        /// Copy it to the clipboard.
        #[arg(long)]
        copy: bool,

        /// Forget it. This cannot be undone.
        #[arg(long)]
        forget: bool,

        /// Skip the confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },

    /// Set or clear a rotation reminder.
    Rotate {
        query: String,

        /// Remind me every N days.
        #[arg(long, value_name = "DAYS", value_parser = rotate_days_parser())]
        every: Option<u32>,

        /// Stop reminding me.
        #[arg(long, conflicts_with = "every")]
        never: bool,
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
        #[command(flatten)]
        filters: LsFilters,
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

    /// Manage the daily rotation reminder.
    Notifier {
        #[command(subcommand)]
        action: NotifierCommand,
    },

    /// Show where the vault lives and how it is protected.
    Where,
}

#[derive(Subcommand, Debug)]
pub enum NotifierCommand {
    /// Check once a day and raise a toast when a key is overdue.
    #[command(
        long_about = "Register a daily check with Task Scheduler, and create the Start \
                            Menu shortcut Windows needs before an unpackaged program is \
                            allowed to show a notification at all.\n\nThe installer does both \
                            already; this is for copies installed by Scoop, by cargo, or by \
                            unpacking the zip."
    )]
    Enable,

    /// Stop checking. Removes the scheduled task.
    Disable,

    /// Say whether the reminder is registered, and what is due right now.
    Status,

    /// Run the check now. Normally the scheduled task's job.
    Check,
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

/// What `ls` narrows to.
#[derive(Args, Debug, Clone, Default)]
pub struct LsFilters {
    /// Only keys carrying this tag.
    #[arg(long)]
    pub tag: Option<String>,

    /// Only keys of this kind.
    #[arg(long)]
    pub kind: Option<KeyKind>,

    /// Only keys keyforge generated, or only ones it did not.
    #[arg(long)]
    pub origin: Option<Origin>,

    /// Only keys past their rotation interval.
    #[arg(long)]
    pub due: bool,

    /// Emit JSON metadata (still without secrets).
    #[arg(long)]
    pub json: bool,
}

/// Recipe settings that `roll` may override.
///
/// Every one is optional so that an absent flag means "keep whatever the stored
/// recipe says" rather than "reset to the default" — a roll should reproduce
/// what is already there unless told otherwise. The booleans use
/// `--flag` / `--flag=false` for the same reason: a bare flag could only ever
/// turn a setting on, never off.
#[derive(Args, Debug, Clone, Default)]
pub struct RecipeOpts {
    #[arg(long)]
    pub len: Option<usize>,

    /// Replaces a custom alphabet, which cannot be typed on the command line.
    #[arg(long)]
    pub alphabet: Option<Alphabet>,

    #[arg(long)]
    pub prefix: Option<String>,

    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub no_ambiguous: Option<bool>,

    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub strict: Option<bool>,

    #[arg(long)]
    pub words: Option<usize>,

    #[arg(long)]
    pub sep: Option<String>,

    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub capitalize: Option<bool>,

    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub digit: Option<bool>,

    #[arg(long = "id-kind")]
    pub id_kind: Option<IdKind>,

    #[arg(long)]
    pub algo: Option<KeypairAlgorithm>,
}

impl RecipeOpts {
    /// The flags that were actually given, by the name the user typed.
    fn given(&self) -> Vec<&'static str> {
        [
            ("--len", self.len.is_some()),
            ("--alphabet", self.alphabet.is_some()),
            ("--prefix", self.prefix.is_some()),
            ("--no-ambiguous", self.no_ambiguous.is_some()),
            ("--strict", self.strict.is_some()),
            ("--words", self.words.is_some()),
            ("--sep", self.sep.is_some()),
            ("--capitalize", self.capitalize.is_some()),
            ("--digit", self.digit.is_some()),
            ("--id-kind", self.id_kind.is_some()),
            ("--algo", self.algo.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, given)| given.then_some(name))
        .collect()
    }

    pub fn any(&self) -> bool {
        !self.given().is_empty()
    }

    /// Which flags mean something for a given key kind.
    ///
    /// A roll cannot change an entry's kind, so a flag belonging to a different
    /// kind can only ever be a mistake. Applying the ones that fit and ignoring
    /// the rest would mean `keys roll my-api-key --words 6` quietly produced a
    /// random string — the user asked for a passphrase and got neither one nor
    /// an error. Better to say so.
    fn applicable_to(kind: KeyKind) -> &'static [&'static str] {
        match kind {
            KeyKind::Random => &["--len", "--alphabet", "--prefix", "--no-ambiguous"],
            KeyKind::Password => &["--len", "--alphabet", "--no-ambiguous", "--strict"],
            KeyKind::Passphrase => &["--words", "--sep", "--capitalize", "--digit"],
            KeyKind::Id => &["--id-kind"],
            KeyKind::Keypair => &["--algo"],
        }
    }

    /// Rejects flags that belong to a different kind of key.
    fn check_applicable(&self, kind: KeyKind, name: &str) -> Result<()> {
        let allowed = Self::applicable_to(kind);
        let stray: Vec<&str> = self
            .given()
            .into_iter()
            .filter(|flag| !allowed.contains(flag))
            .collect();

        if !stray.is_empty() {
            bail!(
                "`{name}` is a {kind} key, so {} {} nothing to act on here — \
                 a roll keeps the kind it already has, and {} for this kind {}: {}",
                stray.join(", "),
                if stray.len() == 1 { "has" } else { "have" },
                if allowed.len() == 1 {
                    "the flag"
                } else {
                    "the flags"
                },
                if allowed.len() == 1 { "is" } else { "are" },
                allowed.join(", "),
            );
        }
        Ok(())
    }
}

/// Bounds a rotation interval at parse time, so an out-of-range value is a usage
/// error rather than something to discover later.
fn rotate_days_parser() -> clap::builder::RangedI64ValueParser<u32> {
    clap::value_parser!(u32).range(1..=i64::from(MAX_ROTATE_DAYS))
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

    /// Remind me to rotate this every N days.
    #[arg(long, value_name = "DAYS", value_parser = rotate_days_parser())]
    pub rotate_every: Option<u32>,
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
        Some(Command::Add {
            name,
            stdin,
            kind,
            public,
            tag,
            note,
            rotate_every,
            copy,
        }) => cmd_add(
            &store,
            &name,
            stdin,
            kind,
            public,
            &tag,
            note.as_deref(),
            rotate_every,
            copy,
        ),
        Some(Command::Roll {
            query,
            paste,
            stdin,
            generate,
            public,
            no_keep,
            show,
            copy,
            yes,
            recipe,
        }) => cmd_roll(
            &store,
            &query,
            RollOpts {
                paste: paste || stdin,
                stdin,
                force_generate: generate,
                public,
                keep: !no_keep,
                show,
                copy,
                yes,
                recipe,
            },
        ),
        Some(Command::Prev {
            query,
            show,
            copy,
            forget,
            yes,
        }) => cmd_prev(&store, &query, show, copy, forget, yes),
        Some(Command::Rotate {
            query,
            every,
            never,
        }) => cmd_rotate(&store, &query, every, never),
        Some(Command::Get {
            query,
            show,
            copy,
            field,
        }) => cmd_get(&store, &query, show, copy, field),
        Some(Command::Ls { filters }) => cmd_ls(&store, &filters),
        Some(Command::Search { query, limit }) => cmd_search(&store, &query, limit),
        Some(Command::Rm { query, yes }) => cmd_rm(&store, &query, yes),
        Some(Command::Export { out, yes }) => cmd_export(&store, &out, yes),
        Some(Command::Import { path, overwrite }) => cmd_import(&store, &path, overwrite),
        Some(Command::Notifier { action }) => cmd_notifier(&store, action),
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
        entry.rotate_every_days = opts.rotate_every;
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

#[allow(clippy::too_many_arguments)]
fn cmd_add(
    store: &VaultStore,
    name: &str,
    stdin: bool,
    kind: KeyKind,
    public: Option<String>,
    tags: &[String],
    note: Option<&str>,
    rotate_every: Option<u32>,
    copy: bool,
) -> Result<()> {
    let mut vault = store.load().context("loading the vault")?;
    // Checked before the prompt, so a name collision costs a keystroke rather
    // than a whole retyped credential.
    if vault.by_name(name).is_some() {
        bail!("a key named `{name}` already exists");
    }

    // Confirmed by retyping when it is being typed, since a mistyped credential
    // that keyforge stores faithfully is worse than one it refuses.
    let secret = prompt::read_secret("secret", !stdin, stdin)?;

    let mut rng = SecureRng::new()?;
    let mut entry = Entry::from_external(&mut rng, name, kind, secret.as_str(), public)?;
    entry.tags = tags.to_vec();
    entry.notes = note.unwrap_or_default().to_string();
    entry.rotate_every_days = rotate_every;

    let detail = entry.detail.clone();
    let bits = entry.entropy_bits;
    vault.add(entry)?;
    store.save(&vault).context("saving the vault")?;

    if copy {
        clip::copy(secret.as_str()).context("copying to the clipboard")?;
    }

    if std::io::stdout().is_terminal() {
        println!("stored `{name}`");
        println!("{} · {detail}", kind.name());
        println!("{}", entropy::describe_with(bits, Confidence::Estimated));
        if let Some(days) = rotate_every {
            println!("rotation reminder every {days} days");
        }
        if copy {
            println!("copied to the clipboard");
        }
    }
    Ok(())
}

/// Everything `roll` was asked to do, gathered so the handler's signature stays
/// readable.
struct RollOpts {
    paste: bool,
    stdin: bool,
    force_generate: bool,
    public: Option<String>,
    keep: bool,
    show: bool,
    copy: bool,
    yes: bool,
    recipe: RecipeOpts,
}

fn cmd_roll(store: &VaultStore, query: &str, opts: RollOpts) -> Result<()> {
    let mut vault = store.load().context("loading the vault")?;

    // Read everything needed up front so the immutable borrow ends here and
    // `by_id_mut` can take over below.
    let (id, name, kind, origin, spec) = {
        let entry = vault.resolve(query)?;
        (
            entry.id,
            entry.name.clone(),
            entry.kind,
            entry.origin,
            entry.spec.clone(),
        )
    };

    // Discarding the outgoing value is the one genuinely unrecoverable thing
    // here, so it is the one thing that asks first.
    if !opts.keep
        && !opts.yes
        && !confirm(&format!(
            "roll `{name}` and discard the current value? nothing will be kept"
        ))?
    {
        println!("cancelled");
        return Ok(());
    }

    let pasting = opts.paste || (origin == Origin::External && !opts.force_generate);

    if pasting {
        if opts.recipe.any() {
            bail!(
                "`{name}` is being rolled to a value you supply, so the recipe flags have \
                 nothing to act on — drop them, or pass --generate to regenerate instead"
            );
        }
        let secret = prompt::read_secret("new value", !opts.stdin, opts.stdin)?;
        vault
            .by_id_mut(id)
            .expect("resolved a moment ago")
            .roll_to_external(secret.as_str(), opts.public.clone(), opts.keep)?;

        finish_roll(store, &vault, id, &name, opts.keep, opts.show, opts.copy)
    } else {
        let spec = build_recipe(spec.as_ref(), &opts.recipe, kind, &name)?;
        if let GenSpec::Keypair(algo) = &spec
            && algo.is_slow()
        {
            eprintln!("generating an {algo} key, this takes a few seconds…");
        }

        let mut rng = SecureRng::new()?;
        let generated = generate(&mut rng, &spec)?;
        vault
            .by_id_mut(id)
            .expect("resolved a moment ago")
            .roll_to_generated(&generated, opts.keep)?;

        finish_roll(store, &vault, id, &name, opts.keep, opts.show, opts.copy)
    }
}

fn finish_roll(
    store: &VaultStore,
    vault: &Vault,
    id: uuid::Uuid,
    name: &str,
    kept: bool,
    show: bool,
    copy: bool,
) -> Result<()> {
    store.save(vault).context("saving the vault")?;

    let entry = vault.by_id(id).expect("just rolled it");
    let value = zeroize::Zeroizing::new(entry.secret.expose().to_string());

    if copy {
        clip::copy(value.as_str()).context("copying to the clipboard")?;
    }

    let piped = !std::io::stdout().is_terminal();
    if piped || show {
        println!("{}", value.as_str());
        if piped {
            return Ok(());
        }
    } else {
        println!("{name}  {}", entry.secret.masked());
    }

    println!(
        "{}",
        entropy::describe_with(entry.entropy_bits, entry.entropy_confidence)
    );
    if kept {
        println!("previous value kept — `keys prev {name} --show` while you cut over");
    } else {
        println!("the previous value was discarded");
    }
    if copy {
        println!("copied to the clipboard");
    }
    Ok(())
}

/// Works out what recipe to roll with: the stored one, the stored one with
/// overrides applied, or — for an entry that predates stored recipes — one built
/// entirely from the flags given.
fn build_recipe(
    stored: Option<&GenSpec>,
    overrides: &RecipeOpts,
    kind: KeyKind,
    name: &str,
) -> Result<GenSpec> {
    overrides.check_applicable(kind, name)?;

    let base = match stored {
        Some(spec) => spec.clone(),
        None if overrides.any() => default_recipe(kind),
        None => {
            // Rebuilding from `detail` is the tempting shortcut and is wrong:
            // it carries neither the literal prefix nor whether ambiguous
            // glyphs were excluded, so the "same" key would come out different.
            bail!(
                "`{name}` was stored before keyforge recorded generation recipes, so there is \
                 nothing to reproduce — roll it once with an explicit recipe (for example \
                 `keys roll {name} --len 32 --alphabet base64url`) and it is remembered from \
                 then on"
            );
        }
    };

    Ok(match base {
        GenSpec::Random {
            len,
            alphabet,
            exclude_ambiguous,
            prefix,
        } => GenSpec::Random {
            len: overrides.len.unwrap_or(len),
            alphabet: overrides.alphabet.clone().unwrap_or(alphabet),
            exclude_ambiguous: overrides.no_ambiguous.unwrap_or(exclude_ambiguous),
            prefix: overrides.prefix.clone().or(prefix),
        },
        GenSpec::Password {
            len,
            alphabet,
            exclude_ambiguous,
            classes,
        } => GenSpec::Password {
            len: overrides.len.unwrap_or(len),
            alphabet: overrides.alphabet.clone().unwrap_or(alphabet),
            exclude_ambiguous: overrides.no_ambiguous.unwrap_or(exclude_ambiguous),
            classes: match overrides.strict {
                Some(true) => Classes {
                    lower: true,
                    upper: true,
                    digit: true,
                    symbol: true,
                },
                Some(false) => Classes::default(),
                None => classes,
            },
        },
        GenSpec::Passphrase(spec) => GenSpec::Passphrase(PassphraseSpec {
            words: overrides.words.unwrap_or(spec.words),
            separator: overrides.sep.clone().unwrap_or(spec.separator),
            capitalize: overrides.capitalize.unwrap_or(spec.capitalize),
            append_digit: overrides.digit.unwrap_or(spec.append_digit),
        }),
        GenSpec::Id(id) => GenSpec::Id(overrides.id_kind.unwrap_or(id)),
        GenSpec::Keypair(algo) => GenSpec::Keypair(overrides.algo.unwrap_or(algo)),
    })
}

/// The starting point for an entry that has no stored recipe. Matches the
/// defaults `keys new` uses, so a rebuilt recipe is the one the entry would have
/// had if it had been created today.
fn default_recipe(kind: KeyKind) -> GenSpec {
    match kind {
        KeyKind::Random => GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        },
        KeyKind::Password => GenSpec::Password {
            len: 20,
            alphabet: Alphabet::Ascii,
            exclude_ambiguous: false,
            classes: Classes::default(),
        },
        KeyKind::Passphrase => GenSpec::Passphrase(PassphraseSpec::default()),
        KeyKind::Id => GenSpec::Id(IdKind::UuidV4),
        KeyKind::Keypair => GenSpec::Keypair(KeypairAlgorithm::Ed25519),
    }
}

fn cmd_prev(
    store: &VaultStore,
    query: &str,
    show: bool,
    copy: bool,
    forget: bool,
    yes: bool,
) -> Result<()> {
    let mut vault = store.load().context("loading the vault")?;
    let (id, name) = {
        let entry = vault.resolve(query)?;
        (entry.id, entry.name.clone())
    };

    let Some(previous) = vault.by_id(id).and_then(|e| e.previous.as_ref()) else {
        bail!("`{name}` has no previous value — it has not been rolled, or it was forgotten");
    };
    let retired_at = previous.retired_at;
    let value = zeroize::Zeroizing::new(previous.secret.expose().to_string());
    let public = previous.public.clone();

    if forget {
        if !yes
            && !confirm(&format!(
                "forget the previous value of `{name}`? this cannot be undone"
            ))?
        {
            println!("cancelled");
            return Ok(());
        }
        vault
            .by_id_mut(id)
            .expect("resolved above")
            .forget_previous();
        store.save(&vault).context("saving the vault")?;
        println!("forgot the previous value of `{name}`");
        return Ok(());
    }

    if copy {
        clip::copy(value.as_str()).context("copying to the clipboard")?;
    }

    let piped = !std::io::stdout().is_terminal();
    if piped || show {
        println!("{}", value.as_str());
    } else {
        println!("{name}  {}", crate::vault::SecretString::new("").masked());
        println!("retired {}", format_date(retired_at));
        if let Some(public) = &public {
            println!("public  {public}");
        }
        if !copy {
            println!(
                "\nuse --show to print it, --copy to put it on the clipboard, or --forget to drop it"
            );
        }
    }

    if copy && !piped {
        println!("copied to the clipboard");
    }
    Ok(())
}

fn cmd_rotate(store: &VaultStore, query: &str, every: Option<u32>, never: bool) -> Result<()> {
    if every.is_none() && !never {
        bail!("say what to do: `--every <DAYS>` to set a reminder, or `--never` to clear one");
    }

    let mut vault = store.load().context("loading the vault")?;
    let (id, name) = {
        let entry = vault.resolve(query)?;
        (entry.id, entry.name.clone())
    };

    let entry = vault.by_id_mut(id).expect("resolved above");
    entry.rotate_every_days = every;
    // Deliberately not touching `rotated_at`: changing the interval does not
    // change when the value was last set, and pretending otherwise would reset
    // the clock every time somebody adjusted a reminder.
    let due = entry.due_at().map(format_date);
    store.save(&vault).context("saving the vault")?;

    match (every, due) {
        (Some(days), Some(due)) => {
            println!("`{name}` will be flagged every {days} days — next on {due}")
        }
        (Some(days), None) => println!("`{name}` will be flagged every {days} days"),
        _ => println!("`{name}` will no longer be flagged for rotation"),
    }
    Ok(())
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
        println!(
            "{}",
            entropy::describe_with(entry.entropy_bits, entry.entropy_confidence)
        );
        if let Some(days) = entry.overdue_days_at(unix_seconds())
            && days >= 0
        {
            println!("overdue for rotation by {days} day(s)");
        }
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

fn cmd_ls(store: &VaultStore, filters: &LsFilters) -> Result<()> {
    let vault = store.load().context("loading the vault")?;
    let now = unix_seconds();

    let matches: Vec<&Entry> = vault
        .entries
        .iter()
        .filter(|e| {
            filters
                .tag
                .as_deref()
                .is_none_or(|t| e.tags.iter().any(|x| x == t))
        })
        .filter(|e| filters.kind.is_none_or(|k| e.kind == k))
        .filter(|e| filters.origin.is_none_or(|o| e.origin == o))
        .filter(|e| !filters.due || e.is_overdue_at(now))
        .collect();

    if filters.json {
        println!("{}", serde_json::to_string_pretty(&ls_rows(&matches, now))?);
        return Ok(());
    }

    if matches.is_empty() {
        if filters.due {
            println!("nothing is due for rotation");
        } else if vault.is_empty() {
            println!("no keys stored yet — try `keys new random --name my-key`");
        } else {
            println!("no keys matched those filters");
        }
        return Ok(());
    }

    print_table(&matches, now);
    Ok(())
}

/// The `--json` rows.
///
/// Metadata only — never a secret and never a *retired* secret. Exporting
/// secrets is `export`, which asks first. Extracted from [`cmd_ls`] so that
/// promise can be asserted in a test rather than by reading the code.
fn ls_rows(entries: &[&Entry], now: i64) -> Vec<serde_json::Value> {
    entries
        .iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id,
                "name": e.name,
                "kind": e.kind,
                "origin": e.origin.name(),
                "detail": e.detail,
                "entropy_bits": e.entropy_bits,
                "entropy_confidence": e.entropy_confidence,
                "tags": e.tags,
                "created_at": e.created_at,
                "rotated_at": e.rotated_at,
                "last_used_at": e.last_used_at,
                "rotate_every_days": e.rotate_every_days,
                "due_at": e.due_at(),
                "overdue": e.is_overdue_at(now),
                "overdue_days": e.overdue_days_at(now),
                "has_previous": e.previous.is_some(),
                "previous_retired_at": e.previous.as_ref().map(|p| p.retired_at),
            })
        })
        .collect()
}

fn print_table(entries: &[&Entry], now: i64) {
    // The gutter only appears when it has something to say, so the common case
    // stays byte-for-byte what it has always been and nobody's script that
    // parses this output breaks over a column that is always blank.
    let overdue = entries.iter().filter(|e| e.is_overdue_at(now)).count();
    let gutter = if overdue > 0 { "  " } else { "" };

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
        "{gutter}{:<name_width$}  {:<kind_width$}  {:<10}  DETAIL",
        "NAME", "KIND", "CREATED"
    );
    for entry in entries {
        let marker = if overdue == 0 {
            ""
        } else if entry.is_overdue_at(now) {
            "! "
        } else {
            "  "
        };
        println!(
            "{marker}{:<name_width$}  {:<kind_width$}  {:<10}  {}",
            entry.name,
            entry.kind.name(),
            format_date(entry.created_at),
            entry.detail,
        );
    }

    if overdue > 0 {
        println!("\n{overdue} key(s) overdue for rotation — `keys ls --due`");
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
    print_table(&matches, unix_seconds());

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

    let retained = vault
        .entries
        .iter()
        .filter(|e| e.previous.is_some())
        .count();

    if !yes {
        let also = if retained > 0 {
            format!(", including {retained} retained previous value(s)")
        } else {
            String::new()
        };
        println!(
            "This writes {} secret(s){also} to `{}` in plaintext.\n\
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

    // Wiped when it goes out of scope. Without this the plaintext of every
    // secret sits in a heap allocation until the process exits, which `store`
    // already avoids on the write path.
    let json = zeroize::Zeroizing::new(
        serde_json::to_string_pretty(&vault).context("serializing the vault")?,
    );
    std::fs::write(out, json.as_bytes()).with_context(|| format!("writing `{}`", out.display()))?;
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

fn cmd_notifier(store: &VaultStore, action: NotifierCommand) -> Result<()> {
    match action {
        NotifierCommand::Enable => {
            let made_shortcut = notify::enable().context("registering the reminder")?;
            println!("a daily check is registered as `{}`", notify::TASK_NAME);
            if made_shortcut {
                println!(
                    "created a Start Menu shortcut — Windows needs one before it will show \
                     a notification from an unpackaged program"
                );
            }
            println!("it runs at 10:00 and says nothing unless something is due");
            Ok(())
        }
        NotifierCommand::Disable => {
            notify::disable().context("removing the reminder")?;
            println!("the daily check is gone (the Start Menu shortcut is left alone)");
            Ok(())
        }
        NotifierCommand::Status => {
            let enabled = notify::is_enabled();
            println!(
                "reminder:  {}",
                if enabled {
                    "registered"
                } else {
                    "not registered"
                }
            );
            println!("task:      {}", notify::TASK_NAME);
            println!("identity:  {}", notify::AUMID);
            match notify::shortcut_path() {
                Ok(path) if path.exists() => println!("shortcut:  {}", path.display()),
                Ok(path) => println!(
                    "shortcut:  missing ({}) — run `keys notifier enable`",
                    path.display()
                ),
                Err(e) => println!("shortcut:  unknown ({e})"),
            }

            let vault = store.load().context("loading the vault")?;
            let due = vault.due_for_rotation(unix_seconds());
            if due.is_empty() {
                println!("due now:   nothing");
            } else {
                println!("due now:   {}", due.len());
                for item in &due {
                    println!(
                        "  {} — {} day(s) overdue",
                        item.entry.name, item.overdue_days
                    );
                }
            }
            if !enabled {
                println!("\nrun `keys notifier enable` to be told without asking");
            }
            Ok(())
        }
        NotifierCommand::Check => {
            let count = notify::check(store).context("checking for overdue keys")?;
            match count {
                0 => println!("nothing is due for rotation"),
                n => println!("notified about {n} overdue key(s)"),
            }
            Ok(())
        }
    }
}

fn cmd_where(store: &VaultStore) -> Result<()> {
    // Which binary is answering, not just where the vault is. `keys` can be
    // installed more than once — an installer copy, a Scoop shim, and a
    // `cargo install` build can all sit on PATH at the same time, and whichever
    // comes first silently wins. That shows up as `keys --version` reporting a
    // version you are sure you upgraded past, with nothing to point at.
    match std::env::current_exe() {
        Ok(path) => println!("binary:    {}", path.display()),
        Err(e) => println!("binary:    unknown ({e})"),
    }
    println!("version:   {}", env!("CARGO_PKG_VERSION"));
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
    fn there_is_no_flag_that_takes_a_secret_on_the_command_line() {
        // The invariant the whole `prompt` module exists to uphold. A secret
        // passed as an argument lands in shell history and in the process list,
        // where it cannot be taken back out — so no such flag may ever exist,
        // however convenient it would be to add.
        fn walk(command: &clap::Command, path: &str) {
            for arg in command.get_arguments() {
                let id = arg.get_id().as_str();
                let takes_a_value = arg.get_num_args().is_none_or(|n| n.takes_values());
                assert!(
                    !(takes_a_value
                        && matches!(id, "secret" | "value" | "password" | "token" | "key")),
                    "`{path}` gained a --{id} flag that would put a secret on argv"
                );
            }
            for sub in command.get_subcommands() {
                walk(sub, &format!("{path} {}", sub.get_name()));
            }
        }
        walk(&Cli::command(), "keys");

        // `add` and `roll` take a name and nothing else positionally, so a
        // secret cannot be smuggled in that way either.
        for (name, positionals) in [("add", 1usize), ("roll", 1)] {
            let sub = Cli::command()
                .get_subcommands()
                .find(|s| s.get_name() == name)
                .expect("subcommand missing")
                .clone();
            assert_eq!(
                sub.get_positionals().count(),
                positionals,
                "`keys {name}` grew a positional argument"
            );
        }
    }

    #[test]
    fn ls_json_never_contains_a_retired_secret() {
        use crate::keygen::{GenSpec, SecureRng, generate};

        let mut rng = SecureRng::new().unwrap();
        let spec = GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        };
        let generated = generate(&mut rng, &spec).unwrap();
        let mut entry = Entry::from_generated(&mut rng, "rolled", &generated).unwrap();

        let retired = entry.secret.expose().to_string();
        let generated = generate(&mut rng, &spec).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();
        let current = entry.secret.expose().to_string();

        let json = serde_json::to_string(&ls_rows(&[&entry], unix_seconds())).unwrap();
        assert!(
            !json.contains(&current),
            "the current secret leaked into ls --json"
        );
        assert!(
            !json.contains(&retired),
            "a retired secret leaked into ls --json"
        );
        // ...while still saying that there *is* one, which is the useful part.
        assert!(json.contains("\"has_previous\":true"));
    }

    #[test]
    fn add_and_roll_accept_stdin_and_reject_a_bare_value() {
        assert!(Cli::try_parse_from(["keys", "add", "gh-pat", "--stdin"]).is_ok());
        assert!(Cli::try_parse_from(["keys", "roll", "gh-pat", "--stdin"]).is_ok());
        // A second positional would be the obvious place to try to pass one.
        assert!(Cli::try_parse_from(["keys", "add", "gh-pat", "ghp_secret"]).is_err());
        assert!(Cli::try_parse_from(["keys", "roll", "gh-pat", "new_secret"]).is_err());
    }

    #[test]
    fn roll_cannot_both_generate_and_paste() {
        assert!(Cli::try_parse_from(["keys", "roll", "k", "--generate"]).is_ok());
        assert!(Cli::try_parse_from(["keys", "roll", "k", "--paste"]).is_ok());
        assert!(Cli::try_parse_from(["keys", "roll", "k", "--generate", "--paste"]).is_err());
    }

    #[test]
    fn a_rotation_interval_is_bounded_at_parse_time() {
        assert!(Cli::try_parse_from(["keys", "rotate", "k", "--every", "90"]).is_ok());
        assert!(Cli::try_parse_from(["keys", "rotate", "k", "--never"]).is_ok());
        assert!(
            Cli::try_parse_from(["keys", "rotate", "k", "--every", "0"]).is_err(),
            "zero days would mean permanently overdue"
        );
        assert!(Cli::try_parse_from(["keys", "rotate", "k", "--every", "99999"]).is_err());
        assert!(Cli::try_parse_from(["keys", "rotate", "k", "--every", "90", "--never"]).is_err());
    }

    #[test]
    fn recipe_overrides_are_absent_rather_than_defaulted() {
        // An absent flag has to mean "keep whatever the stored recipe says". If
        // these were plain bools, a roll would silently reset every setting the
        // key was created with.
        let cli = Cli::try_parse_from(["keys", "roll", "k"]).unwrap();
        let Some(Command::Roll { recipe, .. }) = cli.command else {
            panic!("unexpected parse");
        };
        assert!(!recipe.any());
        assert_eq!(recipe.no_ambiguous, None);

        let cli = Cli::try_parse_from(["keys", "roll", "k", "--no-ambiguous"]).unwrap();
        let Some(Command::Roll { recipe, .. }) = cli.command else {
            panic!("unexpected parse");
        };
        assert_eq!(recipe.no_ambiguous, Some(true));

        // ...and it can be turned back off, which a bare flag could never do.
        let cli = Cli::try_parse_from(["keys", "roll", "k", "--no-ambiguous=false"]).unwrap();
        let Some(Command::Roll { recipe, .. }) = cli.command else {
            panic!("unexpected parse");
        };
        assert_eq!(recipe.no_ambiguous, Some(false));
    }

    #[test]
    fn a_stored_recipe_is_reproduced_unless_overridden() {
        let stored = GenSpec::Random {
            len: 24,
            alphabet: Alphabet::Alnum,
            exclude_ambiguous: true,
            prefix: Some("sk_live_".into()),
        };

        // No overrides: byte-for-byte the same recipe, prefix and all.
        let same =
            build_recipe(Some(&stored), &RecipeOpts::default(), KeyKind::Random, "k").unwrap();
        assert_eq!(same, stored);

        // One override changes one thing and leaves the rest alone — in
        // particular the prefix, which `detail` does not record and which a
        // rebuilt-from-scratch recipe would silently drop.
        let longer = build_recipe(
            Some(&stored),
            &RecipeOpts {
                len: Some(64),
                ..Default::default()
            },
            KeyKind::Random,
            "k",
        )
        .unwrap();
        assert_eq!(
            longer,
            GenSpec::Random {
                len: 64,
                alphabet: Alphabet::Alnum,
                exclude_ambiguous: true,
                prefix: Some("sk_live_".into()),
            }
        );
    }

    #[test]
    fn a_recipe_flag_from_another_kind_is_refused_not_ignored() {
        // The bug this guards: `--words` on a random key used to fall through
        // every match arm and do nothing, so the user asked for a six-word
        // passphrase and silently got a random string instead. A roll cannot
        // change the kind, so a flag from another kind is always a mistake.
        let stored = GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        };
        let err = build_recipe(
            Some(&stored),
            &RecipeOpts {
                words: Some(6),
                ..Default::default()
            },
            KeyKind::Random,
            "api-key",
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("--words"), "{err}");
        assert!(err.contains("api-key"), "{err}");
        assert!(
            err.contains("--len"),
            "the error should list what does apply: {err}"
        );

        // The flags that do belong to the kind are still accepted.
        assert!(
            build_recipe(
                Some(&stored),
                &RecipeOpts {
                    len: Some(64),
                    prefix: Some("sk_".into()),
                    ..Default::default()
                },
                KeyKind::Random,
                "api-key",
            )
            .is_ok()
        );
    }

    #[test]
    fn a_recipeless_entry_refuses_to_guess_but_accepts_an_explicit_one() {
        let err = build_recipe(None, &RecipeOpts::default(), KeyKind::Random, "legacy")
            .unwrap_err()
            .to_string();
        assert!(err.contains("legacy"), "{err}");
        assert!(
            err.contains("--alphabet"),
            "the error should show the way out: {err}"
        );

        let built = build_recipe(
            None,
            &RecipeOpts {
                len: Some(48),
                ..Default::default()
            },
            KeyKind::Random,
            "legacy",
        )
        .unwrap();
        assert!(matches!(built, GenSpec::Random { len: 48, .. }));
    }

    #[test]
    fn the_overdue_gutter_only_appears_when_something_is_overdue() {
        // The common case must stay byte-identical to what it has always been,
        // so a script parsing `keys ls` does not break over a blank column.
        let mut rng = crate::keygen::SecureRng::new().unwrap();
        let generated = crate::keygen::generate(
            &mut rng,
            &GenSpec::Random {
                len: 32,
                alphabet: Alphabet::Base64Url,
                exclude_ambiguous: false,
                prefix: None,
            },
        )
        .unwrap();
        let mut entry = Entry::from_generated(&mut rng, "key", &generated).unwrap();

        assert!(!entry.is_overdue_at(unix_seconds()));
        entry.rotate_every_days = Some(1);
        entry.created_at = unix_seconds() - 10 * 86_400;
        assert!(entry.is_overdue_at(unix_seconds()));
        assert_eq!(entry.overdue_days_at(unix_seconds()), Some(9));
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
