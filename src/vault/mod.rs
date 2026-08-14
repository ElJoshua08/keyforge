//! The stored key collection: entry model and CRUD.

pub mod crypto;
pub mod secret;
pub mod store;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::keygen::{
    GenError, GenSpec, Generated, KeyKind, SecureRng,
    entropy::{self, Confidence},
};

pub use crypto::{CryptoError, DpapiBox, SecretBox};
pub use secret::SecretString;
pub use store::{StoreError, VaultStore};

/// Bumped when the on-disk shape of [`Vault`] changes in a way that needs a
/// migration. The file header carries this so an old binary refuses a newer
/// vault instead of silently mangling it.
///
/// v2 added `origin`, `entropy_confidence`, `spec`, `previous`,
/// `rotate_every_days` and `rotated_at`. Every one of them is
/// `#[serde(default)]` with a default that is the *correct* answer for a v1
/// entry rather than a fallback, so reading a v1 file needs no migration code.
///
/// The bump exists for the other direction. [`Entry`] does not
/// `deny_unknown_fields`, so a v1 binary would read a v2 file quite happily,
/// silently drop `previous` and `spec`, and write them out of existence on its
/// next save — destroying a retained credential somebody is mid-rotation on.
/// Refusing outright is the point.
pub const VAULT_VERSION: u32 = 2;

/// Longest rotation interval worth offering. Ten years is already well past the
/// point where a reminder means anything, and the bound keeps `--every 3650000`
/// from becoming an arithmetic problem.
pub const MAX_ROTATE_DAYS: u32 = 3650;

const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("a key named `{0}` already exists")]
    DuplicateName(String),

    #[error("no key matches `{0}`")]
    NotFound(String),

    #[error("`{0}` is ambiguous — it matches {1} keys; use a more specific name")]
    Ambiguous(String, usize),

    #[error("a key name cannot be empty")]
    EmptyName,

    #[error("an empty secret is not a secret")]
    EmptySecret,

    #[error(
        "`{name}` is a {from} key — rolling it with a {to} recipe would keep its name and \
         history while changing what it is; delete it and create a new one instead"
    )]
    KindMismatch {
        name: String,
        from: KeyKind,
        to: KeyKind,
    },

    #[error(
        "`{0}` was stored before keyforge recorded generation recipes, so there is nothing \
         to reproduce — roll it once with an explicit recipe (e.g. `keys roll {0} --len 32 \
         --alphabet base64url`) and the recipe is remembered from then on"
    )]
    NoRecipe(String),

    #[error(
        "`{0}` came from somewhere else, so keyforge cannot ask for a replacement — paste \
         the new value, or pipe it in with --stdin"
    )]
    NotGenerated(String),

    #[error(transparent)]
    Gen(#[from] GenError),
}

/// Where a stored secret came from.
///
/// Orthogonal to [`KeyKind`], which says what *family* a secret belongs to. A
/// pasted SSH key is `External` and `KeyKind::Keypair`; both facts are worth
/// keeping, and folding provenance into the kind would lose the second one.
/// Provenance can also change across a roll, which a discriminant carrying the
/// family cannot do without lying.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// keyforge drew it, and [`Entry::spec`] records exactly how.
    #[default]
    Generated,
    /// A person or a service handed it over. Its entropy is an estimate, and
    /// keyforge cannot reproduce it.
    External,
}

impl Origin {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Generated => "generated",
            Self::External => "external",
        }
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for Origin {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "generated" | "gen" | "internal" => Self::Generated,
            "external" | "ext" | "pasted" => Self::External,
            other => {
                return Err(format!(
                    "unknown origin `{other}` (expected one of: generated, external)"
                ));
            }
        })
    }
}

/// The generation immediately before the current one.
///
/// Kept so that the window where the outgoing credential is still live in
/// production is survivable. Exactly one is kept: a second roll forgets the
/// first.
#[derive(Clone, Serialize, Deserialize)]
pub struct Retired {
    pub secret: SecretString,
    /// The public half that went with it. A public key belongs to exactly one
    /// private key, so it retires alongside it rather than lingering on the
    /// entry where it would now be wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<String>,
    /// Unix seconds — when it stopped being the current value.
    pub retired_at: i64,
}

// Written out rather than derived. `SecretString`'s own `Debug` already
// redacts, so a derive would be correct today; spelling it out keeps the
// redaction if the field's type ever changes, and matches how `Generated` does
// it in `keygen`.
impl std::fmt::Debug for Retired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Retired")
            .field("secret", &"<redacted>")
            .field("public", &self.public)
            .field("retired_at", &self.retired_at)
            .finish()
    }
}

/// One stored secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    pub name: String,
    pub kind: KeyKind,
    /// Whether keyforge made this or was handed it.
    #[serde(default)]
    pub origin: Origin,
    /// How it was generated, e.g. `"base64url · 32 chars"`. Stored rather than
    /// recomputed so the display stays truthful even if defaults change later.
    pub detail: String,
    pub entropy_bits: f64,
    /// Whether `entropy_bits` was produced by a generator or inferred from a
    /// value keyforge did not create. No display site may print one as the
    /// other — see [`entropy::describe_with`].
    #[serde(default)]
    pub entropy_confidence: Confidence,
    /// The recipe, so a roll can reproduce it exactly.
    ///
    /// `None` for external entries and for anything stored before keyforge
    /// recorded recipes. Note this makes a `{:?}` of an entry print the recipe,
    /// including any literal prefix — metadata, not key material, and `detail`
    /// already exposes comparable information.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<GenSpec>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    pub secret: SecretString,
    /// The public half, for keypairs.
    #[serde(default)]
    pub public: Option<String>,
    /// Exactly one generation back, or nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Retired>,
    /// Rotation interval in days. `None` means no reminder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate_every_days: Option<u32>,
    /// When the *value* last changed. `None` means it has never been rolled, in
    /// which case `created_at` is the answer.
    ///
    /// Deliberately separate from `updated_at`, which [`Vault::rename`] also
    /// writes: keying a 90-day reminder off `updated_at` would silently reset
    /// the timer every time somebody renamed a key.
    #[serde(default)]
    pub rotated_at: Option<i64>,
    /// Unix seconds.
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub last_used_at: Option<i64>,
}

impl Entry {
    pub fn from_generated(
        rng: &mut SecureRng,
        name: impl Into<String>,
        generated: &Generated,
    ) -> Result<Self, VaultError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(VaultError::EmptyName);
        }

        let now = unix_seconds();
        Ok(Self {
            id: new_id(rng)?,
            name,
            kind: generated.kind,
            origin: Origin::Generated,
            detail: generated.detail.clone(),
            entropy_bits: generated.entropy_bits,
            entropy_confidence: Confidence::Measured,
            spec: Some(generated.spec.clone()),
            tags: Vec::new(),
            notes: String::new(),
            secret: SecretString::new(generated.secret.as_str()),
            public: generated.public.clone(),
            previous: None,
            rotate_every_days: None,
            rotated_at: None,
            created_at: now,
            updated_at: now,
            last_used_at: None,
        })
    }

    /// Stores a credential issued somewhere else.
    ///
    /// `kind` is the caller's claim about what family the value belongs to —
    /// unlike a generated entry, nothing here can verify it. The entropy figure
    /// is an estimate and is marked as one, so no display site can present it
    /// with the authority of a measured number.
    pub fn from_external(
        rng: &mut SecureRng,
        name: impl Into<String>,
        kind: KeyKind,
        secret: &str,
        public: Option<String>,
    ) -> Result<Self, VaultError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(VaultError::EmptyName);
        }
        if secret.is_empty() {
            return Err(VaultError::EmptySecret);
        }

        let estimate = entropy::estimate(secret);
        let now = unix_seconds();
        Ok(Self {
            id: new_id(rng)?,
            name,
            kind,
            origin: Origin::External,
            detail: estimate.detail(),
            entropy_bits: estimate.bits,
            entropy_confidence: Confidence::Estimated,
            spec: None,
            tags: Vec::new(),
            notes: String::new(),
            secret: SecretString::new(secret),
            public,
            previous: None,
            rotate_every_days: None,
            rotated_at: None,
            created_at: now,
            updated_at: now,
            last_used_at: None,
        })
    }

    /// Moves the current value out of the way, ready for a replacement.
    ///
    /// When `keep` is false the outgoing value is dropped — and so is anything
    /// already retained. Discarding the outgoing secret while leaving an *older*
    /// one behind would be the opposite of what "do not keep it" asks for.
    fn retire(&mut self, keep: bool, now: i64) {
        let outgoing = std::mem::replace(&mut self.secret, SecretString::new(""));
        let outgoing_public = self.public.take();

        if keep {
            // Assigning here drops whatever was retained before, wiping it.
            self.previous = Some(Retired {
                secret: outgoing,
                public: outgoing_public,
                retired_at: now,
            });
        } else {
            drop(outgoing);
            self.previous = None;
        }
    }

    /// Replaces the value with a freshly generated one, keeping the identity.
    ///
    /// `id`, `name`, `created_at`, `tags`, `notes` and the rotation interval are
    /// untouched — that is what makes this a roll rather than a delete and
    /// recreate.
    pub fn roll_to_generated(
        &mut self,
        generated: &Generated,
        keep: bool,
    ) -> Result<(), VaultError> {
        // A roll that could change the kind would make "the identity survives"
        // meaningless: `keys roll my-api-key --words 6` would quietly turn a
        // random string into a passphrase under the same name and history, and
        // every `--kind` filter would start lying.
        if generated.kind != self.kind {
            return Err(VaultError::KindMismatch {
                name: self.name.clone(),
                from: self.kind,
                to: generated.kind,
            });
        }

        let now = unix_seconds();
        self.retire(keep, now);

        self.secret = SecretString::new(generated.secret.as_str());
        self.public = generated.public.clone();
        self.origin = Origin::Generated;
        self.spec = Some(generated.spec.clone());
        // Recomputed rather than carried over, in case the recipe's entropy
        // accounting changed between versions.
        self.detail = generated.detail.clone();
        self.entropy_bits = generated.entropy_bits;
        self.entropy_confidence = Confidence::Measured;
        self.rotated_at = Some(now);
        self.updated_at = now;
        Ok(())
    }

    /// Replaces the value with one the caller supplies, keeping the identity.
    ///
    /// Passing `public: None` clears any public half that was there. That is
    /// deliberate: the old public key belongs to the old private key, so keeping
    /// it would have the user handing out something that no longer matches. It
    /// travels into [`Retired::public`], still correctly paired.
    pub fn roll_to_external(
        &mut self,
        secret: &str,
        public: Option<String>,
        keep: bool,
    ) -> Result<(), VaultError> {
        if secret.is_empty() {
            return Err(VaultError::EmptySecret);
        }

        let now = unix_seconds();
        self.retire(keep, now);

        let estimate = entropy::estimate(secret);
        self.secret = SecretString::new(secret);
        self.public = public;
        self.origin = Origin::External;
        self.spec = None;
        // Every one of these four must move together. Leaving a *measured*
        // 192-bit claim attached to a pasted value is the single worst outcome
        // this whole design exists to prevent.
        self.detail = estimate.detail();
        self.entropy_bits = estimate.bits;
        self.entropy_confidence = Confidence::Estimated;
        self.rotated_at = Some(now);
        self.updated_at = now;
        Ok(())
    }

    /// The recipe to regenerate from, or why there is not one.
    ///
    /// The `NoRecipe` case is deliberately an error rather than a reconstruction
    /// from `detail`. `"base64url · 32 chars"` carries neither the literal
    /// prefix nor whether ambiguous glyphs were excluded, so a rebuilt recipe
    /// would quietly produce a key *without* the `sk_live_` prefix the entry has
    /// always had, and with a different entropy figure than the one displayed
    /// beside it. [`Vault::resolve`] already refuses to guess when a name is
    /// ambiguous; this is the same rule.
    pub fn recipe(&self) -> Result<&GenSpec, VaultError> {
        match (self.origin, &self.spec) {
            (Origin::External, _) => Err(VaultError::NotGenerated(self.name.clone())),
            (Origin::Generated, Some(spec)) => Ok(spec),
            (Origin::Generated, None) => Err(VaultError::NoRecipe(self.name.clone())),
        }
    }

    /// Drops the retained previous value. Returns whether there was one.
    pub fn forget_previous(&mut self) -> bool {
        self.previous.take().is_some()
    }

    /// When the value last changed. Creation, for anything never rolled.
    pub fn value_set_at(&self) -> i64 {
        self.rotated_at.unwrap_or(self.created_at)
    }

    /// When this entry is next due for rotation, or `None` if no interval is set.
    pub fn due_at(&self) -> Option<i64> {
        // Widened before multiplying: a `u32` day count overflows past ~49,700
        // days, which `MAX_ROTATE_DAYS` already puts out of reach but which
        // should not depend on that to be sound.
        let interval = i64::from(self.rotate_every_days?) * SECONDS_PER_DAY;
        Some(self.value_set_at() + interval)
    }

    /// Days past due: positive when overdue, negative when not yet.
    ///
    /// Floor semantics, so one second overdue reads as `0` days and one second
    /// early reads as `-1`. That errs toward silence, which is the right
    /// direction for a nag.
    pub fn overdue_days_at(&self, now: i64) -> Option<i64> {
        Some((now - self.due_at()?).div_euclid(SECONDS_PER_DAY))
    }

    pub fn is_overdue_at(&self, now: i64) -> bool {
        self.due_at().is_some_and(|due| now >= due)
    }

    /// The text the search index matches against.
    ///
    /// Metadata only — secret material is never indexed, never scored, and never
    /// compared against a query.
    pub fn haystack(&self) -> String {
        let mut s = String::with_capacity(self.name.len() + 32);
        s.push_str(&self.name);
        for tag in &self.tags {
            s.push(' ');
            s.push_str(tag);
        }
        s.push(' ');
        s.push_str(self.kind.name());
        s
    }
}

/// An entry whose rotation interval has elapsed.
#[derive(Debug)]
pub struct Due<'a> {
    pub entry: &'a Entry,
    pub overdue_days: i64,
}

/// Every stored entry, in memory.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Vault {
    #[serde(default)]
    pub entries: Vec<Entry>,
}

impl Vault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds an entry, rejecting a name already in use.
    ///
    /// Names are unique so `keys get stripe-prod` can never be a coin flip
    /// between two different secrets.
    pub fn add(&mut self, entry: Entry) -> Result<(), VaultError> {
        if entry.name.trim().is_empty() {
            return Err(VaultError::EmptyName);
        }
        if self.by_name(&entry.name).is_some() {
            return Err(VaultError::DuplicateName(entry.name));
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn by_id(&self, id: Uuid) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn by_id_mut(&mut self, id: Uuid) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.id == id)
    }

    pub fn by_name(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Resolves a user-typed query to exactly one entry.
    ///
    /// An exact name wins outright; otherwise a unique case-insensitive
    /// substring match is accepted. Anything ambiguous is an error rather than a
    /// guess — picking the wrong secret silently is worse than making the user
    /// type more.
    pub fn resolve(&self, query: &str) -> Result<&Entry, VaultError> {
        if let Some(entry) = self.by_name(query) {
            return Ok(entry);
        }

        let needle = query.to_lowercase();
        let matches: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| e.name.to_lowercase().contains(&needle))
            .collect();

        match matches.len() {
            0 => Err(VaultError::NotFound(query.to_string())),
            1 => Ok(matches[0]),
            n => Err(VaultError::Ambiguous(query.to_string(), n)),
        }
    }

    /// Every entry whose rotation interval has elapsed, most overdue first, ties
    /// broken by name so the order is stable between runs.
    ///
    /// `now` is a parameter rather than a call to the clock: it makes this
    /// testable without sleeping, and lets a caller ask what will be due on
    /// Friday. Note [`unix_seconds`] yields `0` if the system clock is before
    /// the epoch, in which case nothing is ever due — a broken clock produces
    /// silence rather than a storm of false alarms.
    ///
    /// Returns borrows, so it copies no secret material.
    pub fn due_for_rotation(&self, now: i64) -> Vec<Due<'_>> {
        let mut due: Vec<Due<'_>> = self
            .entries
            .iter()
            .filter(|entry| entry.is_overdue_at(now))
            .map(|entry| Due {
                overdue_days: entry.overdue_days_at(now).unwrap_or(0),
                entry,
            })
            .collect();

        due.sort_by(|a, b| {
            b.overdue_days
                .cmp(&a.overdue_days)
                .then_with(|| a.entry.name.cmp(&b.entry.name))
        });
        due
    }

    pub fn remove(&mut self, id: Uuid) -> Option<Entry> {
        let index = self.entries.iter().position(|e| e.id == id)?;
        Some(self.entries.remove(index))
    }

    /// Records that an entry was read. Drives "recently used" ordering.
    pub fn touch(&mut self, id: Uuid) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.id == id) {
            entry.last_used_at = Some(unix_seconds());
        }
    }

    pub fn rename(&mut self, id: Uuid, new_name: impl Into<String>) -> Result<(), VaultError> {
        let new_name = new_name.into();
        if new_name.trim().is_empty() {
            return Err(VaultError::EmptyName);
        }
        if self
            .entries
            .iter()
            .any(|e| e.name == new_name && e.id != id)
        {
            return Err(VaultError::DuplicateName(new_name));
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| VaultError::NotFound(new_name.clone()))?;
        entry.name = new_name;
        entry.updated_at = unix_seconds();
        Ok(())
    }
}

fn new_id(rng: &mut SecureRng) -> Result<Uuid, GenError> {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

/// Renders a stored timestamp as `YYYY-MM-DD` (UTC).
pub fn format_date(unix_seconds: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix_seconds)
        .map(|dt| dt.date().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

pub fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{Alphabet, GenSpec, generate};

    fn spec() -> GenSpec {
        GenSpec::Random {
            len: 32,
            alphabet: Alphabet::Base64Url,
            exclude_ambiguous: false,
            prefix: None,
        }
    }

    fn sample(rng: &mut SecureRng, name: &str) -> Entry {
        let generated = generate(rng, &spec()).unwrap();
        Entry::from_generated(rng, name, &generated).unwrap()
    }

    fn external(rng: &mut SecureRng, name: &str, secret: &str) -> Entry {
        Entry::from_external(rng, name, KeyKind::Random, secret, None).unwrap()
    }

    /// A compile-time guard. If `Retired::secret` ever becomes a plain `String`
    /// this stops building, rather than silently losing the wipe-on-drop that
    /// `SecretString` provides — a property no runtime test can observe.
    fn _retired_secret_wipes_itself(retired: &Retired) -> &SecretString {
        &retired.secret
    }

    #[test]
    fn entries_carry_generation_metadata() {
        let mut rng = SecureRng::new().unwrap();
        let entry = sample(&mut rng, "stripe-prod");

        assert_eq!(entry.name, "stripe-prod");
        assert_eq!(entry.kind, KeyKind::Random);
        assert_eq!(entry.detail, "base64url · 32 chars");
        assert!((entry.entropy_bits - 192.0).abs() < 1e-9);
        assert_eq!(entry.secret.len(), 32);
        assert_eq!(entry.created_at, entry.updated_at);
        assert!(entry.last_used_at.is_none());
    }

    #[test]
    fn ids_are_unique() {
        let mut rng = SecureRng::new().unwrap();
        let a = sample(&mut rng, "a");
        let b = sample(&mut rng, "b");
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn duplicate_names_are_rejected() {
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        vault.add(sample(&mut rng, "stripe")).unwrap();

        assert!(matches!(
            vault.add(sample(&mut rng, "stripe")),
            Err(VaultError::DuplicateName(_))
        ));
        assert_eq!(vault.len(), 1);
    }

    #[test]
    fn empty_names_are_rejected() {
        let mut rng = SecureRng::new().unwrap();
        let generated = generate(
            &mut rng,
            &GenSpec::Random {
                len: 8,
                alphabet: Alphabet::Hex,
                exclude_ambiguous: false,
                prefix: None,
            },
        )
        .unwrap();
        assert!(matches!(
            Entry::from_generated(&mut rng, "   ", &generated),
            Err(VaultError::EmptyName)
        ));
    }

    #[test]
    fn resolve_prefers_an_exact_name_over_a_substring() {
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        vault.add(sample(&mut rng, "stripe")).unwrap();
        vault.add(sample(&mut rng, "stripe-prod")).unwrap();

        // Without the exact-match rule this would be ambiguous.
        assert_eq!(vault.resolve("stripe").unwrap().name, "stripe");
        assert_eq!(vault.resolve("prod").unwrap().name, "stripe-prod");
    }

    #[test]
    fn resolve_refuses_to_guess() {
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        vault.add(sample(&mut rng, "aws-prod")).unwrap();
        vault.add(sample(&mut rng, "aws-staging")).unwrap();

        assert!(matches!(
            vault.resolve("aws"),
            Err(VaultError::Ambiguous(_, 2))
        ));
        assert!(matches!(vault.resolve("gcp"), Err(VaultError::NotFound(_))));
    }

    #[test]
    fn remove_and_touch() {
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        let entry = sample(&mut rng, "temp");
        let id = entry.id;
        vault.add(entry).unwrap();

        vault.touch(id);
        assert!(vault.by_id(id).unwrap().last_used_at.is_some());

        assert_eq!(vault.remove(id).unwrap().name, "temp");
        assert!(vault.is_empty());
        assert!(vault.remove(id).is_none());
    }

    #[test]
    fn rename_enforces_uniqueness() {
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        let first = sample(&mut rng, "one");
        let id = first.id;
        vault.add(first).unwrap();
        vault.add(sample(&mut rng, "two")).unwrap();

        assert!(matches!(
            vault.rename(id, "two"),
            Err(VaultError::DuplicateName(_))
        ));
        vault.rename(id, "uno").unwrap();
        assert_eq!(vault.by_id(id).unwrap().name, "uno");
    }

    #[test]
    fn haystack_covers_metadata_but_never_either_generation() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "stripe-prod");
        entry.tags = vec!["api".into(), "billing".into()];

        let retired = entry.secret.expose().to_string();
        let generated = generate(&mut rng, &spec()).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();

        let haystack = entry.haystack();
        assert!(haystack.contains("stripe-prod"));
        assert!(haystack.contains("api"));
        assert!(haystack.contains("billing"));
        assert!(haystack.contains("random"));
        assert!(
            !haystack.contains(entry.secret.expose()),
            "the secret leaked into the search index"
        );
        assert!(
            !haystack.contains(&retired),
            "the retired secret leaked into the search index"
        );
    }

    // ---- external entries ------------------------------------------------

    #[test]
    fn a_pasted_value_reports_an_estimated_not_a_measured_bit_count() {
        let mut rng = SecureRng::new().unwrap();
        let entry = external(&mut rng, "gh-pat", "0123456789abcdef0123456789abcdef");

        assert_eq!(entry.origin, Origin::External);
        assert_eq!(entry.entropy_confidence, Confidence::Estimated);
        assert!(
            entry.spec.is_none(),
            "there is no recipe for a pasted value"
        );
        assert_eq!(entry.detail, "pasted · 32 chars · hex observed");
        assert!((entry.entropy_bits - 128.0).abs() < 1e-9);

        // And the display side must never dress it up as a measurement.
        let rendered = entropy::describe_with(entry.entropy_bits, entry.entropy_confidence);
        assert!(rendered.starts_with('~'), "{rendered}");
        assert!(!rendered.contains("excellent"), "{rendered}");
    }

    #[test]
    fn an_empty_secret_is_rejected() {
        let mut rng = SecureRng::new().unwrap();
        assert!(matches!(
            Entry::from_external(&mut rng, "empty", KeyKind::Random, "", None),
            Err(VaultError::EmptySecret)
        ));
    }

    #[test]
    fn an_external_entry_cannot_be_regenerated() {
        let mut rng = SecureRng::new().unwrap();
        let entry = external(&mut rng, "gh-pat", "ghp_abcdef");
        assert!(matches!(entry.recipe(), Err(VaultError::NotGenerated(_))));
    }

    #[test]
    fn a_spec_less_entry_refuses_to_guess_its_recipe() {
        // What a v1 vault entry looks like once serde has defaulted the new
        // fields. Rebuilding the recipe from `detail` would drop the prefix.
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "legacy");
        entry.spec = None;
        entry.detail = "base64url · 32 chars".into();

        assert!(matches!(entry.recipe(), Err(VaultError::NoRecipe(_))));
    }

    #[test]
    fn a_generated_entry_hands_back_the_recipe_that_made_it() {
        let mut rng = SecureRng::new().unwrap();
        let entry = sample(&mut rng, "gen");
        assert_eq!(entry.recipe().unwrap(), &spec());
    }

    // ---- rolling ---------------------------------------------------------

    #[test]
    fn rolling_preserves_identity() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "stripe-prod");
        entry.tags = vec!["billing".into()];
        entry.notes = "the live one".into();
        entry.rotate_every_days = Some(90);

        let before = (
            entry.id,
            entry.name.clone(),
            entry.created_at,
            entry.tags.clone(),
            entry.notes.clone(),
            entry.rotate_every_days,
            entry.secret.expose().to_string(),
        );

        let generated = generate(&mut rng, &spec()).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();

        assert_eq!(entry.id, before.0, "a roll must not mint a new id");
        assert_eq!(entry.name, before.1);
        assert_eq!(
            entry.created_at, before.2,
            "created_at is when it was created"
        );
        assert_eq!(entry.tags, before.3);
        assert_eq!(entry.notes, before.4);
        assert_eq!(entry.rotate_every_days, before.5);
        assert_ne!(entry.secret.expose(), before.6, "the value did not change");
        assert_eq!(entry.previous.as_ref().unwrap().secret.expose(), before.6);
        assert!(entry.rotated_at.is_some());
        assert!(entry.rotated_at.unwrap() >= entry.created_at);
    }

    #[test]
    fn rolling_retains_exactly_one_generation() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "key");
        let first = entry.secret.expose().to_string();

        let generated = generate(&mut rng, &spec()).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();
        let second = entry.secret.expose().to_string();

        let generated = generate(&mut rng, &spec()).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();

        assert_eq!(
            entry.previous.as_ref().unwrap().secret.expose(),
            second,
            "the retained value should be the one just replaced"
        );
        assert_ne!(
            entry.previous.as_ref().unwrap().secret.expose(),
            first,
            "the older generation should be unreachable"
        );
    }

    #[test]
    fn no_keep_discards_the_outgoing_and_the_retained_value() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "key");

        let generated = generate(&mut rng, &spec()).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();
        assert!(entry.previous.is_some());

        // Discarding only the outgoing value while leaving an older one behind
        // would be the opposite of what --no-keep asks for.
        let generated = generate(&mut rng, &spec()).unwrap();
        entry.roll_to_generated(&generated, false).unwrap();
        assert!(entry.previous.is_none());
    }

    #[test]
    fn a_roll_may_not_change_the_kind() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "api-key");
        let before = entry.secret.expose().to_string();

        let phrase = generate(&mut rng, &GenSpec::Passphrase(Default::default())).unwrap();
        assert!(matches!(
            entry.roll_to_generated(&phrase, true),
            Err(VaultError::KindMismatch { .. })
        ));
        assert_eq!(entry.secret.expose(), before, "a rejected roll still ran");
        assert!(
            entry.previous.is_none(),
            "a rejected roll still retired the value"
        );
    }

    #[test]
    fn rolling_without_a_new_public_half_drops_the_stale_one() {
        // The old public key belongs to the old private key. Keeping it would
        // have the user handing out something that no longer matches.
        let mut rng = SecureRng::new().unwrap();
        let mut entry = external(&mut rng, "deploy", "old-private");
        entry.public = Some("ssh-ed25519 AAAAold".into());

        entry.roll_to_external("new-private", None, true).unwrap();

        assert!(entry.public.is_none());
        assert_eq!(
            entry.previous.as_ref().unwrap().public.as_deref(),
            Some("ssh-ed25519 AAAAold"),
            "the public half should retire alongside its private half"
        );
    }

    #[test]
    fn rolling_a_generated_entry_to_a_pasted_value_downgrades_the_entropy_claim() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "was-generated");
        assert_eq!(entry.entropy_confidence, Confidence::Measured);

        entry
            .roll_to_external("0123456789abcdef", None, true)
            .unwrap();

        assert_eq!(entry.origin, Origin::External);
        assert_eq!(entry.entropy_confidence, Confidence::Estimated);
        assert!(
            entry.spec.is_none(),
            "a stale recipe would claim reproducibility"
        );
        assert!((entry.entropy_bits - 64.0).abs() < 1e-9);
        assert_eq!(entry.detail, "pasted · 16 chars · hex observed");
    }

    #[test]
    fn forgetting_the_previous_value_reports_whether_there_was_one() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "key");
        assert!(!entry.forget_previous());

        let generated = generate(&mut rng, &spec()).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();
        assert!(entry.forget_previous());
        assert!(entry.previous.is_none());
    }

    #[test]
    fn entry_debug_redacts_both_generations() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "key");
        let retired = entry.secret.expose().to_string();

        let generated = generate(&mut rng, &spec()).unwrap();
        entry.roll_to_generated(&generated, true).unwrap();

        let rendered = format!("{entry:?}");
        assert!(!rendered.contains(entry.secret.expose()));
        assert!(!rendered.contains(&retired));
        assert_eq!(
            rendered.matches("redacted").count(),
            2,
            "both the current and the retired secret should be redacted: {rendered}"
        );
    }

    // ---- rotation reminders ----------------------------------------------

    const DAY: i64 = 86_400;

    fn with_age(rng: &mut SecureRng, name: &str, days_old: i64, every: u32) -> Entry {
        let mut entry = sample(rng, name);
        entry.created_at = unix_seconds() - days_old * DAY;
        entry.rotate_every_days = Some(every);
        entry
    }

    #[test]
    fn an_entry_with_no_interval_is_never_due() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "key");
        entry.created_at = 0;

        assert!(entry.due_at().is_none());
        assert!(entry.overdue_days_at(unix_seconds()).is_none());
        assert!(!entry.is_overdue_at(unix_seconds()));
    }

    #[test]
    fn due_is_measured_from_the_last_roll_not_the_last_rename() {
        // Renaming writes `updated_at`. If the reminder were keyed off that, a
        // rename would silently reset a 90-day timer — the exact bug that makes
        // a reminder feature untrustworthy.
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        let entry = with_age(&mut rng, "old", 120, 90);
        let id = entry.id;
        vault.add(entry).unwrap();

        let now = unix_seconds();
        assert!(vault.by_id(id).unwrap().is_overdue_at(now));

        vault.rename(id, "renamed").unwrap();
        assert!(
            vault.by_id(id).unwrap().is_overdue_at(now),
            "a rename reset the rotation clock"
        );

        // A roll, on the other hand, is exactly what should reset it.
        let generated = generate(&mut rng, &spec()).unwrap();
        vault
            .by_id_mut(id)
            .unwrap()
            .roll_to_generated(&generated, true)
            .unwrap();
        assert!(!vault.by_id(id).unwrap().is_overdue_at(now));
    }

    #[test]
    fn a_day_early_is_not_yet_due() {
        let mut rng = SecureRng::new().unwrap();
        let entry = with_age(&mut rng, "key", 89, 90);
        let now = unix_seconds();

        assert!(!entry.is_overdue_at(now));
        assert_eq!(entry.overdue_days_at(now), Some(-1));
        // ...and one day later it is.
        assert!(entry.is_overdue_at(now + DAY));
        assert_eq!(entry.overdue_days_at(now + DAY), Some(0));
    }

    #[test]
    fn due_for_rotation_is_ordered_most_overdue_first() {
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        vault
            .add(with_age(&mut rng, "a-bit-late", 100, 90))
            .unwrap();
        vault.add(with_age(&mut rng, "very-late", 400, 90)).unwrap();
        vault.add(with_age(&mut rng, "fine", 10, 90)).unwrap();
        vault.add(sample(&mut rng, "no-interval")).unwrap();

        let due = vault.due_for_rotation(unix_seconds());
        let names: Vec<&str> = due.iter().map(|d| d.entry.name.as_str()).collect();
        assert_eq!(names, ["very-late", "a-bit-late"]);
        assert_eq!(due[0].overdue_days, 310);
        assert_eq!(due[1].overdue_days, 10);
    }

    #[test]
    fn a_clock_stuck_before_the_epoch_reports_nothing_due() {
        // `unix_seconds` returns 0 rather than panicking on a broken clock.
        // Silence beats a storm of false alarms.
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        vault.add(with_age(&mut rng, "old", 400, 90)).unwrap();

        assert!(vault.due_for_rotation(0).is_empty());
    }
}
