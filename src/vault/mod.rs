//! The stored key collection: entry model and CRUD.

pub mod crypto;
pub mod secret;
pub mod store;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::keygen::{GenError, Generated, KeyKind, SecureRng};

pub use crypto::{CryptoError, DpapiBox, SecretBox};
pub use secret::SecretString;
pub use store::{StoreError, VaultStore};

/// Bumped when the on-disk shape of [`Vault`] changes in a way that needs a
/// migration. The file header carries this so an old binary refuses a newer
/// vault instead of silently mangling it.
pub const VAULT_VERSION: u32 = 1;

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

    #[error(transparent)]
    Gen(#[from] GenError),
}

/// One stored secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    pub name: String,
    pub kind: KeyKind,
    /// How it was generated, e.g. `"base64url · 32 chars"`. Stored rather than
    /// recomputed so the display stays truthful even if defaults change later.
    pub detail: String,
    pub entropy_bits: f64,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    pub secret: SecretString,
    /// The public half, for keypairs.
    #[serde(default)]
    pub public: Option<String>,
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
            detail: generated.detail.clone(),
            entropy_bits: generated.entropy_bits,
            tags: Vec::new(),
            notes: String::new(),
            secret: SecretString::new(generated.secret.as_str()),
            public: generated.public.clone(),
            created_at: now,
            updated_at: now,
            last_used_at: None,
        })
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

    fn sample(rng: &mut SecureRng, name: &str) -> Entry {
        let generated = generate(
            rng,
            &GenSpec::Random {
                len: 32,
                alphabet: Alphabet::Base64Url,
                exclude_ambiguous: false,
                prefix: None,
            },
        )
        .unwrap();
        Entry::from_generated(rng, name, &generated).unwrap()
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
    fn haystack_covers_metadata_but_never_the_secret() {
        let mut rng = SecureRng::new().unwrap();
        let mut entry = sample(&mut rng, "stripe-prod");
        entry.tags = vec!["api".into(), "billing".into()];

        let haystack = entry.haystack();
        assert!(haystack.contains("stripe-prod"));
        assert!(haystack.contains("api"));
        assert!(haystack.contains("billing"));
        assert!(haystack.contains("random"));
        assert!(
            !haystack.contains(entry.secret.expose()),
            "the secret leaked into the search index"
        );
    }
}
