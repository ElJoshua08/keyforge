//! Reading and writing the vault file.
//!
//! Layout of `vault.bin`:
//!
//! ```text
//! offset  size  contents
//! 0       4     magic "KFV1"
//! 4       4     format version, little-endian u32
//! 8       ..    DPAPI-sealed JSON payload
//! ```
//!
//! The magic and version sit outside the sealed blob on purpose: a keyforge that
//! is too old to understand a newer vault can say so instead of failing with a
//! decryption error that looks like corruption.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::crypto::{CryptoError, DpapiBox, SecretBox};
use super::{VAULT_VERSION, Vault};

const MAGIC: &[u8; 4] = b"KFV1";
const HEADER_LEN: usize = 8;

/// Environment variable that redirects the vault. Used by the test suite so it
/// never touches a real one, and useful for keeping a vault on a portable drive.
pub const VAULT_PATH_ENV: &str = "KEYFORGE_VAULT";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("could not determine a config directory for this user")]
    NoConfigDir,

    #[error("{action} `{path}`: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("`{0}` is not a keyforge vault (bad magic bytes)")]
    BadMagic(PathBuf),

    #[error(
        "`{path}` was written by a newer keyforge (vault format v{found}, this build \
         understands v{supported}) — upgrade rather than risk rewriting it"
    )]
    UnsupportedVersion {
        path: PathBuf,
        found: u32,
        supported: u32,
    },

    #[error("`{0}` is truncated — it is too short to contain a vault header")]
    Truncated(PathBuf),

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error("the vault decrypted but its contents could not be parsed: {0}")]
    Corrupt(serde_json::Error),

    #[error("could not serialize the vault: {0}")]
    Serialize(serde_json::Error),
}

/// A vault on disk, plus the thing that seals it.
pub struct VaultStore {
    path: PathBuf,
    sealer: Box<dyn SecretBox>,
}

impl VaultStore {
    /// Opens the vault at the default location, honouring [`VAULT_PATH_ENV`].
    pub fn discover() -> Result<Self, StoreError> {
        Ok(Self::at(default_path()?))
    }

    /// Opens a vault at an explicit path, sealed with DPAPI.
    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self::with_sealer(path, Box::new(DpapiBox))
    }

    pub fn with_sealer(path: impl Into<PathBuf>, sealer: Box<dyn SecretBox>) -> Self {
        Self {
            path: path.into(),
            sealer,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where the previous revision is kept.
    pub fn backup_path(&self) -> PathBuf {
        self.path.with_extension("bak")
    }

    pub fn exists(&self) -> bool {
        self.path.exists() || self.backup_path().exists()
    }

    pub fn sealer_description(&self) -> &'static str {
        self.sealer.describe()
    }

    /// Loads the vault, returning an empty one if nothing has been saved yet.
    ///
    /// If the primary file is missing but a backup is present, the backup is
    /// used: that is exactly the state a crash between the two renames in
    /// [`VaultStore::save`] would leave behind. A primary that exists but does
    /// not parse is *not* silently replaced by the backup — that would quietly
    /// discard whichever one is newer, so it is reported instead.
    pub fn load(&self) -> Result<Vault, StoreError> {
        let source = if self.path.exists() {
            self.path.clone()
        } else if self.backup_path().exists() {
            self.backup_path()
        } else {
            return Ok(Vault::new());
        };

        let raw = fs::read(&source).map_err(|source_err| StoreError::Io {
            action: "reading",
            path: source.clone(),
            source: source_err,
        })?;

        if raw.len() < HEADER_LEN {
            return Err(StoreError::Truncated(source));
        }
        if &raw[..4] != MAGIC {
            return Err(StoreError::BadMagic(source));
        }

        let version = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if version > VAULT_VERSION {
            return Err(StoreError::UnsupportedVersion {
                path: source,
                found: version,
                supported: VAULT_VERSION,
            });
        }

        let plaintext = self.sealer.open(&raw[HEADER_LEN..])?;
        serde_json::from_slice(&plaintext).map_err(StoreError::Corrupt)
    }

    /// Writes the vault, keeping the previous revision as `vault.bak`.
    ///
    /// Sequence: write a temp file in the same directory and flush it to disk,
    /// rename the current vault to the backup, then rename the temp file into
    /// place. Both renames are atomic, so an interruption can lose at most the
    /// newest save — never the whole vault. If the process dies between the two,
    /// [`VaultStore::load`] picks the backup up on the next run.
    pub fn save(&self, vault: &Vault) -> Result<(), StoreError> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir).map_err(|source| StoreError::Io {
            action: "creating",
            path: dir.to_path_buf(),
            source,
        })?;

        let json = Zeroizing::new(serde_json::to_vec(vault).map_err(StoreError::Serialize)?);
        let sealed = self.sealer.seal(&json)?;

        let mut bytes = Vec::with_capacity(HEADER_LEN + sealed.len());
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&VAULT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&sealed);

        // Same directory as the target, so the rename below stays on one volume
        // and therefore stays atomic.
        let temp = tempfile::Builder::new()
            .prefix(".vault-")
            .suffix(".tmp")
            .tempfile_in(dir)
            .map_err(|source| StoreError::Io {
                action: "creating a temporary file in",
                path: dir.to_path_buf(),
                source,
            })?;

        {
            let file = temp.as_file();
            (&mut &*file)
                .write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|source| StoreError::Io {
                    action: "writing",
                    path: temp.path().to_path_buf(),
                    source,
                })?;
        }

        if self.path.exists() {
            fs::rename(&self.path, self.backup_path()).map_err(|source| StoreError::Io {
                action: "rotating the backup for",
                path: self.path.clone(),
                source,
            })?;
        }

        temp.persist(&self.path).map_err(|e| StoreError::Io {
            action: "replacing",
            path: self.path.clone(),
            source: e.error,
        })?;

        Ok(())
    }
}

/// `%APPDATA%\keyforge\vault.bin`, unless [`VAULT_PATH_ENV`] says otherwise.
pub fn default_path() -> Result<PathBuf, StoreError> {
    if let Some(custom) = std::env::var_os(VAULT_PATH_ENV) {
        return Ok(PathBuf::from(custom));
    }
    let dirs = directories::BaseDirs::new().ok_or(StoreError::NoConfigDir)?;
    Ok(dirs.config_dir().join("keyforge").join("vault.bin"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::{Alphabet, GenSpec, SecureRng, generate};
    use crate::vault::Entry;

    fn store() -> (tempfile::TempDir, VaultStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("vault.bin"));
        (dir, store)
    }

    fn populated(count: usize) -> Vault {
        let mut rng = SecureRng::new().unwrap();
        let mut vault = Vault::new();
        for i in 0..count {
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
            vault
                .add(Entry::from_generated(&mut rng, format!("key-{i}"), &generated).unwrap())
                .unwrap();
        }
        vault
    }

    #[test]
    fn loading_a_missing_vault_yields_an_empty_one() {
        let (_dir, store) = store();
        assert!(!store.exists());
        assert!(store.load().unwrap().is_empty());
    }

    #[test]
    fn round_trips_through_the_file() {
        let (_dir, store) = store();
        let original = populated(3);
        let names: Vec<String> = original.entries.iter().map(|e| e.name.clone()).collect();
        let secrets: Vec<String> = original
            .entries
            .iter()
            .map(|e| e.secret.expose().to_string())
            .collect();

        store.save(&original).unwrap();
        let loaded = store.load().unwrap();

        assert_eq!(loaded.len(), 3);
        for (i, entry) in loaded.entries.iter().enumerate() {
            assert_eq!(entry.name, names[i]);
            assert_eq!(entry.secret.expose(), secrets[i]);
            assert_eq!(entry.id, original.entries[i].id);
        }
    }

    #[test]
    fn the_file_never_contains_either_generation_in_plaintext() {
        let (_dir, store) = store();
        let mut vault = populated(1);

        // Roll it, so the file carries a retired secret as well as a live one.
        let mut rng = SecureRng::new().unwrap();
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
        let retired = vault.entries[0].secret.expose().to_string();
        vault.entries[0]
            .roll_to_generated(&generated, true)
            .unwrap();

        let secret = vault.entries[0].secret.expose().to_string();
        let name = vault.entries[0].name.clone();
        store.save(&vault).unwrap();

        let raw = fs::read(store.path()).unwrap();
        let as_text = String::from_utf8_lossy(&raw);
        assert!(!as_text.contains(&secret), "secret readable on disk");
        assert!(
            !as_text.contains(&retired),
            "retired secret readable on disk"
        );
        assert!(!as_text.contains(&name), "even metadata is sealed");
        assert_eq!(&raw[..4], MAGIC);
    }

    #[test]
    fn the_magic_and_the_entropy_are_not_format_versions() {
        // `MAGIC` looks like a version and is not one — it marks the file *type*.
        // Bumping it alongside `VAULT_VERSION` would turn every existing vault
        // into "is not a keyforge vault" instead of "written by a newer
        // keyforge", which is both the wrong error and a much worse experience.
        assert_eq!(
            MAGIC, b"KFV1",
            "the magic is a file-type marker, not a version"
        );
        const { assert!(VAULT_VERSION >= 2, "this test outlived its usefulness") };

        // And the DPAPI entropy is half the key. Changing it does not migrate
        // anything; it makes every vault on disk permanently unreadable.
        assert_eq!(super::super::crypto::APP_ENTROPY, b"keyforge.vault.v1");
    }

    #[test]
    fn a_v1_vault_loads_with_the_new_fields_defaulted() {
        // Hand-built in the shape a v0.1.0 keyforge wrote, then sealed and
        // framed exactly as that version framed it. Every field v2 added must
        // default to the answer that is *correct* for a v1 entry, not merely to
        // something that parses.
        let (_dir, store) = store();
        let payload = r#"{"entries":[{
            "id":"6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            "name":"legacy","kind":"random","detail":"base64url · 32 chars",
            "entropy_bits":192.0,"tags":["old"],"notes":"",
            "secret":"vFq8pLm2XnR4tY6wZa1bCd3eFg5hJk7K",
            "public":null,"created_at":1700000000,"updated_at":1700000000,
            "last_used_at":null
        }]}"#;

        let sealed = DpapiBox.seal(payload.as_bytes()).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&sealed);
        fs::write(store.path(), &bytes).unwrap();

        let vault = store.load().expect("a v1 vault must still open");
        let entry = &vault.entries[0];

        assert_eq!(entry.name, "legacy");
        assert_eq!(entry.secret.expose(), "vFq8pLm2XnR4tY6wZa1bCd3eFg5hJk7K");
        assert_eq!(entry.tags, ["old"]);
        // Every v1 entry really was generated, and its bit count really was
        // measured — these defaults are the truth, not a fallback.
        assert_eq!(entry.origin, crate::vault::Origin::Generated);
        assert_eq!(
            entry.entropy_confidence,
            crate::keygen::entropy::Confidence::Measured
        );
        assert!(entry.spec.is_none(), "v1 did not record recipes");
        assert!(entry.previous.is_none());
        assert!(entry.rotate_every_days.is_none());
        assert!(entry.rotated_at.is_none());
        assert_eq!(entry.value_set_at(), entry.created_at);
    }

    #[test]
    fn saving_upgrades_a_v1_file_to_the_current_version() {
        let (_dir, store) = store();
        store.save(&populated(1)).unwrap();

        let raw = fs::read(store.path()).unwrap();
        assert_eq!(
            u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            VAULT_VERSION
        );
    }

    #[test]
    fn saving_twice_rotates_the_backup() {
        let (_dir, store) = store();
        store.save(&populated(1)).unwrap();
        assert!(!store.backup_path().exists(), "nothing to back up yet");

        store.save(&populated(2)).unwrap();
        assert!(store.backup_path().exists());
        assert_eq!(store.load().unwrap().len(), 2);
    }

    #[test]
    fn a_missing_primary_falls_back_to_the_backup() {
        // Simulates a crash in the window between the two renames in `save`.
        let (_dir, store) = store();
        store.save(&populated(1)).unwrap();
        store.save(&populated(2)).unwrap();

        fs::remove_file(store.path()).unwrap();
        assert!(store.exists());
        assert_eq!(store.load().unwrap().len(), 1, "backup was not recovered");
    }

    #[test]
    fn a_foreign_file_is_rejected_by_magic() {
        let (_dir, store) = store();
        fs::write(store.path(), b"just some other file entirely").unwrap();
        assert!(matches!(store.load(), Err(StoreError::BadMagic(_))));
    }

    #[test]
    fn a_truncated_file_is_reported_as_such() {
        let (_dir, store) = store();
        fs::write(store.path(), b"KFV").unwrap();
        assert!(matches!(store.load(), Err(StoreError::Truncated(_))));
    }

    #[test]
    fn a_newer_format_version_is_refused_rather_than_guessed_at() {
        let (_dir, store) = store();
        store.save(&populated(1)).unwrap();

        let mut raw = fs::read(store.path()).unwrap();
        raw[4..8].copy_from_slice(&(VAULT_VERSION + 1).to_le_bytes());
        fs::write(store.path(), &raw).unwrap();

        assert!(matches!(
            store.load(),
            Err(StoreError::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn a_tampered_payload_fails_to_decrypt() {
        let (_dir, store) = store();
        store.save(&populated(1)).unwrap();

        let mut raw = fs::read(store.path()).unwrap();
        let midpoint = HEADER_LEN + (raw.len() - HEADER_LEN) / 2;
        raw[midpoint] ^= 0x01;
        fs::write(store.path(), &raw).unwrap();

        assert!(matches!(store.load(), Err(StoreError::Crypto(_))));
    }

    #[test]
    fn save_leaves_no_temporary_files_behind() {
        let (dir, store) = store();
        store.save(&populated(2)).unwrap();
        store.save(&populated(2)).unwrap();

        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "left behind {leftovers:?}");
    }

    #[test]
    fn the_env_var_redirects_the_default_path() {
        // Safe here: this test does not run concurrently with anything reading
        // the same variable, and it restores the previous value.
        let previous = std::env::var_os(VAULT_PATH_ENV);
        unsafe { std::env::set_var(VAULT_PATH_ENV, r"D:\elsewhere\vault.bin") };
        assert_eq!(
            default_path().unwrap(),
            PathBuf::from(r"D:\elsewhere\vault.bin")
        );

        match previous {
            Some(value) => unsafe { std::env::set_var(VAULT_PATH_ENV, value) },
            None => unsafe { std::env::remove_var(VAULT_PATH_ENV) },
        }
    }
}
