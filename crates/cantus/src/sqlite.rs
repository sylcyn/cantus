//! Fresh single-user stores. SQLite holds a sealed local authority, never raw seeds.
//! Password and kit share one envelope. Each active passkey has an independent envelope.
#[cfg(feature = "passkeys")]
mod passkeys;
use crate::{
    Config, Credentials, Error, RecordId, RecoveryKit,
    app::{self, Grant},
    session::Records,
};
use cantus_cadence::{CadenceEngine, SqliteCadenceStore};
use cantus_clef::{ClefService, SharedSqliteConnection, SqliteClefStore, Username};
use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, KeyId, PaddingProfile, SigningKeyPair, VaultEnvelope,
    VaultRecipient, derive_password_key, random_array,
};
use cantus_tonic::SecretBytes;
use rusqlite::{Connection, OpenFlags, params};

use std::{
    cell::RefCell,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

pub(crate) fn local_device(path: &Path) -> Result<crate::DeviceId, Error> {
    if !path.try_exists()? {
        return Ok(crate::DeviceId::from_bytes(random_array()?));
    }
    // This is only a hint. Load checks the complete scope and login verifies
    // it against the sealed copy before granting access.
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let scope: String = db
        .query_row(
            "SELECT scope FROM cantus_local WHERE singleton=1 AND version IN (1,2,3)",
            [],
            |row| row.get(0),
        )
        .map_err(|_| Error::UnsupportedLayout)?;
    let (_, device) = scope.rsplit_once(':').ok_or(Error::InvalidScope)?;
    crate::DeviceId::from_hex(device).map_err(|_| Error::InvalidScope)
}

pub(crate) struct Disk {
    clef: SqliteClefStore,
    pub(crate) engine: RefCell<CadenceEngine<SqliteCadenceStore>>,
}

/// The stored identity row. Read it for each use, since another process may replace it.
struct Row {
    salt: [u8; 16],
    sealed: Vec<u8>,
    kit_confirmed: bool,
}

fn row(db: &Connection, config: &Config) -> Result<Row, Error> {
    let (scope, row) = db
        .query_row(
            "SELECT scope,salt,sealed,kit_confirmed FROM cantus_local
 WHERE singleton=1 AND version=1",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    Row {
                        salt: row.get(1)?,
                        sealed: row.get(2)?,
                        kit_confirmed: row.get(3)?,
                    },
                ))
            },
        )
        .map_err(|_| Error::UnsupportedLayout)?;
    if scope != config.scope() {
        return Err(Error::ScopeMismatch);
    }
    Ok(row)
}

const fn envelope(config: &Config, salt: [u8; 16]) -> EnvelopeContext {
    EnvelopeContext {
        opus_id: config.opus,
        octave_id: config.octave,
        record_id: RecordId::from_bytes(salt),
        version: 1,
    }
}

pub(crate) fn wrapping_key(
    config: &Config,
    credentials: &Credentials,
    salt: [u8; 16],
) -> Result<(EnvelopeContext, EpochKey), Error> {
    let secret = derive_password_key(
        credentials.password.as_slice(),
        &salt,
        Argon2Params::INTERACTIVE,
    )?;
    Ok((
        envelope(config, salt),
        EpochKey::from_bytes(KeyId::from_bytes(salt), 1, secret)?,
    ))
}

fn kit_key(kit: &RecoveryKit) -> Result<EpochKey, Error> {
    Ok(kit.0.derive_subkey("cantus.local.authority.recovery.v1")?)
}

/// The two 32-byte secrets are the inputs Clef uses for its embedded authority.
/// Bind the owner, namespace and device inside the envelope as well as in the public scope.
struct Authority(SecretBytes);

impl Authority {
    fn new(config: &Config, owner: &Username, signing: &SigningKeyPair, totp: &EpochKey) -> Self {
        let scope = config.scope();
        let mut raw = SecretBytes::zeroed(112 + scope.len());
        let bytes = raw.as_mut_slice();
        bytes[..32].copy_from_slice(signing.seed_bytes());
        bytes[32..64].copy_from_slice(totp.as_bytes());
        bytes[64..80].copy_from_slice(totp.key_id().as_bytes());
        bytes[80..112].copy_from_slice(&owner.lookup_hash(config.opus));
        bytes[112..].copy_from_slice(scope.as_bytes());
        Self(raw)
    }

    /// Seal under the password and the kit together, so either one opens it.
    fn seal(
        &self,
        config: &Config,
        credentials: &Credentials,
        kit: &RecoveryKit,
    ) -> Result<([u8; 16], Vec<u8>), Error> {
        let salt = random_array()?;
        let (context, password) = wrapping_key(config, credentials, salt)?;
        let sealed = VaultEnvelope::seal(
            &context,
            self.0.as_slice(),
            &[
                VaultRecipient::Epoch(&password),
                VaultRecipient::Epoch(&kit_key(kit)?),
            ],
            PaddingProfile::Bucket256,
        )?;
        Ok((salt, sealed))
    }

    fn open(config: &Config, row: &Row, key: &EpochKey) -> Result<Self, Error> {
        let raw = SecretBytes::from_vec(
            VaultEnvelope::open_with_epoch(&envelope(config, row.salt), &row.sealed, key)
                .map_err(|_| Error::AuthenticationFailed)?,
        );
        if raw.as_slice().get(112..) != Some(config.scope().as_bytes()) {
            return Err(Error::ScopeMismatch);
        }
        Ok(Self(raw))
    }

    fn service(
        &self,
        config: &Config,
        owner: &Username,
        clef: SqliteClefStore,
    ) -> Result<ClefService<SqliteClefStore>, Error> {
        self.service_for_hash(config, owner.lookup_hash(config.opus), clef)
    }

    fn service_for_hash(
        &self,
        config: &Config,
        hash: [u8; 32],
        clef: SqliteClefStore,
    ) -> Result<ClefService<SqliteClefStore>, Error> {
        let bytes = self.0.as_slice();
        if bytes.get(112..) != Some(config.scope().as_bytes()) || bytes[80..112] != hash {
            return Err(Error::AuthenticationFailed);
        }
        let signing = SigningKeyPair::from_seed(SecretBytes::from_vec(bytes[..32].to_vec()))?;
        let totp = EpochKey::from_bytes(
            KeyId::from_bytes(
                bytes[64..80]
                    .try_into()
                    .map_err(|_| Error::UnsupportedLayout)?,
            ),
            1,
            SecretBytes::from_vec(bytes[32..64].to_vec()),
        )?;
        Ok(ClefService::new(clef, signing, totp).with_token_audience(&config.namespace))
    }
}

/// Groups the store's own statements into one write. Rolls back unless committed.
struct Write(SharedSqliteConnection);
impl Write {
    fn begin(db: SharedSqliteConnection) -> Result<Self, Error> {
        // Sync this commit to disk before the user is shown a kit that depends on it.
        locked(&db)?.execute_batch("PRAGMA synchronous=FULL; BEGIN IMMEDIATE;")?;
        Ok(Self(db))
    }
    fn commit(self) -> Result<(), Error> {
        Ok(locked(&self.0)?.execute_batch("COMMIT")?)
    }
}
impl Drop for Write {
    fn drop(&mut self) {
        if let Ok(db) = self.0.lock() {
            if !db.is_autocommit() {
                let _ = db.execute_batch("ROLLBACK");
            }
            let _ = db.execute_batch("PRAGMA synchronous=NORMAL");
        }
    }
}

fn locked(db: &SharedSqliteConnection) -> Result<std::sync::MutexGuard<'_, Connection>, Error> {
    db.lock().map_err(|_| Error::UnsupportedLayout)
}

pub(crate) struct Staging(pub PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(crate) fn create(
    path: &Path,
    config: &Config,
    credentials: &Credentials,
) -> Result<RecoveryKit, Error> {
    if path.try_exists()? {
        return Err(Error::AlreadyProvisioned);
    }
    let signing = SigningKeyPair::generate()?;
    let totp = EpochKey::generate(1)?;
    let authority = Authority::new(config, &credentials.user, &signing, &totp);
    let now = (config.clock)()?;
    // Build privately and close SQLite (including its WAL) before publication.
    let temp =
        Staging(path.with_file_name(format!(".cantus-{}", RecordId::from_bytes(random_array()?))));
    let kit = {
        let clef = SqliteClefStore::open_file(&temp.0)?;
        let shared = clef.shared_connection();
        SqliteCadenceStore::from_shared(shared.clone())?;
        let service = ClefService::new(clef, signing, totp).with_token_audience(&config.namespace);
        let owner = app::provision(config, &service, credentials, now)?;
        let kit = RecoveryKit(owner.recovery_kit);
        let (salt, sealed) = authority.seal(config, credentials, &kit)?;
        let db = shared.lock().map_err(|_| Error::UnsupportedLayout)?;
        db.execute_batch(
            "CREATE TABLE cantus_local (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL,
 scope TEXT NOT NULL, salt BLOB NOT NULL, sealed BLOB NOT NULL,
 kit_confirmed INTEGER NOT NULL DEFAULT 0, method_revision INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE cantus_passkeys (
 label TEXT PRIMARY KEY NOT NULL, credential BLOB NOT NULL UNIQUE,
 domain TEXT NOT NULL, salt BLOB NOT NULL, sealed BLOB NOT NULL);",
        )?;
        db.execute(
            "INSERT INTO cantus_local(singleton,version,scope,salt,sealed) VALUES(1,1,?1,?2,?3)",
            params![config.scope(), salt, sealed],
        )?;
        let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
        if mode != "delete" {
            return Err(Error::UnsupportedLayout);
        }
        kit
    };
    // A no-replace link also rejects a competing creator that won the race.
    fs::hard_link(&temp.0, path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::AlreadyProvisioned
        } else {
            e.into()
        }
    })?;
    Ok(kit)
}

impl Disk {
    pub fn load(path: &Path, config: &Config) -> Result<Self, Error> {
        if !path.try_exists()? {
            return Err(Error::MissingStore);
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        // Inspect before handing the connection to any adapter that runs migrations.
        row(&db, config)?;
        let clef = SqliteClefStore::from_shared(Arc::new(Mutex::new(db)))?;
        let store = SqliteCadenceStore::from_shared(clef.shared_connection())?;
        let engine = RefCell::new(CadenceEngine::new(
            store,
            config.opus,
            config.octave,
            config.device,
            (config.clock)()?,
        ));
        Ok(Self { clef, engine })
    }

    fn row(&self, config: &Config) -> Result<Row, Error> {
        row(&*locked(&self.clef.shared_connection())?, config)
    }

    fn service(
        &self,
        config: &Config,
        credentials: &Credentials,
    ) -> Result<ClefService<SqliteClefStore>, Error> {
        let row = self.row(config)?;
        let (_, key) = wrapping_key(config, credentials, row.salt)?;
        Authority::open(config, &row, &key)?.service(config, &credentials.user, self.clef.clone())
    }

    pub fn login(
        &self,
        config: &Config,
        credentials: &Credentials,
        now: u64,
    ) -> Result<(Grant, Records<'_>), Error> {
        let service = self.service(config, credentials)?;
        Ok((
            app::authenticate(config, &service, credentials, now)?,
            Records::Sqlite(&self.engine),
        ))
    }

    pub fn recover(
        &self,
        config: &Config,
        kit: &RecoveryKit,
        login: &Credentials,
    ) -> Result<RecoveryKit, Error> {
        self.reseal(
            config,
            login,
            |_| kit_key(kit),
            |service| {
                let next = app::recover(config, service, kit, login)?;
                locked(&self.clef.shared_connection())?
                    .execute("DELETE FROM cantus_passkeys", [])?;
                Ok(next)
            },
        )
    }

    pub fn replace_kit(&self, config: &Config, login: &Credentials) -> Result<RecoveryKit, Error> {
        let service = self.service(config, login)?;
        let (master, claims) = app::unlock(config, &service, login, (config.clock)()?)?;
        // The password opens the row again inside the write, in case it changed meanwhile.
        self.reseal(
            config,
            login,
            |salt| Ok(wrapping_key(config, login, salt)?.1),
            |service| {
                Ok(RecoveryKit(
                    service.rotate_recovery_kit(claims.user_id, &master)?,
                ))
            },
        )
    }

    /// Change the identity and its sealed authority together, or neither.
    fn reseal(
        &self,
        config: &Config,
        login: &Credentials,
        key: impl FnOnce([u8; 16]) -> Result<EpochKey, Error>,
        change: impl FnOnce(&ClefService<SqliteClefStore>) -> Result<RecoveryKit, Error>,
    ) -> Result<RecoveryKit, Error> {
        let write = Write::begin(self.clef.shared_connection())?;
        let row = self.row(config)?;
        let authority = Authority::open(config, &row, &key(row.salt)?)?;
        let kit = change(&authority.service(config, &login.user, self.clef.clone())?)?;
        let (salt, sealed) = authority.seal(config, login, &kit)?;
        locked(&write.0)?.execute(
            "UPDATE cantus_local SET salt=?1,sealed=?2,kit_confirmed=0,method_revision=method_revision+1 WHERE singleton=1",
            params![salt, sealed],
        )?;
        write.commit()?;
        // The log still holds the access just cancelled. The change is stored, so if another
        // connection is in the way this is left to the last one that closes.
        let _ = locked(&self.clef.shared_connection())?.query_row(
            "PRAGMA wal_checkpoint(TRUNCATE)",
            [],
            |_| Ok(()),
        );
        Ok(kit)
    }

    pub fn confirm_kit(&self, config: &Config, kit: &RecoveryKit) -> Result<(), Error> {
        let row = self.row(config)?;
        Authority::open(config, &row, &kit_key(kit)?)?;
        // Match the row just checked, so a kit replaced meanwhile is never confirmed.
        let changed = locked(&self.clef.shared_connection())?.execute(
            "UPDATE cantus_local SET kit_confirmed=1 WHERE singleton=1 AND sealed=?1",
            params![row.sealed],
        )?;
        if changed != 1 {
            return Err(Error::AuthenticationFailed);
        }
        Ok(())
    }

    pub fn kit_confirmed(&self, config: &Config) -> Result<bool, Error> {
        Ok(self.row(config)?.kit_confirmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The password and kit records are already rewritten when the change fails.
    #[test]
    fn interrupted_recovery_changes_nothing() -> Result<(), Error> {
        let path = std::env::temp_dir().join(format!("kit-{}.db", crate::new_record_id()?));
        let _cleanup = Staging(path.clone());
        let config = crate::Cantus::local("org.test").local_sqlite(&path)?;
        let old = Credentials::new("alice", "Synthetic!Recovery91")?;
        let new = Credentials::new("alice", "Replacement!Recovery47")?;
        let kit = create(&path, &config, &old)?;
        let disk = Disk::load(&path, &config)?;
        disk.confirm_kit(&config, &kit)?;
        let interrupted = disk.reseal(
            &config,
            &new,
            |_| kit_key(&kit),
            |service| {
                let _next = app::recover(&config, service, &kit, &new)?;
                Err(Error::Clock)
            },
        );
        assert!(
            matches!(interrupted, Err(Error::Clock)),
            "{:?}",
            interrupted.err()
        );
        assert!(disk.kit_confirmed(&config)?);
        let now = (config.clock)()?;
        assert!(disk.login(&config, &new, now).is_err());
        disk.login(&config, &old, now)?;
        let _next = disk.recover(&config, &kit, &new)?;
        disk.login(&config, &new, now)?;
        Ok(())
    }
}
