//! Fresh single-user stores. SQLite holds a sealed local authority, never raw seeds.
//! This local password also protects the authority. It is not a remote server setup.
use crate::{
    Config, Credentials, Error, RecordId,
    app::{self, Grant},
    session::Records,
};
use cantus_cadence::{CadenceEngine, SqliteCadenceStore};
use cantus_clef::{ClefService, SqliteClefStore};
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
    engine: RefCell<CadenceEngine<SqliteCadenceStore>>,
    salt: [u8; 16],
    sealed: Vec<u8>,
}

pub(crate) fn wrapping_key(
    config: &Config,
    credentials: &Credentials,
    salt: [u8; 16],
) -> Result<(EnvelopeContext, EpochKey), Error> {
    let context = EnvelopeContext {
        opus_id: config.opus,
        octave_id: config.octave,
        record_id: RecordId::from_bytes(salt),
        version: 1,
    };
    let secret = derive_password_key(
        credentials.password.as_slice(),
        &salt,
        Argon2Params::INTERACTIVE,
    )?;
    Ok((
        context,
        EpochKey::from_bytes(KeyId::from_bytes(salt), 1, secret)?,
    ))
}

// The two 32-byte secrets are the inputs Clef uses for its embedded authority.
// Bind the namespace and device inside the envelope as well as in the public scope.
fn seal(
    config: &Config,
    credentials: &Credentials,
    salt: [u8; 16],
    signing: &SigningKeyPair,
    totp: &EpochKey,
) -> Result<Vec<u8>, Error> {
    let (context, wrapping) = wrapping_key(config, credentials, salt)?;
    let scope = config.scope();
    let mut raw = SecretBytes::zeroed(112 + scope.len());
    let bytes = raw.as_mut_slice();
    bytes[..32].copy_from_slice(signing.seed_bytes());
    bytes[32..64].copy_from_slice(totp.as_bytes());
    bytes[64..80].copy_from_slice(totp.key_id().as_bytes());
    bytes[80..112].copy_from_slice(&credentials.user.lookup_hash(config.opus));
    bytes[112..].copy_from_slice(scope.as_bytes());
    Ok(VaultEnvelope::seal(
        &context,
        bytes,
        &[VaultRecipient::Epoch(&wrapping)],
        PaddingProfile::Bucket256,
    )?)
}

pub(crate) struct Staging(pub PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create(path: &Path, config: &Config, credentials: Credentials) -> Result<(), Error> {
    if path.try_exists()? {
        return Err(Error::AlreadyProvisioned);
    }
    let salt = random_array()?;
    let signing = SigningKeyPair::generate()?;
    let totp = EpochKey::generate(1)?;
    let sealed = seal(config, &credentials, salt, &signing, &totp)?;
    let now = (config.clock)()?;
    // Build privately and close SQLite (including its WAL) before publication.
    let temp =
        Staging(path.with_file_name(format!(".cantus-{}", RecordId::from_bytes(random_array()?))));
    {
        let clef = SqliteClefStore::open_file(&temp.0)?;
        let shared = clef.shared_connection();
        SqliteCadenceStore::from_shared(shared.clone())?;
        let service = ClefService::new(clef, signing, totp).with_token_audience(&config.namespace);
        app::provision(config, &service, credentials, now)?;
        let db = shared.lock().map_err(|_| Error::UnsupportedLayout)?;
        db.execute_batch(
            "CREATE TABLE cantus_local (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL,
 scope TEXT NOT NULL, salt BLOB NOT NULL, sealed BLOB NOT NULL);",
        )?;
        db.execute(
            "INSERT INTO cantus_local VALUES(1,1,?1,?2,?3)",
            params![config.scope(), salt, sealed],
        )?;
        let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
        if mode != "delete" {
            return Err(Error::UnsupportedLayout);
        }
    }
    // A no-replace link also rejects a competing creator that won the race.
    fs::hard_link(&temp.0, path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::AlreadyProvisioned
        } else {
            e.into()
        }
    })
}

impl Disk {
    pub fn load(
        path: &Path,
        config: &Config,
        registration: Option<Credentials>,
    ) -> Result<Self, Error> {
        if let Some(credentials) = registration {
            create(path, config, credentials)?;
        }
        if !path.try_exists()? {
            return Err(Error::MissingStore);
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        // Inspect before handing the connection to any adapter that runs migrations.
        let (scope, salt, sealed): (String, [u8; 16], Vec<u8>) = db
            .query_row(
                "SELECT scope,salt,sealed FROM cantus_local WHERE singleton=1 AND version=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|_| Error::UnsupportedLayout)?;
        if scope != config.scope() {
            return Err(Error::ScopeMismatch);
        }
        let clef = SqliteClefStore::from_shared(Arc::new(Mutex::new(db)))?;
        let store = SqliteCadenceStore::from_shared(clef.shared_connection())?;
        let engine = RefCell::new(CadenceEngine::new(
            store,
            config.opus,
            config.octave,
            config.device,
            (config.clock)()?,
        ));
        Ok(Self {
            clef,
            engine,
            salt,
            sealed,
        })
    }

    pub fn login(
        &self,
        config: &Config,
        credentials: &Credentials,
        now: u64,
    ) -> Result<(Grant, Records<'_>), Error> {
        let (ctx, key) = wrapping_key(config, credentials, self.salt)?;
        let raw = SecretBytes::from_vec(
            VaultEnvelope::open_with_epoch(&ctx, &self.sealed, &key)
                .map_err(|_| Error::AuthenticationFailed)?,
        );
        let bytes = raw.as_slice();
        if bytes.get(112..) != Some(config.scope().as_bytes()) {
            return Err(Error::ScopeMismatch);
        }
        if bytes[80..112] != credentials.user.lookup_hash(config.opus) {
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
        let service = ClefService::new(self.clef.clone(), signing, totp)
            .with_token_audience(&config.namespace);
        Ok((
            app::authenticate(config, &service, credentials, now)?,
            Records::Sqlite(&self.engine),
        ))
    }
}
