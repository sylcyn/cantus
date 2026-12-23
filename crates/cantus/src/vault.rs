//! Encrypted storage with no account. A host protector releases a random wrapping key, which opens
//! the vault's master key. An optional kit opens the same master key without that host.
use crate::{
    Cantus, DeviceId, EntitySchema, Error, OctaveId, OpusId, Protection, RecordId, Status,
    data::{
        self, DataAccess, Records, Schemas,
        archive::{Staging, empty_folder, open, publish_alone},
        record_api,
        status::Metric,
        watch::{Access, Watches, watch_api},
    },
};
use cantus_cadence::{CadenceEngine, SqliteCadenceStore};
use cantus_fermata::{
    EnvelopeContext, EpochKey, KeyId, PaddingProfile, UserMasterKey, VaultEnvelope, VaultRecipient,
    random_array,
};
use cantus_tonic::{SecretBytes, os_security::create_owner_only_file};
use rusqlite::{Connection, OpenFlags, params};
use std::{
    cell::RefCell,
    fmt,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex},
};

/// Far above what Windows or the envelope needs. Stops an edited file from asking for more.
const MAX_BLOB: u16 = 8192;

/// Seals a vault's wrapping key to this host. The app chooses it and trusts it completely.
///
/// `release` must return exactly the bytes given to `protect`, or fail. Return
/// [`Error::UnsupportedFeature`] if the host can never do this, and [`Error::ProtectorUnavailable`]
/// for other failures. Never log or store the key.
pub trait KeyProtector {
    /// Seal a 32-byte key for storage next to the vault.
    fn protect(&self, key: &SecretBytes) -> Result<Vec<u8>, Error>;
    /// Open what `protect` returned, possibly in a later process.
    fn release(&self, blob: &[u8]) -> Result<SecretBytes, Error>;
}

/// Protects vaults with the current user's Windows sign-in, without a prompt.
///
/// This stops other Windows users and anyone who only has a copy of the file. It does not stop
/// other programs run by the same user, administrators or malware on the PC. A roaming profile can
/// carry the key to another PC. On other systems every call returns [`Error::UnsupportedFeature`].
#[cfg(feature = "windows-protection")]
#[derive(Clone, Copy, Debug)]
pub struct WindowsKeyProtector(());
#[cfg(feature = "windows-protection")]
impl WindowsKeyProtector {
    /// Use the account this process runs as.
    #[must_use]
    pub const fn current_user() -> Self {
        Self(())
    }
}
#[cfg(feature = "windows-protection")]
impl KeyProtector for WindowsKeyProtector {
    #[cfg(windows)]
    fn protect(&self, key: &SecretBytes) -> Result<Vec<u8>, Error> {
        cantus_tonic::os_security::windows::protect_for_user(key.as_slice())
            .map_err(|_| Error::ProtectorUnavailable)
    }
    #[cfg(windows)]
    fn release(&self, blob: &[u8]) -> Result<SecretBytes, Error> {
        cantus_tonic::os_security::windows::unprotect_for_user(blob)
            .map_err(|_| Error::ProtectorUnavailable)
    }
    #[cfg(not(windows))]
    fn protect(&self, _: &SecretBytes) -> Result<Vec<u8>, Error> {
        Err(Error::UnsupportedFeature)
    }
    #[cfg(not(windows))]
    fn release(&self, _: &[u8]) -> Result<SecretBytes, Error> {
        Err(Error::UnsupportedFeature)
    }
}

/// Opens one vault when its host key is lost. Separate from account and Echo kits, which never
/// open a vault. Anyone with this kit and the vault file can read the vault.
pub struct VaultKit(cantus_fermata::RecoveryKit);
impl VaultKit {
    /// Read the text of a saved kit. Case, spaces and hyphens do not matter.
    pub fn parse(text: impl Into<String>) -> Result<Self, Error> {
        Self::read(&SecretBytes::from_vec(text.into().into_bytes()))
    }
    fn read(text: &SecretBytes) -> Result<Self, Error> {
        std::str::from_utf8(text.as_slice())
            .ok()
            .and_then(|text| cantus_fermata::RecoveryKit::from_printable(text).ok())
            .map(Self)
            .ok_or(Error::InvalidRecoveryKit)
    }
    fn key(&self) -> Result<EpochKey, Error> {
        Ok(self.0.derive_subkey("cantus.vault.master.recovery.v1")?)
    }
}
impl fmt::Debug for VaultKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKit([REDACTED])")
    }
}

/// A new owner-only file, reserved before a kit is issued. Use a trusted folder away from the
/// vault. Dropping it unused removes the empty file. If the operation fails later, the file can hold
/// a kit that opens nothing. Check it with [`VaultConfig::verify_kit`] and use a fresh path to retry.
#[derive(Debug)]
pub struct VaultKitFile {
    path: PathBuf,
    file: Option<File>,
}
impl VaultKitFile {
    /// Fail before anything changes if the destination exists or cannot be created.
    pub fn create(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let file = create_owner_only_file(&path)?;
        Ok(Self {
            path,
            file: Some(file),
        })
    }

    /// Write the kit durably and return what a later reader will find.
    fn save(mut self, kit: &VaultKit) -> Result<VaultKit, Error> {
        let mut file = self.file.take().ok_or(Error::KitStorage)?;
        let mut stored = SecretBytes::zeroed(256);
        let mut len = 0;
        let write = || {
            file.write_all(kit.0.to_printable_secret().as_slice())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            // The new file is not shared until it is closed.
            drop(file);
            #[cfg(unix)]
            File::open(folder(&self.path))?.sync_all()?;
            let mut saved = File::open(&self.path)?;
            while len < stored.len() {
                match saved.read(&mut stored.as_mut_slice()[len..])? {
                    0 => break,
                    n => len += n,
                }
            }
            io::Result::Ok(())
        };
        write().map_err(|_| Error::KitStorage)?;
        let text = SecretBytes::from_vec(stored.as_slice()[..len].to_vec());
        VaultKit::read(&text).map_err(|_| Error::KitStorage)
    }
}
impl Drop for VaultKitFile {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn folder(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// What happens if the host can no longer release the key. Fixed when the vault is created.
#[derive(Debug)]
pub enum VaultRecovery {
    /// Save a kit that opens the vault without the host key. Recommended.
    WithKit(VaultKitFile),
    /// No kit. If the host key is lost, the vault is lost for good. Only a separate backup helps.
    DeviceOnly,
}

/// Everything stored about the protection of one vault.
#[derive(PartialEq)]
struct Row {
    /// Namespace, organisation, tenant and the random device ID that identifies this vault.
    scope: String,
    kit: bool,
    generation: u64,
    salt: [u8; 16],
    blob: Vec<u8>,
    sealed: Vec<u8>,
}
impl Row {
    fn envelope(&self) -> EnvelopeContext {
        EnvelopeContext {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            record_id: RecordId::from_bytes(self.salt),
            version: self.generation,
        }
    }
    /// Sealed beside the master key, so an edited row never opens.
    fn terms(&self) -> Vec<u8> {
        [
            &[u8::from(self.kit)][..],
            &self.generation.to_be_bytes(),
            self.scope.as_bytes(),
        ]
        .concat()
    }
    fn host_key(&self, secret: SecretBytes) -> Result<EpochKey, Error> {
        Ok(EpochKey::from_bytes(
            KeyId::from_bytes(self.salt),
            1,
            secret,
        )?)
    }
    fn unlock(&self, key: &EpochKey) -> Result<UserMasterKey, Error> {
        let raw = SecretBytes::from_vec(
            VaultEnvelope::open_with_epoch(&self.envelope(), &self.sealed, key)
                .map_err(|_| Error::AuthenticationFailed)?,
        );
        match raw.as_slice().split_at_checked(32) {
            Some((master, terms)) if terms == self.terms() => Ok(UserMasterKey::from_bytes(
                SecretBytes::from_vec(master.to_vec()),
            )?),
            _ => Err(Error::AuthenticationFailed),
        }
    }
}

impl Cantus {
    /// Describe a vault, a local encrypted store with no account, password or network.
    ///
    #[cfg_attr(feature = "windows-protection", doc = "```no_run")]
    #[cfg_attr(not(feature = "windows-protection"), doc = "```ignore")]
    /// use cantus::{Cantus, VaultKitFile, VaultRecovery, WindowsKeyProtector};
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = Cantus::vault("org.example.journal")
    ///     .sqlite("journal/notes.sqlite")
    ///     .device_protected(WindowsKeyProtector::current_user());
    /// let kit = VaultKitFile::create("usb-stick/journal-kit.txt")?;
    /// config.create(VaultRecovery::WithKit(kit))?.lock();
    /// let vault = config.open()?; // Also in a later process.
    /// # vault.lock();
    /// # Ok(())
    /// # }
    /// ```
    pub fn vault(namespace: impl Into<String>) -> VaultConfig {
        VaultConfig {
            namespace: namespace.into(),
            path: PathBuf::new(),
            protector: None,
            clock: Rc::new(data::system_clock),
        }
    }
}

/// Where a vault is stored and what protects it. Holds no secret.
#[must_use]
#[derive(Clone)]
pub struct VaultConfig {
    namespace: String,
    path: PathBuf,
    protector: Option<Rc<dyn KeyProtector>>,
    clock: Rc<dyn Fn() -> Result<u64, Error>>,
}
impl fmt::Debug for VaultConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultConfig")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}
impl VaultConfig {
    /// Select the database file. Keep it in a folder that only its owner can read.
    pub fn sqlite(mut self, path: impl Into<PathBuf>) -> Self {
        self.path = path.into();
        self
    }
    /// Select what protects the key on this host.
    pub fn device_protected(mut self, protector: impl KeyProtector + 'static) -> Self {
        self.protector = Some(Rc::new(protector));
        self
    }
    /// Supply a trusted Unix millisecond clock, e.g. for deterministic tests.
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + 'static) -> Self {
        self.clock = Rc::new(move || Ok(clock()));
        self
    }

    /// Create a new vault and unlock it. Never replaces a file.
    ///
    /// The key and the saved kit are both tried before the vault appears. After an error the vault
    /// may still exist, so keep the kit until [`Self::verify_kit`] has checked it.
    pub fn create(&self, recovery: VaultRecovery) -> Result<Vault, Error> {
        self.validate()?;
        if self.path.try_exists()? {
            return Err(Error::AlreadyProvisioned);
        }
        // Find out before a kit is saved.
        if !folder(&self.path).is_dir() {
            return Err(Error::MissingStore);
        }
        let temp = Staging(
            self.path
                .with_file_name(format!(".vault-{}", crate::new_record_id()?)),
        );
        let (row, master) = self.at(&temp).provision(recovery)?;
        temp.publish(&self.path)?;
        drop(temp);
        self.enter(self.connect()?, &row, &master)
    }

    /// Unlock an existing vault with the host key. Never creates one.
    pub fn open(&self) -> Result<Vault, Error> {
        self.validate()?;
        let db = self.connect()?;
        let row = self.row(&db)?;
        // The host may be slow, so hold no database lock meanwhile.
        let master = row.unlock(&row.host_key(self.release(&row.blob)?)?)?;
        self.enter(db, &row, &master)
    }

    /// Open the records with a key that `row` already released, if `row` is still current.
    fn enter(&self, db: Connection, row: &Row, master: &UserMasterKey) -> Result<Vault, Error> {
        if self.row(&db)? != *row {
            return Err(Error::StaleRevision);
        }
        let device = row.scope.rsplit(':').next().unwrap_or_default();
        let device = DeviceId::from_hex(device).map_err(|_| Error::InvalidScope)?;
        let (opus, octave) = (OpusId::DEFAULT, OctaveId::DEFAULT);
        let key = master
            .derive_app_key(opus, octave, &self.namespace)?
            .as_epoch_key()?;
        let store = SqliteCadenceStore::from_shared(Arc::new(Mutex::new(db)))?;
        let engine = CadenceEngine::new(store, opus, octave, device, (self.clock)()?);
        Ok(Vault {
            config: self.clone(),
            kit: row.kit,
            scope: row.scope.clone(),
            schemas: Schemas::default(),
            key,
            engine: RefCell::new(engine),
            watches: Watches::default(),
        })
    }

    /// Unlock with the kit when the host key is lost, for example on a new PC. Protects the vault
    /// with this host and saves a replacement kit. The old kit and host key stop working. Records
    /// are unchanged. This needs the vault file, so a kit alone cannot replace a backup.
    ///
    /// After any error keep both kits, since the change may have been stored. [`Self::verify_kit`]
    /// shows which one is current. Drop the other only once the vault has opened again.
    pub fn recover(&self, kit: &VaultKit, output: VaultKitFile) -> Result<Vault, Error> {
        let (row, master) = self.reprotect(Some(kit), None, output)?;
        self.enter(self.connect()?, &row, &master)
    }

    /// Check that a saved kit opens this vault now. Changes nothing.
    pub fn verify_kit(&self, kit: &VaultKit) -> Result<(), Error> {
        self.validate()?;
        self.row(&self.connect()?)?.unlock(&kit.key()?).map(drop)
    }

    /// Restore a backup into a new vault in an existing empty folder. The vault gets fresh keys and
    /// its own recovery choice. Publishes only after reopening and decrypting every record. After
    /// an error the vault may still exist, so keep its kit until [`Self::verify_kit`] has checked it.
    pub fn restore_into_empty(
        &self,
        archive: &Path,
        protection: Protection,
        recovery: VaultRecovery,
    ) -> Result<Vault, Error> {
        self.validate()?;
        let dir = empty_folder(&self.path)?;
        let archive = open((OpusId::DEFAULT, OctaveId::DEFAULT), archive)?;
        let temp = Staging(dir.join(format!(".restore-{}", crate::new_record_id()?)));
        let staged = self.at(&temp);
        let (row, master) = staged.provision(recovery)?;
        staged.open()?.data()?.fill(&archive, &protection)?;
        drop(protection);
        staged
            .open()?
            .data()?
            .verify_records(archive.1.record_count)?;
        publish_alone(&temp, dir, &self.path)?;
        drop(temp);
        self.enter(self.connect()?, &row, &master)
    }

    fn at(&self, temp: &Staging) -> Self {
        Self {
            path: temp.0.clone(),
            ..self.clone()
        }
    }

    fn validate(&self) -> Result<(), Error> {
        if !data::valid_namespace(&self.namespace)
            || self.path.file_name().is_none()
            || self.path.as_os_str() == ":memory:"
        {
            return Err(Error::InvalidScope);
        }
        self.protector().map(drop)
    }

    fn protector(&self) -> Result<&dyn KeyProtector, Error> {
        self.protector.as_deref().ok_or(Error::UnsupportedFeature)
    }

    fn release(&self, blob: &[u8]) -> Result<SecretBytes, Error> {
        let key = self.protector()?.release(blob)?;
        if key.len() != 32 || key.as_slice() == [0; 32] {
            return Err(Error::ProtectorUnavailable);
        }
        Ok(key)
    }

    /// Seal the master key under a fresh host key and, if there is an output, a fresh saved kit.
    /// Both are read back and tried before anything relies on them.
    fn seal(
        &self,
        master: &UserMasterKey,
        scope: String,
        generation: u64,
        output: Option<VaultKitFile>,
    ) -> Result<Row, Error> {
        let fresh = EpochKey::generate(1)?;
        let wrapping = SecretBytes::from_vec(fresh.as_bytes().to_vec());
        let blob = self.protector()?.protect(&wrapping)?;
        if blob.len() > usize::from(MAX_BLOB) {
            return Err(Error::ProtectorUnavailable);
        }
        let released = self.release(&blob)?;
        let mut row = Row {
            scope,
            kit: output.is_some(),
            generation,
            salt: random_array()?,
            blob,
            sealed: Vec::new(),
        };
        let host = row.host_key(wrapping)?;
        let kit = VaultKit(cantus_fermata::RecoveryKit::generate()?);
        let kit_key = kit.key()?;
        let mut routes = vec![VaultRecipient::Epoch(&host)];
        if row.kit {
            routes.push(VaultRecipient::Epoch(&kit_key));
        }
        let terms = row.terms();
        let mut secret = SecretBytes::zeroed(32 + terms.len());
        secret.as_mut_slice()[..32].copy_from_slice(master.as_bytes());
        secret.as_mut_slice()[32..].copy_from_slice(&terms);
        row.sealed = VaultEnvelope::seal(
            &row.envelope(),
            secret.as_slice(),
            &routes,
            PaddingProfile::Bucket256,
        )?;
        row.unlock(&row.host_key(released)?)?;
        if let Some(output) = output {
            row.unlock(&output.save(&kit)?.key()?)
                .map_err(|_| Error::KitStorage)?;
        }
        Ok(row)
    }

    fn provision(&self, recovery: VaultRecovery) -> Result<(Row, UserMasterKey), Error> {
        let scope = format!(
            "{}:{}:{}:{}",
            self.namespace,
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            DeviceId::from_bytes(random_array()?)
        );
        let output = match recovery {
            VaultRecovery::WithKit(file) => Some(file),
            VaultRecovery::DeviceOnly => None,
        };
        let master = UserMasterKey::generate()?;
        let row = self.seal(&master, scope, 1, output)?;
        drop(create_owner_only_file(&self.path)?);
        {
            let db = self.connect()?;
            db.execute_batch(
                "CREATE TABLE cantus_vault (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), version INTEGER NOT NULL,
 scope TEXT NOT NULL, kit INTEGER NOT NULL, generation INTEGER NOT NULL,
 salt BLOB NOT NULL, blob BLOB NOT NULL, sealed BLOB NOT NULL);",
            )?;
            db.execute(
                "INSERT INTO cantus_vault VALUES(1,1,?1,?2,?3,?4,?5,?6)",
                params![
                    row.scope,
                    row.kit,
                    row.generation.cast_signed(),
                    row.salt,
                    row.blob,
                    row.sealed
                ],
            )?;
            let store = SqliteCadenceStore::from_shared(Arc::new(Mutex::new(db)))?;
            // One closed file with no log beside it, so that a link publishes all of it.
            let shared = store.shared_connection();
            let db = shared.lock().map_err(|_| Error::UnsupportedLayout)?;
            let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
            if mode != "delete" || self.row(&db)? != row {
                return Err(Error::UnsupportedLayout);
            }
        }
        File::options().write(true).open(&self.path)?.sync_all()?;
        Ok((row, master))
    }

    fn connect(&self) -> Result<Connection, Error> {
        if !self.path.try_exists()? {
            return Err(Error::MissingStore);
        }
        let db = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(db)
    }

    /// Read the protection of a vault. Refuses any other layout before it is changed.
    fn row(&self, db: &Connection) -> Result<Row, Error> {
        let foreign: bool = db
            .query_row(
                r"SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type NOT IN ('table','index')
 OR (tbl_name NOT IN ('cantus_vault','_cantus_migrations') AND tbl_name NOT LIKE 'cadence\_%' ESCAPE '\'))",
                [],
                |r| r.get(0),
            )
            .map_err(|_| Error::UnsupportedLayout)?;
        if foreign {
            return Err(Error::UnsupportedLayout);
        }
        let row = db
            .query_row(
                "SELECT scope,kit,generation,salt,blob,sealed FROM cantus_vault
 WHERE singleton=1 AND version=1 AND generation>0 AND kit IN (0,1)
 AND length(scope)<1024 AND length(blob)<=?1 AND length(sealed)<=?1",
                [MAX_BLOB],
                |r| {
                    Ok(Row {
                        scope: r.get(0)?,
                        kit: r.get(1)?,
                        generation: r.get::<_, i64>(2)?.cast_unsigned(),
                        salt: r.get(3)?,
                        blob: r.get(4)?,
                        sealed: r.get(5)?,
                    })
                },
            )
            .map_err(|_| Error::UnsupportedLayout)?;
        let expected = format!(
            "{}:{}:{}:",
            self.namespace,
            OpusId::DEFAULT,
            OctaveId::DEFAULT
        );
        if !row.scope.starts_with(&expected) {
            return Err(Error::ScopeMismatch);
        }
        Ok(row)
    }

    /// Replace the host key and kit together, after opening the vault with the kit or the host.
    /// An open handle passes its `scope`, so it cannot change another vault moved to its path.
    fn reprotect(
        &self,
        kit: Option<&VaultKit>,
        scope: Option<&str>,
        output: VaultKitFile,
    ) -> Result<(Row, UserMasterKey), Error> {
        self.validate()?;
        let db = self.connect()?;
        let old = self.row(&db)?;
        if scope.is_some_and(|scope| scope != old.scope) {
            return Err(Error::ScopeMismatch);
        }
        if !old.kit {
            return Err(Error::UnsupportedOperation);
        }
        let key = match kit {
            Some(kit) => kit.key()?,
            None => old.host_key(self.release(&old.blob)?)?,
        };
        let generation = old.generation + 1;
        let master = old.unlock(&key)?;
        let next = self.seal(&master, old.scope.clone(), generation, Some(output))?;
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA secure_delete=ON")?;
        // One statement, so it is stored whole or not at all. Only one of several writers matches.
        let stored = db.execute(
            "UPDATE cantus_vault SET generation=?1,salt=?2,blob=?3,sealed=?4
 WHERE singleton=1 AND generation=?5 AND sealed=?6",
            params![
                next.generation.cast_signed(),
                next.salt,
                next.blob,
                next.sealed,
                old.generation.cast_signed(),
                old.sealed
            ],
        );
        self.settle(stored, &old, &next)?;
        // The log can still hold the replaced protection. Another connection may be in the way,
        // and then the last one to close clears it.
        let _ = db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        Ok((next, master))
    }

    /// A failed write may still have been stored. Only the row can tell.
    fn settle(&self, stored: rusqlite::Result<usize>, old: &Row, next: &Row) -> Result<(), Error> {
        let error = match stored {
            Ok(1) => return Ok(()),
            Ok(_) => return Err(Error::StaleRevision),
            Err(error) => error,
        };
        match self.connect().and_then(|db| self.row(&db)) {
            Ok(now) if now == *next => Ok(()),
            Ok(now) if now == *old => Err(error.into()),
            Ok(_) => Err(Error::StaleRevision),
            Err(_) => Err(Error::OutcomeUnknown),
        }
    }
}

/// An unlocked vault. It stays open until [`Self::lock`] or drop, with no timeout. Copies of data
/// already read stay with the caller.
///
/// It has no account, so nothing here signs in, syncs, shares or checks a policy. To move records
/// into an account, export and import a [backup](Self::backup). The account must use the default
/// organisation and tenant, as every vault does.
///
/// ```compile_fail,E0599
/// fn no_account(vault: &cantus::Vault) {
///     let _ = vault.user_id();
/// }
/// ```
/// ```compile_fail,E0599
/// fn no_sync(vault: &mut cantus::Vault) {
///     let _ = vault.sync();
/// }
/// ```
/// ```compile_fail,E0599
/// fn no_shared_identity(vault: &mut cantus::Vault) {
///     let _ = vault.attach_ipc();
/// }
/// ```
/// ```compile_fail,E0599
/// fn no_policy(vault: &mut cantus::Vault) {
///     let _ = vault.flush_audit(1);
/// }
/// ```
/// ```compile_fail,E0382
/// fn no_use_after_lock(vault: cantus::Vault) {
///     vault.lock();
///     let _ = vault.status();
/// }
/// ```
/// ```
/// fn diagnostics(vault: &cantus::Vault) -> Result<cantus::Status, cantus::Error> {
///     vault.status()
/// }
/// ```
pub struct Vault {
    config: VaultConfig,
    kit: bool,
    scope: String,
    schemas: Schemas,
    key: EpochKey,
    engine: RefCell<CadenceEngine<SqliteCadenceStore>>,
    watches: Watches,
}
impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Vault([REDACTED])")
    }
}
impl Vault {
    /// Register one local descriptor per collection before using it.
    pub fn register_schema(&mut self, schema: EntitySchema) -> Result<(), Error> {
        self.schemas.register(schema)
    }

    /// Whether this vault was created with a kit. If not, a lost host key loses the vault.
    #[must_use]
    pub const fn has_kit(&self) -> bool {
        self.kit
    }

    /// Save a new kit after asking the host for the key again. The previous kit stops working.
    /// It cannot protect copies of the vault file made earlier, which still open with the old kit.
    ///
    /// After any error keep both kits, since the change may have been stored.
    /// [`VaultConfig::verify_kit`] shows which one is current. Drop the other only once the vault
    /// has opened again.
    pub fn replace_kit(&mut self, output: VaultKitFile) -> Result<(), Error> {
        self.config
            .reprotect(None, Some(&self.scope), output)
            .map(drop)
    }

    /// Count active conflicts and stored records that need attention.
    pub fn status(&self) -> Result<Status, Error> {
        let data = self.data()?;
        data.status(&Access::ALL, true, Metric::Disabled, false)
    }

    /// Release the key and close every watch. This cannot recall data already returned.
    pub fn lock(self) {}

    pub(crate) fn data(&self) -> Result<DataAccess<'_>, Error> {
        Ok(DataAccess {
            schemas: &self.schemas,
            key: &self.key,
            records: Records::Sqlite(&self.engine),
            now: (self.config.clock)()?,
        })
    }
    fn archives(&self) -> Result<DataAccess<'_>, Error> {
        self.data()
    }
    const fn watches(&self) -> &Watches {
        &self.watches
    }
}
record_api!(Vault, '_, crate::data::typed::Origin::vault);
watch_api!(Vault, watches, |v| v.data().map(|data| (data, Access::ALL)));

#[cfg(test)]
mod tests;
