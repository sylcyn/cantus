use crate::{App, DeviceId, Error, OctaveId, OpusId, app::MemoryStore};
use cantus_clef::Username;
use cantus_tonic::SecretBytes;
use std::{
    fmt,
    path::PathBuf,
    rc::Rc,
    time::{SystemTime, UNIX_EPOCH},
};

/// Local username and password. Consumed by provisioning, login or recovery.
pub struct Credentials {
    pub(crate) user: Username,
    pub(crate) password: SecretBytes,
}
impl Credentials {
    /// Move the supplied password into redacted, zeroizing storage.
    pub fn new(user: &str, password: impl Into<String>) -> Result<Self, Error> {
        let password = SecretBytes::from_vec(password.into().into_bytes());
        Ok(Self {
            user: Username::parse(user)?,
            password,
        })
    }
}
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials([REDACTED])")
    }
}
/// Lets the owner of a local account set a new password when the old one is lost.
/// Show it once, then keep no copy.
#[must_use = "without this kit a forgotten password locks the user out for good"]
pub struct RecoveryKit(pub(crate) cantus_fermata::RecoveryKit);
impl RecoveryKit {
    /// Read a kit the user typed. Case, spaces and hyphens do not matter.
    pub fn parse(text: impl Into<String>) -> Result<Self, Error> {
        let text = SecretBytes::from_vec(text.into().into_bytes());
        std::str::from_utf8(text.as_slice())
            .ok()
            .and_then(|text| cantus_fermata::RecoveryKit::from_printable(text).ok())
            .map(Self)
            .ok_or(Error::InvalidRecoveryKit)
    }
    /// Text for the user to print or store. The caller must keep it out of logs.
    #[must_use]
    pub fn to_printable(&self) -> String {
        self.0.to_printable()
    }
}
impl fmt::Debug for RecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKit([REDACTED])")
    }
}
/// A new owner-only file reserved before issuing a recovery kit.
/// Use a trusted directory outside the workspace. A failed operation may
/// leave an empty or incomplete file. Always choose a fresh path on retry.
pub struct RecoveryKitFile(std::fs::File);
impl RecoveryKitFile {
    /// Fail before credential changes if the destination cannot be created.
    pub fn create(path: &std::path::Path) -> std::io::Result<Self> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            cantus_tonic::os_security::create_owner_only_file(path).map(Self)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = path;
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }

    /// Write one printable kit and flush it to disk. On failure use the
    /// current password to replace the kit and save it to a different path.
    pub fn save(mut self, kit: &RecoveryKit) -> std::io::Result<()> {
        use std::io::Write;
        let text = SecretBytes::from_vec(kit.to_printable().into_bytes());
        self.0.write_all(text.as_slice())?;
        self.0.write_all(b"\n")?;
        self.0.sync_all()
    }
}

/// Storage configured for an application.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Storage {
    /// Ephemeral, retained while a store handle lives.
    Memory,
    /// Persistent single-file workspace.
    Sqlite,
}
/// Selected storage and compiled features, independent of login and permissions.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// Currently selected adapter.
    pub storage: Storage,
}

/// Optional facilities compiled into the facade.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Feature {
    /// Local WebAuthn support. Prompt availability depends on the host.
    Passkeys,
    /// Persistent storage and archive support.
    Sqlite,
    /// Personal relay sessions.
    Echo,
    /// Local broker sessions.
    Ipc,
    /// Local policy and audit delivery.
    Governance,
}
impl Capabilities {
    /// Build support only. A session may still require credentials, storage or permission.
    pub const fn supports(self, feature: Feature) -> bool {
        match feature {
            Feature::Passkeys => cfg!(feature = "passkeys"),
            Feature::Sqlite => cfg!(feature = "sqlite"),
            Feature::Echo => cfg!(feature = "echo"),
            Feature::Ipc => cfg!(feature = "ipc"),
            Feature::Governance => cfg!(feature = "governance"),
        }
    }
}
/// Entry point for local applications.
pub struct Cantus;
impl Cantus {
    /// Start a private in-memory workspace in the default organisation and tenant.
    /// Select a stable device ID before creating or opening it.
    pub fn local(namespace: impl Into<String>) -> Config {
        Config {
            #[cfg(feature = "passkeys")]
            domain: None,
            schemas: std::collections::BTreeMap::new(),
            namespace: namespace.into(),
            opus: OpusId::DEFAULT,
            octave: OctaveId::DEFAULT,
            device: DeviceId::from_bytes([0; 16]),
            adapter: Adapter::Memory(MemoryStore::default()),
            clock: Rc::new(|| {
                let elapsed = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Error::Clock)?;
                u64::try_from(elapsed.as_millis()).map_err(|_| Error::Clock)
            }),
        }
    }
}
#[derive(Clone)]
pub(crate) enum Adapter {
    Memory(MemoryStore),
    Sqlite(PathBuf),
}
/// Local scope and adapter selection. Cloning retains the same memory store.
#[must_use]
#[derive(Clone)]
pub struct Config {
    #[cfg(feature = "passkeys")]
    pub(crate) domain: Option<String>,
    pub(crate) schemas: std::collections::BTreeMap<&'static str, crate::EntitySchema>,
    pub(crate) namespace: String,
    pub(crate) opus: OpusId,
    pub(crate) octave: OctaveId,
    pub(crate) device: DeviceId,
    pub(crate) adapter: Adapter,
    pub(crate) clock: Rc<dyn Fn() -> Result<u64, Error>>,
}
impl Config {
    pub(crate) fn schema<T: crate::CantusEntity>(
        &self,
    ) -> Result<Option<&crate::EntitySchema>, Error> {
        let schema = self.schemas.get(T::COLLECTION);
        if let Some(s) = schema {
            s.check::<T>()?;
        }
        Ok(schema)
    }
    /// Select a single-device SQLite workspace, reusing the device in its scope.
    /// For a new path, generate a device for creation. To pin an independently
    /// managed device instead, use [`Self::sqlite`] and [`Self::device`].
    #[cfg(feature = "sqlite")]
    pub fn local_sqlite(self, path: impl Into<PathBuf>) -> Result<Self, Error> {
        let path = path.into();
        let device = crate::sqlite::local_device(&path)?;
        Ok(self.sqlite(path).device(device))
    }
    /// Select an existing or new SQLite path. Requires the `sqlite` feature at use.
    pub fn sqlite(mut self, path: impl Into<PathBuf>) -> Self {
        self.adapter = Adapter::Sqlite(path.into());
        self
    }
    /// Select an explicit in-memory store. Reuse its handle to reopen.
    pub fn memory(mut self, store: MemoryStore) -> Self {
        self.adapter = Adapter::Memory(store);
        self
    }
    /// Select the organisation and tenant. Both have defaults, so most local apps skip this.
    pub const fn workspace(mut self, opus: OpusId, octave: OctaveId) -> Self {
        self.opus = opus;
        self.octave = octave;
        self
    }
    /// Set the persistent device identity.
    pub const fn device(mut self, id: DeviceId) -> Self {
        self.device = id;
        self
    }
    /// Supply a trusted Unix millisecond clock, e.g. for deterministic tests.
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + 'static) -> Self {
        self.clock = Rc::new(move || Ok(clock()));
        self
    }
    /// Inspect adapter selection even if it is unsupported.
    pub const fn capabilities(&self) -> Capabilities {
        Capabilities {
            storage: match self.adapter {
                Adapter::Memory(_) => Storage::Memory,
                Adapter::Sqlite(_) => Storage::Sqlite,
            },
        }
    }
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.device.is_nil()
            || self.opus.is_nil()
            || self.octave.is_nil()
            || self.namespace.len() > 255
            || self.namespace.split('.').any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
        {
            return Err(Error::InvalidScope);
        }
        if let Adapter::Sqlite(path) = &self.adapter {
            if !cfg!(feature = "sqlite") {
                return Err(Error::UnsupportedFeature);
            }
            if path.file_name().is_none() || path.as_os_str() == ":memory:" {
                return Err(Error::InvalidScope);
            }
        }
        Ok(())
    }
    pub(crate) fn scope(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.namespace, self.opus, self.octave, self.device
        )
    }
    /// Create a user account and the local workspace that holds it. Never replaces a store.
    /// The returned kit recovers that account. Show it to the user, then call [`App::confirm_recovery_kit`] with what they saved.
    pub fn create(&self, registration: Credentials) -> Result<(App, RecoveryKit), Error> {
        let created = App::create(self.clone(), &registration);
        drop(registration);
        created
    }
    /// Open an existing local workspace. Creates no account and does not sign in.
    pub fn open(&self) -> Result<App, Error> {
        App::open(self.clone())
    }
}

#[cfg(test)]
#[test]
fn replace_after_kit_output_failure() -> Result<(), Box<dyn std::error::Error>> {
    let login = || Credentials::new("alice", "Synthetic!Tasks57");
    let (mut app, first) = Cantus::local("org.test")
        .device(DeviceId::from_bytes([3; 16]))
        .create(login()?)?;
    let rotated = app.replace_recovery_kit(login()?)?;
    let path = std::env::temp_dir().join(format!("kit-test-{}", crate::new_record_id()?));
    drop(RecoveryKitFile::create(&path)?);
    let read_only = RecoveryKitFile(std::fs::File::open(&path)?);
    assert!(read_only.save(&rotated).is_err());
    assert_eq!(std::fs::metadata(&path)?.len(), 0);
    std::fs::remove_file(&path)?;
    let file = RecoveryKitFile::create(&path)?;
    let replacement = app.replace_recovery_kit(login()?)?;
    file.save(&replacement)?;
    let saved = RecoveryKit::parse(std::fs::read_to_string(&path)?.trim())?;
    std::fs::remove_file(&path)?;
    assert!(app.confirm_recovery_kit(&first).is_err());
    assert!(app.confirm_recovery_kit(&rotated).is_err());
    app.confirm_recovery_kit(&saved)?;
    Ok(())
}
