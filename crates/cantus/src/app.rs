#[cfg(feature = "passkeys")]
pub(crate) mod passkeys;
use crate::{
    Capabilities, Config, Credentials, Error, RecoveryKit, Session, UserId, config::Adapter,
    session::Records,
};
use cantus_cadence::{CadenceEngine, MemoryCadenceStore};
use cantus_clef::{
    ClefError, ClefService, ClefStore, IdentityClaims, MemoryClefStore, OctaveRecord, OpusRecord,
    PendingPasswordLogin, RegisterUserRequest, RegisteredUser,
};
use cantus_fermata::{EpochKey, SigningKeyPair, UserMasterKey};
use std::{
    cell::{Cell, OnceCell, RefCell},
    fmt,
    rc::Rc,
};

/// A shared in-process store. Clones reference the same workspace.
/// Losing the last handle discards the workspace.
#[derive(Clone, Default)]
pub struct MemoryStore(Rc<OnceCell<Memory>>);

struct Memory {
    #[cfg(feature = "passkeys")]
    methods: RefCell<passkeys::Registry>,
    scope: String,
    clef: ClefService<MemoryClefStore>,
    engine: RefCell<CadenceEngine<MemoryCadenceStore>>,
    user: UserId,
    kit_confirmed: Cell<bool>,
}

pub(crate) struct Grant {
    pub key: EpochKey,
    pub user: UserId,
    pub expires: u64,
}

/// A local workspace and the account that owns it. Sign in to access records.
pub struct App {
    pub(crate) config: Config,
    #[cfg(feature = "sqlite")]
    disk: Option<crate::sqlite::Disk>,
}

impl fmt::Debug for App {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("App")
            .field("storage", &self.capabilities().storage)
            .finish_non_exhaustive()
    }
}

impl App {
    /// Register one local descriptor per collection before login. The
    /// session borrows the app exclusively, freezing its mapping until lock.
    pub fn register_schema(&mut self, schema: crate::EntitySchema) -> Result<(), Error> {
        self.config.register(schema)
    }

    pub(crate) fn create(
        config: Config,
        credentials: &Credentials,
    ) -> Result<(Self, RecoveryKit), Error> {
        config.validate()?;
        let kit = match &config.adapter {
            Adapter::Memory(store) => {
                if store.0.get().is_some() {
                    return Err(Error::AlreadyProvisioned);
                }
                let now = (config.clock)()?;
                let service = ClefService::new(
                    MemoryClefStore::new(),
                    SigningKeyPair::generate()?,
                    EpochKey::generate(1)?,
                )
                .with_token_audience(&config.namespace);
                let owner = provision(&config, &service, credentials, now)?;
                store
                    .0
                    .set(Memory {
                        #[cfg(feature = "passkeys")]
                        methods: RefCell::default(),
                        scope: config.scope(),
                        clef: service,
                        engine: RefCell::new(CadenceEngine::new(
                            MemoryCadenceStore::new(),
                            config.opus,
                            config.octave,
                            config.device,
                            now,
                        )),
                        user: owner.user_id,
                        kit_confirmed: Cell::new(false),
                    })
                    .map_err(|_| Error::AlreadyProvisioned)?;
                RecoveryKit(owner.recovery_kit)
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(path) => crate::sqlite::create(path, &config, credentials)?,
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => return Err(Error::UnsupportedFeature),
        };
        Ok((Self::open(config)?, kit))
    }

    pub(crate) fn open(config: Config) -> Result<Self, Error> {
        config.validate()?;
        match &config.adapter {
            Adapter::Memory(store) => {
                let memory = store.0.get().ok_or(Error::MissingStore)?;
                if memory.scope != config.scope() {
                    return Err(Error::ScopeMismatch);
                }
                Ok(Self {
                    config,
                    #[cfg(feature = "sqlite")]
                    disk: None,
                })
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(path) => {
                let disk = crate::sqlite::Disk::load(path, &config)?;
                Ok(Self {
                    config,
                    disk: Some(disk),
                })
            }
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        }
    }

    /// Compiled adapters and the selected backend.
    #[must_use]
    pub const fn capabilities(&self) -> Capabilities {
        self.config.capabilities()
    }

    /// Authenticate in the configured scope. Only one live session can borrow this app.
    pub fn login(&mut self, credentials: Credentials) -> Result<Session<'_>, Error> {
        let config = &self.config;
        let now = (config.clock)()?;
        let (grant, records) = match &config.adapter {
            Adapter::Memory(store) => {
                let memory = store.0.get().ok_or(Error::MissingStore)?;
                (
                    authenticate(config, &memory.clef, &credentials, now)?,
                    Records::Memory(&memory.engine),
                )
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => {
                self.disk
                    .as_ref()
                    .ok_or(Error::MissingStore)?
                    .login(config, &credentials, now)?
            }
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => return Err(Error::UnsupportedFeature),
        };
        drop(credentials);
        Ok(Session::local(self, grant, records))
    }

    /// Set a new password for the account with its recovery kit. Cancels the old password and the used kit,
    /// and returns a replacement kit to show the user. Records are unchanged. A session
    /// already open in another process keeps its access until it locks or expires.
    /// Removes every passkey, so a lost or stolen one stops working. Add the ones still wanted again.
    pub fn recover(
        &mut self,
        kit: &RecoveryKit,
        new_login: Credentials,
    ) -> Result<RecoveryKit, Error> {
        let kit = match &self.config.adapter {
            Adapter::Memory(store) => {
                let memory = store.0.get().ok_or(Error::MissingStore)?;
                let next = recover(&self.config, &memory.clef, kit, &new_login)?;
                memory.kit_confirmed.set(false);
                #[cfg(feature = "passkeys")]
                {
                    let mut methods = memory.methods.borrow_mut();
                    methods.revision += 1;
                    methods.entries.clear();
                }
                Ok(next)
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => self.disk.as_ref().ok_or(Error::MissingStore)?.recover(
                &self.config,
                kit,
                &new_login,
            ),
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        };
        drop(new_login);
        kit
    }

    /// Issue a new kit for the account after checking its password. Cancels the previous kit.
    /// Passkeys keep working.
    pub fn replace_recovery_kit(&mut self, login: Credentials) -> Result<RecoveryKit, Error> {
        let kit = match &self.config.adapter {
            Adapter::Memory(store) => {
                let memory = store.0.get().ok_or(Error::MissingStore)?;
                let now = (self.config.clock)()?;
                let (master, claims) = unlock(&self.config, &memory.clef, &login, now)?;
                let next = memory.clef.rotate_recovery_kit(claims.user_id, &master)?;
                memory.kit_confirmed.set(false);
                #[cfg(feature = "passkeys")]
                {
                    memory.methods.borrow_mut().revision += 1;
                }
                Ok(RecoveryKit(next))
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => self
                .disk
                .as_ref()
                .ok_or(Error::MissingStore)?
                .replace_kit(&self.config, &login),
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        };
        drop(login);
        kit
    }

    /// Record that the user saved the current kit. Pass the kit they typed back.
    pub fn confirm_recovery_kit(&mut self, kit: &RecoveryKit) -> Result<(), Error> {
        match &self.config.adapter {
            Adapter::Memory(store) => {
                let memory = store.0.get().ok_or(Error::MissingStore)?;
                let user = memory.clef.store().get_user(memory.user)?;
                kit.0
                    .unwrap_master_key(&user.ok_or(Error::MissingStore)?.recovery_wrapped_umk)
                    .map_err(|_| Error::AuthenticationFailed)?;
                memory.kit_confirmed.set(true);
                Ok(())
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => self
                .disk
                .as_ref()
                .ok_or(Error::MissingStore)?
                .confirm_kit(&self.config, kit),
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        }
    }

    /// Whether the user has confirmed the current kit. Remind them while this is false.
    pub fn recovery_kit_confirmed(&self) -> Result<bool, Error> {
        match &self.config.adapter {
            Adapter::Memory(store) => Ok(store
                .0
                .get()
                .ok_or(Error::MissingStore)?
                .kit_confirmed
                .get()),
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => self
                .disk
                .as_ref()
                .ok_or(Error::MissingStore)?
                .kit_confirmed(&self.config),
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        }
    }
}

pub(crate) fn provision<S: ClefStore>(
    config: &Config,
    service: &ClefService<S>,
    credentials: &Credentials,
    now: u64,
) -> Result<RegisteredUser, Error> {
    service.store().create_opus(&OpusRecord {
        opus_id: config.opus,
        authority_verifying_key: service.authority_verifying_key(),
        created_at_ms: now,
        encrypted_metadata: vec![],
    })?;
    service.store().create_octave(&OctaveRecord {
        opus_id: config.opus,
        octave_id: config.octave,
        escrow_public_key: None,
        created_at_ms: now,
        encrypted_metadata: vec![],
    })?;
    let password = std::str::from_utf8(credentials.password.as_slice())
        .map_err(|_| Error::AuthenticationFailed)?;
    let request = RegisterUserRequest::new(credentials.user.clone(), password)
        .in_opus(config.opus)
        .in_octave(config.octave);
    let result = service.register_user(&request, now);
    let mut copy = request.password.into_bytes();
    cantus_tonic::secret::zeroize_slice(&mut copy);
    Ok(result?)
}

/// Set a new password with the kit, then replace the kit.
pub(crate) fn recover<S: ClefStore>(
    config: &Config,
    service: &ClefService<S>,
    kit: &RecoveryKit,
    login: &Credentials,
) -> Result<RecoveryKit, Error> {
    let password =
        std::str::from_utf8(login.password.as_slice()).map_err(|_| Error::AuthenticationFailed)?;
    let user = service
        .store()
        .find_user_by_lookup_hash(config.opus, &login.user.lookup_hash(config.opus))?
        .filter(|user| user.octave_id == config.octave)
        .ok_or(Error::AuthenticationFailed)?
        .user_id;
    let master = service
        .recover_account_with_kit(user, &kit.0, password, Some(&login.user))
        .map_err(|error| match error {
            ClefError::Fermata(_) => Error::AuthenticationFailed,
            other => other.into(),
        })?;
    Ok(RecoveryKit(service.rotate_recovery_kit(user, &master)?))
}

/// Check the password and open the account's master key.
pub(crate) fn unlock<S: ClefStore>(
    config: &Config,
    service: &ClefService<S>,
    credentials: &Credentials,
    now: u64,
) -> Result<(UserMasterKey, IdentityClaims), Error> {
    let (pending, request) = PendingPasswordLogin::start(credentials.password.as_slice())?;
    let challenge = service.begin_login(config.opus, &credentials.user, &request, now)?;
    let (proof, kek) = pending
        .finish(&challenge, None)
        .map_err(|_| Error::AuthenticationFailed)?;
    let session = service
        .finish_password_login(&proof, now)
        .map_err(|_| Error::AuthenticationFailed)?;
    service.verify_session_token(&session.token, now)?;
    let master = ClefService::<S>::unwrap_session_master_key(&session, &kek)?;
    let claims = session.token.claims;
    if claims.opus_id != config.opus || claims.octave_id != config.octave {
        return Err(Error::ScopeMismatch);
    }
    Ok((master, claims))
}

pub(crate) fn authenticate<S: ClefStore>(
    config: &Config,
    service: &ClefService<S>,
    credentials: &Credentials,
    now: u64,
) -> Result<Grant, Error> {
    let (master, claims) = unlock(config, service, credentials, now)?;
    let key = master
        .derive_app_key(config.opus, config.octave, &config.namespace)?
        .as_epoch_key()?;
    Ok(Grant {
        key,
        user: claims.user_id,
        expires: claims.expires_at_ms,
    })
}

impl Config {
    pub(crate) fn register(&mut self, schema: crate::EntitySchema) -> Result<(), Error> {
        if self.schemas.contains_key(schema.collection()) {
            return Err(schema
                .error(schema.collection(), crate::SchemaIssue::EntityMismatch)
                .into());
        }
        self.schemas.insert(schema.collection(), schema);
        Ok(())
    }
}
