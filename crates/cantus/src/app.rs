use crate::{
    Capabilities, Config, Credentials, Error, Session, UserId, config::Adapter, session::Records,
};
use cantus_cadence::{CadenceEngine, MemoryCadenceStore};
use cantus_clef::{
    ClefService, ClefStore, MemoryClefStore, OctaveRecord, OpusRecord, PendingPasswordLogin,
    RegisterUserRequest,
};
use cantus_fermata::{EpochKey, SigningKeyPair};
use std::{
    cell::{OnceCell, RefCell},
    fmt,
    rc::Rc,
};

/// A shared in-process store. Clones reference the same workspace.
/// Losing the last handle discards the workspace.
#[derive(Clone, Default)]
pub struct MemoryStore(Rc<OnceCell<Memory>>);

struct Memory {
    scope: String,
    clef: ClefService<MemoryClefStore>,
    engine: RefCell<CadenceEngine<MemoryCadenceStore>>,
}

pub(crate) struct Grant {
    pub key: EpochKey,
    pub user: UserId,
    pub expires: u64,
}

/// A provisioned workspace. Sign in to access records.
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

    pub(crate) fn load(config: Config, registration: Option<Credentials>) -> Result<Self, Error> {
        config.validate()?;
        match &config.adapter {
            Adapter::Memory(store) => {
                if let Some(credentials) = registration {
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
                    provision(&config, &service, credentials, now)?;
                    store
                        .0
                        .set(Memory {
                            scope: config.scope(),
                            clef: service,
                            engine: RefCell::new(CadenceEngine::new(
                                MemoryCadenceStore::new(),
                                config.opus,
                                config.octave,
                                config.device,
                                now,
                            )),
                        })
                        .map_err(|_| Error::AlreadyProvisioned)?;
                }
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
                let disk = crate::sqlite::Disk::load(path, &config, registration)?;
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
        Ok(Session::new(config, grant, records))
    }
}

pub(crate) fn provision<S: ClefStore>(
    config: &Config,
    service: &ClefService<S>,
    credentials: Credentials,
    now: u64,
) -> Result<(), Error> {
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
    let request = RegisterUserRequest::new(credentials.user, password)
        .in_opus(config.opus)
        .in_octave(config.octave);
    let result = service.register_user(&request, now);
    let mut copy = request.password.into_bytes();
    cantus_tonic::secret::zeroize_slice(&mut copy);
    result?;
    Ok(())
}

pub(crate) fn authenticate<S: ClefStore>(
    config: &Config,
    service: &ClefService<S>,
    credentials: &Credentials,
    now: u64,
) -> Result<Grant, Error> {
    let (pending, request) = PendingPasswordLogin::start(credentials.password.as_slice())?;
    let challenge = service.begin_login(config.opus, &credentials.user, &request, now)?;
    let (proof, kek) = pending
        .finish(&challenge, None)
        .map_err(|_| Error::AuthenticationFailed)?;
    let session = service
        .finish_password_login(&proof, now)
        .map_err(|_| Error::AuthenticationFailed)?;
    service.verify_session_token(&session.token, now)?;
    let claims = &session.token.claims;
    if claims.opus_id != config.opus || claims.octave_id != config.octave {
        return Err(Error::ScopeMismatch);
    }
    let master = ClefService::<S>::unwrap_session_master_key(&session, &kek)?;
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
