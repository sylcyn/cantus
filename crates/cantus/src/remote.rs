//! Independent personal Echo logins. Only a time-limited app key is cached.
use crate::{
    Config, Credentials, Error, Replica, Session, VerifyingKey, app::Grant, replica::Binding,
    session::Records, sqlite::wrapping_key,
};
use cantus_clef::{
    ClefError, ClefService, DEFAULT_TOKEN_TTL_MS, IdentityToken, MemoryClefStore, PasswordPolicy,
    PendingPasswordLogin, RecoveryReceipt, RegisterUserRequest, SecurityEvent,
};
use cantus_echo::{EchoClient, EchoError, EchoRecoveryKit, KitStore, NewPassword, RecoveryStatus};
use cantus_fermata::{
    EpochKey, KeyId, PaddingProfile, UserMasterKey, VaultEnvelope, VaultRecipient, random_array,
};
use cantus_tonic::{SecretBytes, UserId, secret::zeroize_slice};
use std::net::SocketAddr;

#[cfg(feature = "passkeys")]
pub(crate) mod passkeys;

/// Whether the connection was lost, so the relay may or may not have acted.
fn lost(error: &EchoError) -> bool {
    use cantus_cadence::CadenceError::Transport;
    matches!(error, EchoError::Io(_) | EchoError::Cadence(Transport(_)))
}

fn relay_error(error: EchoError) -> Error {
    match error {
        _ if lost(&error) => Error::RelayUnavailable,
        EchoError::Fermata(cantus_fermata::FermataError::HandshakeFailed) => Error::RelayIdentity,
        EchoError::Clef(e @ ClefError::PasswordPolicyViolation(_)) => Error::Identity(e),
        EchoError::KitStorage => Error::KitStorage,
        EchoError::InvalidRecoveryKit => Error::InvalidRecoveryKit,
        EchoError::AccountMismatch => Error::AccountMismatch,
        EchoError::RecoveryRefused => Error::RecoveryRefused,
        EchoError::OutcomeUnknown => Error::OutcomeUnknown,
        _ => Error::Relay,
    }
}

/// A trusted Echo transport identity and its current address.
#[derive(Clone, Copy, Debug)]
pub struct EchoTarget {
    /// Current network endpoint. May change on restart.
    pub address: SocketAddr,
    /// Public key pinned out of band.
    pub node: VerifyingKey,
}

pub(crate) struct Online {
    client: EchoClient,
    token: IdentityToken,
    #[cfg(feature = "passkeys")]
    labels: passkeys::Labels,
}
impl Online {
    pub(crate) fn check(&self) -> Result<(), Error> {
        self.client
            .authenticate_session(&self.token)
            .map_err(relay_error)
    }
}

/// A new Echo account, signed in on this device.
pub struct Enrolled<'a> {
    /// Ordinary online session.
    pub session: Session<'a>,
    /// Proof that the account was created with the recovery file that was saved. Not secret.
    pub receipt: RecoveryReceipt,
}

/// A verified online login. Holds the master key, so it must not outlive the call that made it.
struct Account {
    client: EchoClient,
    token: IdentityToken,
    master: UserMasterKey,
    node: VerifyingKey,
    authority: VerifyingKey,
}

/// A verified login that has not been saved on this device yet.
struct SignedIn {
    grant: Grant,
    online: Online,
    binding: Binding,
}

fn dial(target: EchoTarget) -> Result<EchoClient, Error> {
    EchoClient::builder()
        .connect_to(target.address)
        .expect_server_key(target.node)
        .connect()
        .map_err(relay_error)
}

/// Connect and learn the authority key from the pinned relay.
fn dial_authority(target: EchoTarget) -> Result<(EchoClient, VerifyingKey), Error> {
    let client = dial(target)?;
    let info = client.server_info().map_err(relay_error)?;
    if info.node_verifying_key != target.node {
        return Err(Error::RelayIdentity);
    }
    Ok((client, info.authority_verifying_key))
}

fn login_error(error: &EchoError) -> Error {
    if lost(error) {
        return Error::RelayUnavailable;
    }
    Error::AuthenticationFailed
}

impl Account {
    /// What a device stays bound to.
    fn identity(&self, key: &EpochKey) -> Vec<u8> {
        [
            self.node.as_bytes().as_slice(),
            self.authority.as_bytes(),
            self.token.claims.user_id.as_bytes(),
            key.key_id().as_bytes(),
        ]
        .concat()
    }

    /// Reduce the login to what a session may keep.
    fn into_parts(self, config: &Config) -> Result<(Grant, Online, Vec<u8>), Error> {
        let key = config.app_key(&self.master)?;
        let identity = self.identity(&key);
        let grant = Grant {
            key,
            user: self.token.claims.user_id,
            expires: self.token.claims.expires_at_ms,
        };
        let online = Online {
            #[cfg(feature = "passkeys")]
            labels: passkeys::Labels::new(&self)?,
            client: self.client,
            token: self.token,
        };
        online.check()?;
        Ok((grant, online, identity))
    }
}

impl Credentials {
    fn text(&self) -> Result<&str, Error> {
        std::str::from_utf8(self.password.as_slice()).map_err(|_| Error::AuthenticationFailed)
    }
}

impl Config {
    fn app_key(&self, master: &UserMasterKey) -> Result<EpochKey, Error> {
        Ok(master
            .derive_app_key(self.opus, self.octave, &self.namespace)?
            .as_epoch_key()?)
    }

    /// Offline access ends when the token does, so the relay must not choose a longer life for it.
    fn verify_token(&self, token: &IdentityToken, authority: &VerifyingKey) -> Result<(), Error> {
        let claims = &token.claims;
        if claims.expires_at_ms.saturating_sub(claims.issued_at_ms) > DEFAULT_TOKEN_TTL_MS {
            return Err(ClefError::TokenInvalid.into());
        }
        Ok(token.verify_for_scope_and_audience(
            authority,
            self.opus,
            self.octave,
            cantus_echo::server::ECHO_TOKEN_AUDIENCE,
            (self.clock)()?,
        )?)
    }

    fn password_account(
        &self,
        target: EchoTarget,
        credentials: &Credentials,
    ) -> Result<Account, Error> {
        let (client, authority) = dial_authority(target)?;
        let (pending, request) = PendingPasswordLogin::start(credentials.password.as_slice())?;
        let challenge = client
            .begin_password_login(self.opus, &credentials.user, &request)
            .map_err(relay_error)?;
        let (proof, kek) = pending
            .finish(&challenge, None)
            .map_err(|_| Error::AuthenticationFailed)?;
        let session = client
            .finish_password_login(&proof)
            .map_err(|e| login_error(&e))?;
        self.verify_token(&session.token, &authority)?;
        Ok(Account {
            client,
            master: ClefService::<MemoryClefStore>::unwrap_session_master_key(&session, &kek)?,
            token: session.token,
            node: target.node,
            authority,
        })
    }

    fn sign_in(&self, target: EchoTarget, credentials: &Credentials) -> Result<SignedIn, Error> {
        let (grant, online, identity) = self
            .password_account(target, credentials)?
            .into_parts(self)?;
        let binding = seal(self, credentials, &grant, identity)?;
        Ok(SignedIn {
            grant,
            online,
            binding,
        })
    }
}

impl Replica {
    /// Create an account with a scoped invite, then sign in with its password.
    ///
    /// The private recovery file is saved to `kit` and read back before the account exists.
    /// [`Error::OutcomeUnknown`] needs [`Self::reconcile_recovery`]. After [`Error::NeedsLogin`]
    /// or [`Error::NeedsBinding`] the account exists, so call [`Self::login_remote`].
    pub fn enroll(
        &mut self,
        target: EchoTarget,
        credentials: Credentials,
        invite: [u8; 32],
        kit: &mut dyn KitStore,
    ) -> Result<Enrolled<'_>, Error> {
        if self.binding(2)?.is_some() {
            return Err(Error::AlreadyProvisioned);
        }
        let request = RegisterUserRequest::new(credentials.user.clone(), credentials.text()?)
            .in_opus(self.config.opus)
            .in_octave(self.config.octave);
        let now = (self.config.clock)()?;
        let policy = PasswordPolicy::standard();
        let created = dial(target).and_then(|client| {
            client
                .enrol_account(&request, &NewPassword::new(&policy), Some(invite), now, kit)
                .map_err(relay_error)
        });
        zeroize_slice(&mut request.password.into_bytes());
        let created = created?;
        let signed_in = self
            .config
            .sign_in(target, &credentials)
            .and_then(|login| {
                let key = self.config.app_key(&created.master_key)?;
                if login.grant.user != created.user_id || login.grant.key.key_id() != key.key_id() {
                    return Err(Error::AuthenticationFailed);
                }
                Ok(login)
            })
            .map_err(|e| Error::NeedsLogin(Box::new(e)))?;
        drop(credentials);
        Ok(Enrolled {
            session: self
                .attach(signed_in, None)
                .map_err(|e| Error::NeedsBinding(Box::new(e)))?,
            receipt: created.receipt,
        })
    }

    /// The account already on this device, which must belong to `target`.
    fn pinned(&self, target: EchoTarget) -> Result<Option<Binding>, Error> {
        let previous = self.binding(2)?;
        match &previous {
            Some(old) if old.identity.get(..32) != Some(target.node.as_bytes()) => {
                Err(Error::RelayIdentity)
            }
            _ => Ok(previous),
        }
    }

    /// Authenticate against the pinned relay and refresh the personal offline lease.
    pub fn login_remote(
        &mut self,
        target: EchoTarget,
        credentials: Credentials,
    ) -> Result<Session<'_>, Error> {
        let previous = self.pinned(target)?;
        let signed_in = self.config.sign_in(target, &credentials)?;
        drop(credentials);
        self.attach(signed_in, previous.as_ref())
    }

    fn attach(
        &mut self,
        login: SignedIn,
        previous: Option<&Binding>,
    ) -> Result<Session<'_>, Error> {
        self.bind(&login.binding, previous)?;
        self.online_session(login.grant, login.online)
    }

    fn online_session(&self, grant: Grant, online: Online) -> Result<Session<'_>, Error> {
        let mut session = Session::new(&self.config, grant, self.records()?);
        session.profile = crate::SessionProfile::EchoOnline;
        session.online = Some(online);
        session.now()?;
        Ok(session)
    }

    /// Set a new password with the current recovery file. Needs no old password and no earlier
    /// login on this device. The next file is saved to `next` before anything changes.
    ///
    /// The receipt means that the password changed and `current` no longer works. It is not a
    /// session, so call [`Self::login_remote`] next. After [`Error::OutcomeUnknown`] keep both
    /// files and call [`Self::reconcile_recovery`] with the next one.
    pub fn recover_with_kit(
        &self,
        target: EchoTarget,
        current: &EchoRecoveryKit,
        new_credentials: Credentials,
        next: &mut dyn KitStore,
    ) -> Result<RecoveryReceipt, Error> {
        self.check_kit(target, current)?;
        let receipt = dial(target)?
            .recover_account(
                current,
                &new_credentials.user,
                new_credentials.text()?,
                &NewPassword::new(&PasswordPolicy::standard()),
                next,
            )
            .map_err(relay_error);
        drop(new_credentials);
        receipt
    }

    /// Ask what became of the enrolment or recovery that saved `candidate`. An operation that
    /// has not committed is cancelled, so it is then safe to start again.
    pub fn reconcile_recovery(
        &self,
        target: EchoTarget,
        candidate: &EchoRecoveryKit,
    ) -> Result<RecoveryStatus, Error> {
        self.check_kit(target, candidate)?;
        dial(target)?.reconcile(candidate).map_err(relay_error)
    }

    /// The file must fit the target, the configured scope and any account already on this device.
    fn check_kit(&self, target: EchoTarget, kit: &EchoRecoveryKit) -> Result<(), Error> {
        if kit.node() != target.node {
            return Err(Error::RelayIdentity);
        }
        if kit.scope() != (self.config.opus, self.config.octave) {
            return Err(Error::ScopeMismatch);
        }
        let account = [
            kit.node().as_bytes().as_slice(),
            kit.authority().as_bytes(),
            kit.user_id().as_bytes(),
        ]
        .concat();
        match self.binding(2)? {
            Some(old) if !old.identity.starts_with(&account) => Err(Error::ScopeMismatch),
            _ => Ok(()),
        }
    }

    /// Unlock a cached personal grant without establishing a network session.
    /// Online revocation does not cancel a cached lease. It remains valid until
    /// its original expiry according to the trusted local clock. Only a successful
    /// remote login refreshes the cached lease.
    pub fn login_offline(&mut self, credentials: Credentials) -> Result<Session<'_>, Error> {
        let b = self.binding(2)?.ok_or(Error::MissingStore)?;
        if b.sealed.is_empty() {
            return Err(Error::NoOfflineAccess);
        }
        let config = &self.config;
        let (ctx, wrapping) = wrapping_key(config, &credentials, b.salt)?;
        let raw = SecretBytes::from_vec(
            VaultEnvelope::open_with_epoch(&ctx, &b.sealed, &wrapping)
                .map_err(|_| Error::AuthenticationFailed)?,
        );
        let account = context(config, &credentials, &b.identity);
        let grant = open_lease(config, raw.as_slice(), &b.identity, &account)?;
        self.bind(&b, Some(&b))?;
        drop(credentials);
        self.offline_session(grant)
    }

    fn offline_session(&self, grant: Grant) -> Result<Session<'_>, Error> {
        let mut session = Session::new(&self.config, grant, self.records()?);
        session.profile = crate::SessionProfile::EchoOffline;
        Ok(session)
    }
}

fn context(config: &Config, credentials: &Credentials, identity: &[u8]) -> Vec<u8> {
    [
        b"echo.personal.v1".as_slice(),
        identity,
        &credentials.user.lookup_hash(config.opus),
        config.scope().as_bytes(),
    ]
    .concat()
}

/// A lease is the app key, its expiry and the account it was made for.
fn lease(grant: &Grant, account: &[u8]) -> SecretBytes {
    let mut raw = SecretBytes::zeroed(40 + account.len());
    let bytes = raw.as_mut_slice();
    bytes[..32].copy_from_slice(grant.key.as_bytes());
    bytes[32..40].copy_from_slice(&grant.expires.to_be_bytes());
    bytes[40..].copy_from_slice(account);
    raw
}

fn open_lease(
    config: &Config,
    bytes: &[u8],
    identity: &[u8],
    account: &[u8],
) -> Result<Grant, Error> {
    if identity.len() != 96 || bytes.get(40..) != Some(account) {
        return Err(Error::ScopeMismatch);
    }
    let expires = u64::from_be_bytes(
        bytes[32..40]
            .try_into()
            .map_err(|_| Error::UnsupportedLayout)?,
    );
    if (config.clock)()? >= expires {
        return Err(Error::Expired);
    }
    let part = |range: std::ops::Range<usize>| -> Result<[u8; 16], Error> {
        identity[range]
            .try_into()
            .map_err(|_| Error::UnsupportedLayout)
    };
    Ok(Grant {
        key: EpochKey::from_bytes(
            KeyId::from_bytes(part(80..96)?),
            0,
            SecretBytes::from_vec(bytes[..32].to_vec()),
        )?,
        user: UserId::from_bytes(part(64..80)?),
        expires,
    })
}

fn seal(
    config: &Config,
    credentials: &Credentials,
    grant: &Grant,
    identity: Vec<u8>,
) -> Result<Binding, Error> {
    let raw = lease(grant, &context(config, credentials, &identity));
    let salt = random_array()?;
    let (ctx, wrapping) = wrapping_key(config, credentials, salt)?;
    let sealed = VaultEnvelope::seal(
        &ctx,
        raw.as_slice(),
        &[VaultRecipient::Epoch(&wrapping)],
        PaddingProfile::Bucket256,
    )?;
    Ok(Binding {
        version: 2,
        identity,
        salt,
        sealed,
    })
}

impl Session<'_> {
    /// Perform one bounded Cadence pull and push. Repeat while `more_pending` is true.
    pub fn sync(&mut self) -> Result<crate::SyncSummary, Error> {
        let now = self.now()?;
        let online = self.online.as_ref().ok_or(Error::UnsupportedOperation)?;
        let Records::Sqlite(engine) = &self.records else {
            return Err(Error::UnsupportedOperation);
        };
        let result = engine
            .borrow_mut()
            .sync_with(&online.client, "echo", &self.grant.key, now)?;
        Ok(result)
    }

    /// When this Echo account was created and recovered, oldest first. Show the owner a recovery
    /// they may not have made themselves.
    pub fn security_events(&self) -> Result<Vec<SecurityEvent>, Error> {
        self.now()?;
        let online = self.online.as_ref().ok_or(Error::UnsupportedOperation)?;
        online.client.security_events().map_err(relay_error)
    }
}

#[test]
fn relay_diagnostics_are_bounded() {
    for (error, message) in [
        (
            EchoError::Io("private".into()),
            "Echo transport unavailable",
        ),
        (
            EchoError::Fermata(cantus_fermata::FermataError::HandshakeFailed),
            "Echo identity verification failed",
        ),
        (
            EchoError::Protocol("private".into()),
            "Echo request rejected",
        ),
        (
            EchoError::OutcomeUnknown,
            "outcome unknown, keep every recovery file and reconcile before retrying",
        ),
    ] {
        assert_eq!(relay_error(error).to_string(), message);
    }
    assert_eq!(
        Error::AuthenticationFailed.to_string(),
        "authentication failed"
    );
    assert_eq!(Error::Recovery.to_string(), "archive verification failed");
}
