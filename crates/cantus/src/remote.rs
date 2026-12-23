//! Independent personal Echo logins. Only a time-limited app key is cached.
use crate::{
    Config, Credentials, Error, Replica, Session, VerifyingKey, app::Grant, replica::Binding,
    session::Records, sqlite::wrapping_key,
};
use cantus_clef::{
    ClefService, IdentityToken, MemoryClefStore, PasswordPolicy, PendingPasswordLogin,
    RegisterUserRequest,
};
use cantus_echo::{EchoClient, EchoError};
use cantus_fermata::{
    EpochKey, KeyId, PaddingProfile, VaultEnvelope, VaultRecipient, random_array,
};
use cantus_tonic::{SecretBytes, UserId};
use std::net::SocketAddr;

fn relay_error(error: &EchoError) -> Error {
    match error {
        EchoError::Io(_) => Error::RelayUnavailable,
        EchoError::Fermata(cantus_fermata::FermataError::HandshakeFailed) => Error::RelayIdentity,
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
}
impl Online {
    pub(crate) fn check(&self) -> Result<(), Error> {
        self.client
            .authenticate_session(&self.token)
            .map_err(|e| relay_error(&e))
    }
}

impl Replica {
    /// Register once with a scoped invite, then perform an independent password login.
    pub fn enroll(
        &mut self,
        target: EchoTarget,
        credentials: Credentials,
        invite: [u8; 32],
    ) -> Result<Session<'_>, Error> {
        self.authenticate(target, credentials, Some(invite))
    }

    /// Authenticate against the pinned relay and refresh the personal offline lease.
    pub fn login_remote(
        &mut self,
        target: EchoTarget,
        credentials: Credentials,
    ) -> Result<Session<'_>, Error> {
        self.authenticate(target, credentials, None)
    }

    fn authenticate(
        &mut self,
        target: EchoTarget,
        credentials: Credentials,
        invite: Option<[u8; 32]>,
    ) -> Result<Session<'_>, Error> {
        let previous = self.binding(2)?;
        if let Some(old) = &previous {
            if invite.is_some() {
                return Err(Error::AlreadyProvisioned);
            }
            if old.identity.get(..32) != Some(target.node.as_bytes()) {
                return Err(Error::RelayIdentity);
            }
        }
        let config = &self.config;
        let now = (config.clock)()?;
        let client = EchoClient::builder()
            .connect_to(target.address)
            .expect_server_key(target.node)
            .connect()
            .map_err(|e| relay_error(&e))?;
        let info = client.server_info().map_err(|e| relay_error(&e))?;
        if info.node_verifying_key != target.node {
            return Err(Error::RelayIdentity);
        }
        if let Some(invite) = invite {
            let password = std::str::from_utf8(credentials.password.as_slice())
                .map_err(|_| Error::AuthenticationFailed)?;
            let request = RegisterUserRequest::new(credentials.user.clone(), password)
                .in_opus(config.opus)
                .in_octave(config.octave);
            let result = client.register_blind_user_opaque_with_invite(
                &request,
                &PasswordPolicy::standard(),
                invite,
                now,
            );
            cantus_tonic::secret::zeroize_slice(&mut request.password.into_bytes());
            result.map_err(|e| relay_error(&e))?;
        }
        let (pending, request) = PendingPasswordLogin::start(credentials.password.as_slice())?;
        let challenge = client
            .begin_password_login(config.opus, &credentials.user, &request)
            .map_err(|e| relay_error(&e))?;
        let (proof, kek) = pending
            .finish(&challenge, None)
            .map_err(|_| Error::AuthenticationFailed)?;
        let session = client
            .finish_password_login(&proof)
            .map_err(|err| match err {
                EchoError::Io(_) => Error::RelayUnavailable,
                _ => Error::AuthenticationFailed,
            })?;
        session.token.verify_for_scope_and_audience(
            &info.authority_verifying_key,
            config.opus,
            config.octave,
            cantus_echo::server::ECHO_TOKEN_AUDIENCE,
            (config.clock)()?,
        )?;
        let master = ClefService::<MemoryClefStore>::unwrap_session_master_key(&session, &kek)?;
        let key = master
            .derive_app_key(config.opus, config.octave, &config.namespace)?
            .as_epoch_key()?;
        let grant = Grant {
            key,
            user: session.token.claims.user_id,
            expires: session.token.claims.expires_at_ms,
        };
        let online = Online {
            client,
            token: session.token,
        };
        online.check()?;
        let binding = seal(
            config,
            &credentials,
            &grant,
            target.node,
            info.authority_verifying_key,
        )?;
        self.bind(&binding, previous.as_ref())?;
        let mut session = Session::new(&self.config, grant, self.records()?);
        session.profile = crate::SessionProfile::EchoOnline;
        session.online = Some(online);
        session.now()?;
        drop(credentials);
        Ok(session)
    }

    /// Unlock a cached personal grant without establishing a network session.
    /// Online revocation does not cancel a cached lease. It remains valid until
    /// its original expiry according to the trusted local clock. Only a successful
    /// remote login refreshes the cached lease.
    pub fn login_offline(&mut self, credentials: Credentials) -> Result<Session<'_>, Error> {
        let b = self.binding(2)?.ok_or(Error::MissingStore)?;
        let config = &self.config;
        let (ctx, wrapping) = wrapping_key(config, &credentials, b.salt)?;
        let raw = SecretBytes::from_vec(
            VaultEnvelope::open_with_epoch(&ctx, &b.sealed, &wrapping)
                .map_err(|_| Error::AuthenticationFailed)?,
        );
        let bytes = raw.as_slice();
        if b.identity.len() != 96
            || bytes.get(40..) != Some(context(config, &credentials, &b.identity).as_slice())
        {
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
        let user = UserId::from_bytes(
            b.identity[64..80]
                .try_into()
                .map_err(|_| Error::UnsupportedLayout)?,
        );
        let id = KeyId::from_bytes(
            b.identity[80..]
                .try_into()
                .map_err(|_| Error::UnsupportedLayout)?,
        );
        let key = EpochKey::from_bytes(id, 0, SecretBytes::from_vec(bytes[..32].to_vec()))?;
        self.bind(&b, Some(&b))?;
        drop(credentials);
        let mut session = Session::new(&self.config, Grant { key, user, expires }, self.records()?);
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

fn seal(
    config: &Config,
    credentials: &Credentials,
    grant: &Grant,
    node: VerifyingKey,
    authority: VerifyingKey,
) -> Result<Binding, Error> {
    let identity = [
        node.as_bytes().as_slice(),
        authority.as_bytes(),
        grant.user.as_bytes(),
        grant.key.key_id().as_bytes(),
    ]
    .concat();
    let suffix = context(config, credentials, &identity);
    let mut raw = SecretBytes::zeroed(40 + suffix.len());
    let bytes = raw.as_mut_slice();
    bytes[..32].copy_from_slice(grant.key.as_bytes());
    bytes[32..40].copy_from_slice(&grant.expires.to_be_bytes());
    bytes[40..].copy_from_slice(&suffix);
    let salt = random_array()?;
    let (ctx, wrapping) = wrapping_key(config, credentials, salt)?;
    let sealed = VaultEnvelope::seal(
        &ctx,
        bytes,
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
    ] {
        assert_eq!(relay_error(&error).to_string(), message);
    }
    assert_eq!(
        Error::AuthenticationFailed.to_string(),
        "authentication failed"
    );
    assert_eq!(Error::Recovery.to_string(), "archive verification failed");
}
