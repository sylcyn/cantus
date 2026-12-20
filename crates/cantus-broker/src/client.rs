//! Fluent [`BrokerClient`] connecting to a live [`crate::BrokerServer`] over TCP.
//!
//! Directly implements `cantus_cadence::SyncTransport` so any `CadenceEngine` can sync over the
//! network, while also exposing blind Mode 3 `Clef` password authentication over the exact same
//! mutually-authenticated `cantus-fermata::channel` connection.

use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use cantus_cadence::{
    CadenceError, EncryptedBlobChunk, EncryptedOpEnvelope, EncryptedPresenceFrame, OpId,
    SyncTransport, SyncWireRequest, SyncWireResponse, read_length_prefixed, write_length_prefixed,
};
use cantus_clef::{
    AuthenticatedSession, BlindRegistrationPayload, BlindRegistrationStartRequest,
    BlindRegistrationStartResponse, GroupRecord, IdentityToken, LoginChallenge, LoginProof,
    OpaqueLoginChallenge, OpaqueLoginRequest, OpaqueRegistrationClient, PasskeyAssertion,
    PasskeyCredentialRecord, PasswordPolicy, RegisterUserRequest, RegisteredUser,
    SignedRosterEvent, Username, VerifiedRosterState, replay_and_verify_roster_pinned,
};
use cantus_core::{DeviceId, GroupId, OctaveId, OpusId, RecordId};
use cantus_fermata::{
    Argon2Params, ChannelInitiator, SigningKeyPair, TransportSession, VerifyingKey,
};

use crate::error::BrokerError;
use crate::protocol::{
    BrokerRequest, BrokerResponse, BrokerServerInfo, OctaveWatchEvent, TransportSecurity,
};
use crate::server::BROKER_CHANNEL_PROLOGUE;

/// Fluent builder for [`BrokerClient`].
pub struct BrokerClientBuilder {
    identity: Option<SigningKeyPair>,
    target_addr: Option<SocketAddr>,
    expected_server_key: Option<VerifyingKey>,
    allow_unpinned_tofu: bool,
    security: TransportSecurity,
    io_timeout: Duration,
}

impl BrokerClientBuilder {
    /// Sets the target broker TCP address (e.g., `127.0.0.1:7443`).
    #[must_use]
    pub const fn connect_to(mut self, addr: SocketAddr) -> Self {
        self.target_addr = Some(addr);
        self
    }

    /// Sets the client's `Ed25519` transport identity keypair (auto-generated if omitted).
    #[must_use]
    pub fn with_client_identity(mut self, keypair: SigningKeyPair) -> Self {
        self.identity = Some(keypair);
        self
    }

    /// Pins the broker's expected `Ed25519` public transport key to block MITM attacks.
    #[must_use]
    pub const fn expect_server_key(mut self, key: VerifyingKey) -> Self {
        self.expected_server_key = Some(key);
        self
    }

    /// Explicitly opts into Trust-On-First-Use (TOFU) without a pinned server key.
    ///
    /// Disabled (`false`) by default so [`Self::connect`] fails closed unless
    /// [`Self::expect_server_key`] is provided. Only enable this during initial out-of-band
    /// provisioning where the user verifies [`BrokerClient::server_verifying_key`] before trusting
    /// the connection.
    #[must_use]
    pub const fn allow_unpinned_tofu(mut self, allow: bool) -> Self {
        self.allow_unpinned_tofu = allow;
        self
    }

    /// Explicitly opts into plaintext dev mode (must match broker `--allow-plaintext-dev`).
    #[must_use]
    pub const fn allow_plaintext_dev(mut self, allow: bool) -> Self {
        self.security = if allow {
            TransportSecurity::PlaintextDev
        } else {
            TransportSecurity::FermataChannel
        };
        self
    }

    /// Configures TCP connect/read/write timeouts (defaults to 5 seconds).
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Connects to the broker, completes the mutual `Fermata` Noise handshake (unless in dev mode),
    /// and returns a live [`BrokerClient`].
    ///
    /// Fails closed under [`TransportSecurity::FermataChannel`] unless [`Self::expect_server_key`]
    /// is pinned or [`Self::allow_unpinned_tofu`] is explicitly opted in.
    pub fn connect(self) -> Result<BrokerClient, BrokerError> {
        let addr = self
            .target_addr
            .ok_or_else(|| BrokerError::Config("broker target address not set".to_owned()))?;
        if self.security == TransportSecurity::FermataChannel
            && self.expected_server_key.is_none()
            && !self.allow_unpinned_tofu
        {
            return Err(BrokerError::Config(
                "expected_server_key must be pinned for FermataChannel connections (call expect_server_key(...) or opt in explicitly via allow_unpinned_tofu(true))".to_owned(),
            ));
        }
        let mut stream = TcpStream::connect_timeout(&addr, self.io_timeout)
            .map_err(|e| BrokerError::Io(format!("connect to {addr} failed: {e}")))?;
        let _ = stream.set_read_timeout(Some(self.io_timeout));
        let _ = stream.set_write_timeout(Some(self.io_timeout));

        let session = match self.security {
            TransportSecurity::FermataChannel => {
                let id = match self.identity {
                    Some(kp) => kp,
                    None => SigningKeyPair::generate()?,
                };
                let (init, msg1) =
                    ChannelInitiator::start(id, BROKER_CHANNEL_PROLOGUE, self.expected_server_key)?;
                write_length_prefixed(&mut stream, &msg1)?;
                let msg2 = read_length_prefixed(&mut stream)?.ok_or_else(|| {
                    BrokerError::Io("broker closed connection during handshake".to_owned())
                })?;
                let (msg3, sess) = init.finish(&msg2)?;
                write_length_prefixed(&mut stream, &msg3)?;
                Some(sess)
            }
            TransportSecurity::PlaintextDev => None,
        };

        let server_key = session.as_ref().map(TransportSession::peer_verifying_key);
        Ok(BrokerClient {
            server_key,
            conn: Mutex::new(ClientConn { stream, session }),
        })
    }
}

struct ClientConn {
    stream: TcpStream,
    session: Option<TransportSession>,
}

/// Persistent client session connected to a live [`crate::BrokerServer`].
pub struct BrokerClient {
    server_key: Option<VerifyingKey>,
    conn: Mutex<ClientConn>,
}

impl BrokerClient {
    /// Starts a fluent [`BrokerClientBuilder`].
    pub const fn builder() -> BrokerClientBuilder {
        BrokerClientBuilder {
            identity: None,
            target_addr: None,
            expected_server_key: None,
            allow_unpinned_tofu: false,
            security: TransportSecurity::FermataChannel,
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Returns the authenticated `Ed25519` public transport key of the connected broker
    /// (`None` only when explicitly running in `PlaintextDev` mode).
    pub const fn server_verifying_key(&self) -> Option<VerifyingKey> {
        self.server_key
    }

    fn rpc(&self, req: &BrokerRequest) -> Result<BrokerResponse, BrokerError> {
        self.rpc_with_read_timeout(req, None)
    }

    fn rpc_with_read_timeout(
        &self,
        req: &BrokerRequest,
        override_read_timeout: Option<Duration>,
    ) -> Result<BrokerResponse, BrokerError> {
        let plain_req = req.encode()?;
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| BrokerError::Io("client connection lock poisoned".to_owned()))?;
        let ClientConn { stream, session } = &mut *guard;
        let prev_timeout = if let Some(t) = override_read_timeout {
            let old = stream.read_timeout().ok().flatten();
            let _ = stream.set_read_timeout(Some(t));
            Some(old)
        } else {
            None
        };
        let raw_resp_res = if let Some(sess) = session.as_mut() {
            let enc_req = sess.seal_frame(&plain_req)?;
            write_length_prefixed(stream, &enc_req)?;
            read_length_prefixed(stream)?.map_or_else(
                || Err(BrokerError::Io("broker closed connection".to_owned())),
                |enc| sess.open_frame(&enc).map_err(BrokerError::from),
            )
        } else {
            write_length_prefixed(stream, &plain_req)?;
            read_length_prefixed(stream)?
                .ok_or_else(|| BrokerError::Io("broker closed connection".to_owned()))
        };
        if let Some(old) = prev_timeout {
            let _ = stream.set_read_timeout(old);
        }
        drop(guard);

        let raw_resp = raw_resp_res?;
        let resp = BrokerResponse::decode(&raw_resp)?;
        if let BrokerResponse::Error(msg) = resp {
            return Err(BrokerError::Protocol(msg));
        }
        Ok(resp)
    }

    /// Watches `(opus_id, octave_id)` over the encrypted broker channel, waking up immediately when
    /// a sibling device pushes new encrypted ops or presence frames (or after `timeout`).
    pub fn watch_octave(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        after_op_seq: u64,
        after_presence_version: u64,
        timeout: Duration,
    ) -> Result<OctaveWatchEvent, BrokerError> {
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let read_budget = timeout.saturating_add(Duration::from_secs(2));
        match self.rpc_with_read_timeout(
            &BrokerRequest::WatchOctave {
                opus_id,
                octave_id,
                after_op_seq,
                after_presence_version,
                timeout_ms,
            },
            Some(read_budget),
        )? {
            BrokerResponse::WatchUpdate(ev) => Ok(ev),
            _ => Err(BrokerError::Protocol(
                "unexpected WatchOctave response".to_owned(),
            )),
        }
    }

    /// Spawns a non-blocking background [`BrokerWatcher`] thread using this dedicated connection
    /// to deliver live [`OctaveWatchEvent`] wake-ups to `on_event` without blocking the caller.
    pub fn spawn_watcher<F>(
        self,
        opus_id: OpusId,
        octave_id: OctaveId,
        initial_op_seq: u64,
        poll_interval: Duration,
        mut on_event: F,
    ) -> BrokerWatcher
    where
        F: FnMut(OctaveWatchEvent) + Send + 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let wait_window = poll_interval.max(Duration::from_millis(25));

        let handle = thread::spawn(move || {
            let mut op_seq = initial_op_seq;
            let mut pres_ver = 0u64;
            while !thread_stop.load(Ordering::Acquire) {
                match self.watch_octave(opus_id, octave_id, op_seq, pres_ver, wait_window) {
                    Ok(ev) => {
                        if ev.has_new_ops || ev.has_new_presence {
                            op_seq = ev.latest_op_seq;
                            pres_ver = ev.presence_version;
                            on_event(ev);
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        BrokerWatcher {
            stop,
            handle: Some(handle),
        }
    }

    /// Queries the connected broker's 4-part version and public verifying keys.
    pub fn server_info(&self) -> Result<BrokerServerInfo, BrokerError> {
        match self.rpc(&BrokerRequest::ServerInfo)? {
            BrokerResponse::ServerInfo(info) => Ok(info),
            _ => Err(BrokerError::Protocol(
                "unexpected ServerInfo response".to_owned(),
            )),
        }
    }

    /// Authenticates this TCP connection using an already-issued signed [`IdentityToken`].
    ///
    /// Expiration and revocation are enforced strictly against the broker's own server-side clock.
    pub fn authenticate_session(&self, token: &IdentityToken) -> Result<(), BrokerError> {
        match self.rpc(&BrokerRequest::AuthenticateSession {
            token: token.clone(),
        })? {
            BrokerResponse::OkEmpty => Ok(()),
            _ => Err(BrokerError::Protocol(
                "unexpected AuthenticateSession response".to_owned(),
            )),
        }
    }

    /// Subscribes `device_id` to in-memory ephemeral live cursor broadcasts on this broker.
    pub fn register_presence_peer(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        device_id: DeviceId,
    ) -> Result<(), BrokerError> {
        match self.rpc(&BrokerRequest::RegisterPresencePeer {
            opus_id,
            octave_id,
            device_id,
        })? {
            BrokerResponse::OkEmpty => Ok(()),
            _ => Err(BrokerError::Protocol(
                "unexpected RegisterPresencePeer response".to_owned(),
            )),
        }
    }

    /// Blind Mode 3 `OPAQUE` password login Step 1: sends only the client-hashed username digest
    /// and blinded `KE1` point, returning an [`OpaqueLoginChallenge`] (`KE2` or fake `KE2`).
    pub fn begin_password_login(
        &self,
        opus_id: OpusId,
        username: &Username,
        ke1: &OpaqueLoginRequest,
    ) -> Result<OpaqueLoginChallenge, BrokerError> {
        let lookup_hash = username.lookup_hash(opus_id);
        match self.rpc(&BrokerRequest::BeginPasswordLogin {
            opus_id,
            username_lookup_hash: lookup_hash,
            ke1: *ke1,
        })? {
            BrokerResponse::OpaqueLoginChallenge(ch) => Ok(*ch),
            _ => Err(BrokerError::Protocol(
                "unexpected BeginPasswordLogin response".to_owned(),
            )),
        }
    }

    /// Blind Mode 3 `OPAQUE` password login Step 2: submits the `KE3` mutual AKE proof (plus
    /// optional TOTP / recovery code), binds this connection's session, and returns an
    /// offline-verifiable `IdentityToken` + encrypted UMK.
    pub fn finish_password_login(
        &self,
        proof: &LoginProof,
    ) -> Result<AuthenticatedSession, BrokerError> {
        match self.rpc(&BrokerRequest::FinishPasswordLogin {
            proof: proof.clone(),
        })? {
            BrokerResponse::AuthenticatedSession(sess) => Ok(sess),
            _ => Err(BrokerError::Protocol(
                "unexpected FinishPasswordLogin response".to_owned(),
            )),
        }
    }

    /// Blind Mode 3 `OPAQUE` registration Step 1: sends the blinded password element for server
    /// OPRF evaluation (optionally presenting a single-use invite token).
    pub fn begin_blind_registration(
        &self,
        req: &BlindRegistrationStartRequest,
    ) -> Result<BlindRegistrationStartResponse, BrokerError> {
        self.begin_blind_registration_with_invite(req, None)
    }

    /// Blind Mode 3 `OPAQUE` registration Step 1 with an explicit single-use invite token.
    pub fn begin_blind_registration_with_invite(
        &self,
        req: &BlindRegistrationStartRequest,
        invite_token: Option<[u8; 32]>,
    ) -> Result<BlindRegistrationStartResponse, BrokerError> {
        match self.rpc(&BrokerRequest::BeginBlindRegistration {
            request: req.clone(),
            invite_token,
        })? {
            BrokerResponse::BlindRegistrationStart(resp) => Ok(resp),
            _ => Err(BrokerError::Protocol(
                "unexpected BeginBlindRegistration response".to_owned(),
            )),
        }
    }

    /// Blind Mode 3 `OPAQUE` registration Step 2: commits the client-constructed blind user record
    /// and `OpaqueRegistrationRecord` to the broker.
    pub fn finish_blind_registration(
        &self,
        payload: &BlindRegistrationPayload,
    ) -> Result<(), BrokerError> {
        self.finish_blind_registration_with_invite(payload, None)
    }

    /// Blind Mode 3 `OPAQUE` registration Step 2 with an explicit single-use invite token.
    pub fn finish_blind_registration_with_invite(
        &self,
        payload: &BlindRegistrationPayload,
        invite_token: Option<[u8; 32]>,
    ) -> Result<(), BrokerError> {
        match self.rpc(&BrokerRequest::FinishBlindRegistration {
            payload: Box::new(payload.clone()),
            invite_token,
        })? {
            BrokerResponse::OkEmpty => Ok(()),
            _ => Err(BrokerError::Protocol(
                "unexpected FinishBlindRegistration response".to_owned(),
            )),
        }
    }

    /// High-level fluent helper executing 2-step `OPAQUE` blind registration strictly client-side
    /// while enforcing [`Argon2Params::MIN_PRODUCTION`] against the server's proposed parameters.
    pub fn register_blind_user_opaque(
        &self,
        req: &RegisterUserRequest,
        password_policy: &PasswordPolicy,
        now_ms: u64,
    ) -> Result<RegisteredUser, BrokerError> {
        self.register_blind_user_opaque_with_options(
            req,
            password_policy,
            Argon2Params::MIN_PRODUCTION,
            None,
            now_ms,
        )
    }

    /// Two-step `OPAQUE` blind registration with an explicit minimum [`Argon2Params`] floor
    /// (e.g., for fast unit tests or explicitly constrained devices).
    pub fn register_blind_user_opaque_with_floor(
        &self,
        req: &RegisterUserRequest,
        password_policy: &PasswordPolicy,
        min_argon2_floor: Argon2Params,
        now_ms: u64,
    ) -> Result<RegisteredUser, BrokerError> {
        self.register_blind_user_opaque_with_options(
            req,
            password_policy,
            min_argon2_floor,
            None,
            now_ms,
        )
    }

    /// Two-step `OPAQUE` blind registration presenting a single-use admin-issued invite token.
    pub fn register_blind_user_opaque_with_invite(
        &self,
        req: &RegisterUserRequest,
        password_policy: &PasswordPolicy,
        invite_token: [u8; 32],
        now_ms: u64,
    ) -> Result<RegisteredUser, BrokerError> {
        self.register_blind_user_opaque_with_options(
            req,
            password_policy,
            Argon2Params::MIN_PRODUCTION,
            Some(invite_token),
            now_ms,
        )
    }

    /// Two-step `OPAQUE` blind registration with explicit Argon2 floor and optional invite token.
    pub fn register_blind_user_opaque_with_options(
        &self,
        req: &RegisterUserRequest,
        password_policy: &PasswordPolicy,
        min_argon2_floor: Argon2Params,
        invite_token: Option<[u8; 32]>,
        now_ms: u64,
    ) -> Result<RegisteredUser, BrokerError> {
        let (client_state, start_req) = OpaqueRegistrationClient::start(req, password_policy)?;
        let start_resp = self.begin_blind_registration_with_invite(&start_req, invite_token)?;
        let (payload, registered) =
            client_state.finish_with_floor(&start_resp, min_argon2_floor, now_ms)?;
        self.finish_blind_registration_with_invite(&payload, invite_token)?;
        Ok(registered)
    }

    /// Registers a WebAuthn / Passkey public credential over encrypted TCP using an authenticated
    /// `session_token` belonging to `passkey.user_id`.
    pub fn register_passkey(
        &self,
        session_token: &IdentityToken,
        passkey: &PasskeyCredentialRecord,
    ) -> Result<(), BrokerError> {
        match self.rpc(&BrokerRequest::RegisterPasskey {
            session_token: session_token.clone(),
            passkey: passkey.clone(),
        })? {
            BrokerResponse::OkEmpty => Ok(()),
            _ => Err(BrokerError::Protocol(
                "unexpected RegisterPasskey response".to_owned(),
            )),
        }
    }

    /// Begins passwordless discoverable Passkey login over encrypted TCP.
    pub fn begin_passkey_login(&self, credential_id: &[u8]) -> Result<LoginChallenge, BrokerError> {
        match self.rpc(&BrokerRequest::BeginPasskeyLogin {
            credential_id: credential_id.to_vec(),
        })? {
            BrokerResponse::LoginChallenge(ch) => Ok(ch),
            _ => Err(BrokerError::Protocol(
                "unexpected BeginPasskeyLogin response".to_owned(),
            )),
        }
    }

    /// Completes passwordless Passkey login over encrypted TCP.
    pub fn finish_passkey_login(
        &self,
        assertion: &PasskeyAssertion,
    ) -> Result<AuthenticatedSession, BrokerError> {
        match self.rpc(&BrokerRequest::FinishPasskeyLogin {
            assertion: assertion.clone(),
        })? {
            BrokerResponse::AuthenticatedSession(sess) => Ok(sess),
            _ => Err(BrokerError::Protocol(
                "unexpected FinishPasskeyLogin response".to_owned(),
            )),
        }
    }

    /// Commits a client-signed `seq == 1` cryptographic group creation event over encrypted TCP.
    ///
    /// Founding membership and epoch are derived server-side strictly from the signed event.
    pub fn commit_group_create(
        &self,
        group: &GroupRecord,
        event: &SignedRosterEvent,
    ) -> Result<(), BrokerError> {
        match self.rpc(&BrokerRequest::CommitGroupCreate {
            group: group.clone(),
            event: event.clone(),
        })? {
            BrokerResponse::OkEmpty => Ok(()),
            _ => Err(BrokerError::Protocol(
                "unexpected CommitGroupCreate response".to_owned(),
            )),
        }
    }

    /// Commits a client-signed hash-chained group roster update or rotation over encrypted TCP.
    ///
    /// Resulting epoch and active membership are derived server-side strictly from the verified chain.
    pub fn commit_roster_update(
        &self,
        group_id: GroupId,
        event: &SignedRosterEvent,
    ) -> Result<(), BrokerError> {
        match self.rpc(&BrokerRequest::CommitRosterUpdate {
            group_id,
            event: event.clone(),
        })? {
            BrokerResponse::OkEmpty => Ok(()),
            _ => Err(BrokerError::Protocol(
                "unexpected CommitRosterUpdate response".to_owned(),
            )),
        }
    }

    /// Fetches AND cryptographically verifies the group roster chain client-side against
    /// `pinned_admin_vk`, rejecting tail truncation below `min_seq` and any history fork against
    /// `expected_min_seq_hash`.
    pub fn list_group_roster(
        &self,
        group_id: GroupId,
        pinned_admin_vk: &VerifyingKey,
        min_seq: u64,
        expected_min_seq_hash: Option<[u8; 32]>,
    ) -> Result<(Vec<SignedRosterEvent>, VerifiedRosterState), BrokerError> {
        let events = self.list_group_roster_unverified_raw(group_id)?;
        let state = replay_and_verify_roster_pinned(
            &events,
            pinned_admin_vk,
            min_seq,
            expected_min_seq_hash,
        )?;
        Ok((events, state))
    }

    /// Alias for [`Self::list_group_roster`] verifying the roster chain against `pinned_admin_vk`,
    /// `min_seq`, and optional `expected_min_seq_hash`.
    pub fn list_group_roster_verified(
        &self,
        group_id: GroupId,
        pinned_admin_vk: &VerifyingKey,
        min_seq: u64,
        expected_min_seq_hash: Option<[u8; 32]>,
    ) -> Result<(Vec<SignedRosterEvent>, VerifiedRosterState), BrokerError> {
        self.list_group_roster(group_id, pinned_admin_vk, min_seq, expected_min_seq_hash)
    }

    /// Fetches the raw, **unverified** group roster events over encrypted TCP.
    ///
    /// # Security
    /// Callers MUST verify the returned events client-side via `replay_and_verify_roster_pinned`
    /// against an out-of-band pinned Admin key before trusting membership or epoch grants. Prefer
    /// [`Self::list_group_roster`] for all normal usage.
    pub fn list_group_roster_unverified_raw(
        &self,
        group_id: GroupId,
    ) -> Result<Vec<SignedRosterEvent>, BrokerError> {
        match self.rpc(&BrokerRequest::ListGroupRoster { group_id })? {
            BrokerResponse::GroupRoster(events) => Ok(events),
            _ => Err(BrokerError::Protocol(
                "unexpected ListGroupRoster response".to_owned(),
            )),
        }
    }

    fn sync_rpc(&self, sync_req: SyncWireRequest) -> Result<SyncWireResponse, CadenceError> {
        let resp = self
            .rpc(&BrokerRequest::Sync(sync_req))
            .map_err(|e| CadenceError::Transport(e.to_string()))?;
        match resp {
            BrokerResponse::Sync(SyncWireResponse::Error { message }) => {
                Err(CadenceError::Transport(message))
            }
            BrokerResponse::Sync(inner) => Ok(inner),
            _ => Err(CadenceError::Transport(
                "unexpected broker sync response".to_owned(),
            )),
        }
    }
}

impl SyncTransport for BrokerClient {
    fn push_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        match self.sync_rpc(SyncWireRequest::PushOps {
            opus_id,
            octave_id,
            ops: ops.to_vec(),
        })? {
            SyncWireResponse::PushOpsAck { acks } => Ok(acks),
            _ => Err(CadenceError::Transport(
                "unexpected PushOps response".to_owned(),
            )),
        }
    }

    fn pull_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        let limit_u32 = u32::try_from(limit).unwrap_or(u32::MAX);
        match self.sync_rpc(SyncWireRequest::PullOps {
            opus_id,
            octave_id,
            since_seq,
            limit: limit_u32,
        })? {
            SyncWireResponse::PullOpsData { ops } => Ok(ops),
            _ => Err(CadenceError::Transport(
                "unexpected PullOps response".to_owned(),
            )),
        }
    }

    fn broadcast_presence(&self, frame: &EncryptedPresenceFrame) -> Result<(), CadenceError> {
        match self.sync_rpc(SyncWireRequest::BroadcastPresence {
            frame: frame.clone(),
        })? {
            SyncWireResponse::OkEmpty => Ok(()),
            _ => Err(CadenceError::Transport(
                "unexpected BroadcastPresence response".to_owned(),
            )),
        }
    }

    fn poll_presence(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        receiver_device_id: DeviceId,
    ) -> Result<Vec<EncryptedPresenceFrame>, CadenceError> {
        match self.sync_rpc(SyncWireRequest::PollPresence {
            opus_id,
            octave_id,
            receiver_device_id,
        })? {
            SyncWireResponse::PollPresenceData { frames } => Ok(frames),
            _ => Err(CadenceError::Transport(
                "unexpected PollPresence response".to_owned(),
            )),
        }
    }

    fn put_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        match self.sync_rpc(SyncWireRequest::PutBlobChunk {
            chunk: chunk.clone(),
        })? {
            SyncWireResponse::OkEmpty => Ok(()),
            _ => Err(CadenceError::Transport(
                "unexpected PutBlobChunk response".to_owned(),
            )),
        }
    }

    fn fetch_blob_chunk(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        match self.sync_rpc(SyncWireRequest::FetchBlobChunk {
            opus_id,
            octave_id,
            chunk_hash: *chunk_hash,
        })? {
            SyncWireResponse::BlobChunkData { chunk } => Ok(chunk),
            _ => Err(CadenceError::Transport(
                "unexpected FetchBlobChunk response".to_owned(),
            )),
        }
    }

    fn purge_record_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
        keep_op_id: OpId,
    ) -> Result<usize, CadenceError> {
        match self.sync_rpc(SyncWireRequest::PurgeRecordOps {
            opus_id,
            octave_id,
            record_id,
            keep_op_id,
        })? {
            SyncWireResponse::PurgeRecordOpsAck { purged } => {
                Ok(usize::try_from(purged).unwrap_or(usize::MAX))
            }
            _ => Err(CadenceError::Transport(
                "unexpected PurgeRecordOps response".to_owned(),
            )),
        }
    }
}

/// Non-blocking background push watcher spawned by [`BrokerClient::spawn_watcher`].
///
/// Dropping `BrokerWatcher` signals cancellation and joins the watcher thread cleanly.
pub struct BrokerWatcher {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl BrokerWatcher {
    /// Signals the background watcher loop to stop without waiting for it to exit.
    pub fn signal_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Signals cancellation and joins the background watcher thread cleanly.
    pub fn stop(&mut self) {
        self.signal_stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BrokerWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}
