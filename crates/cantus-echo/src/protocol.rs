//! Canonical binary RPC wire protocol for `cantus-echo` (Clef OPAQUE blind auth + Cadence relay).

use cantus_cadence::{SyncWireRequest, SyncWireResponse};
use cantus_clef::{
    AuthenticatedSession, BlindRegistrationPayload, BlindRegistrationStartRequest,
    BlindRegistrationStartResponse, GroupRecord, IdentityToken, LoginProof, MAX_PASSKEYS_PER_USER,
    OpaqueLoginChallenge, OpaqueLoginFinish, OpaqueLoginRequest, OpaqueLoginResponse,
    OpaqueRegistrationRecord, OpaqueRegistrationRequest, OpaqueRegistrationResponse,
    PasskeyRegistration, PasswordCredentialRecord, RecoveryPurpose, RecoveryReceipt, SecurityEvent,
    SignedRosterEvent, UserRecord,
};
use cantus_fermata::{Argon2Params, HybridPublicKey, VerifyingKey};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{DeviceId, GroupId, OctaveId, OpusId, UserId};

use crate::error::EchoError;

const ECHO_MAGIC: &[u8; 4] = b"CNBK";
const ECHO_WIRE_VERSION: u8 = 4;

const REQ_SERVER_INFO: u8 = 0x01;
const REQ_SYNC: u8 = 0x02;
const REQ_REGISTER_PRESENCE_PEER: u8 = 0x03;
const REQ_WATCH_OCTAVE: u8 = 0x04;
const REQ_AUTHENTICATE_SESSION: u8 = 0x05;
const REQ_BEGIN_LOGIN: u8 = 0x10;
const REQ_FINISH_LOGIN: u8 = 0x11;
const REQ_BEGIN_BLIND_REGISTRATION: u8 = 0x12;
const REQ_BEGIN_PASSKEY_REGISTRATION: u8 = 0x13;
const REQ_BEGIN_PASSKEY_LOGIN: u8 = 0x14;
const REQ_FINISH_PASSKEY_LOGIN: u8 = 0x15;
const REQ_FINISH_BLIND_REGISTRATION: u8 = 0x16;
const REQ_STAGE_PASSKEY: u8 = 0x17;
const REQ_ACTIVATE_PASSKEY: u8 = 0x18;
const REQ_LIST_PASSKEYS: u8 = 0x19;
const REQ_REMOVE_PASSKEY: u8 = 0x1a;
const REQ_COMMIT_GROUP_CREATE: u8 = 0x20;
const REQ_COMMIT_ROSTER_UPDATE: u8 = 0x21;
const REQ_LIST_GROUP_ROSTER: u8 = 0x22;
const REQ_BEGIN_RECOVERY_PROOF: u8 = 0x30;
const REQ_AUTHORISE_RECOVERY: u8 = 0x31;
const REQ_STAGE_RECOVERY: u8 = 0x32;
const REQ_COMMIT_RECOVERY: u8 = 0x33;
const REQ_RECONCILE_RECOVERY: u8 = 0x34;
const REQ_LIST_SECURITY_EVENTS: u8 = 0x35;

const RESP_SERVER_INFO: u8 = 0x81;
const RESP_SYNC: u8 = 0x82;
const RESP_OK_EMPTY: u8 = 0x83;
const RESP_WATCH_UPDATE: u8 = 0x84;
const RESP_PASSKEY_CHALLENGE: u8 = 0x90;
const RESP_AUTH_SESSION: u8 = 0x91;
const RESP_OPAQUE_LOGIN_CHALLENGE: u8 = 0x92;
const RESP_BLIND_REGISTRATION_START: u8 = 0x93;
const RESP_PASSKEYS: u8 = 0x94;
const RESP_GROUP_ROSTER: u8 = 0xa0;
const RESP_PROOF_CHALLENGE: u8 = 0xb0;
const RESP_RECOVERY_AUTHORISED: u8 = 0xb1;
const RESP_RECOVERY_STAGED: u8 = 0xb2;
const RESP_RECOVERY_STATUS: u8 = 0xb3;
const RESP_SECURITY_EVENTS: u8 = 0xb4;
const RESP_ERROR: u8 = 0xff;

/// Transport security mode between [`crate::EchoClient`] and [`crate::EchoServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportSecurity {
    /// Default hardened mode: mutually authenticated `cantus-fermata::channel`
    /// (`X25519 + Ed25519 + XChaCha20-Poly1305`) requiring zero TLS certificate configuration.
    FermataChannel,
    /// Explicit local-only development escape hatch (`--allow-plaintext-dev`).
    ///
    /// Payloads remain E2EE inside `Fermata` envelopes, but outer framing skips the Noise handshake.
    PlaintextDev,
}

/// Public metadata returned by [`EchoRequest::ServerInfo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchoServerInfo {
    /// Four-part build version string (e.g., `"1.0.0.12"`).
    pub four_part_version: String,
    /// Echo node's `Ed25519` transport identity key.
    pub node_verifying_key: VerifyingKey,
    /// `Clef` `Opus` authority verifying key for offline `IdentityToken` verification.
    pub authority_verifying_key: VerifyingKey,
}

/// A one-use challenge for one signed recovery step. The exact expiry is too late.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofChallenge {
    /// Random value the signature must cover.
    pub nonce: [u8; 32],
    /// Server time at which it stops working.
    pub expires_at_ms: u64,
}

/// What an authenticator returned for one assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyProof {
    /// Selected credential.
    pub credential_id: Vec<u8>,
    /// Account the credential belongs to, as the authenticator reports it.
    pub user_handle: Vec<u8>,
    /// Client data JSON that was signed.
    pub client_data: Vec<u8>,
    /// Authenticator data that was signed.
    pub authenticator_data: Vec<u8>,
    /// DER-encoded ES256 signature.
    pub signature: Vec<u8>,
}

/// One of the account's passkeys. Only the client can open the label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeySummary {
    /// Authenticator-assigned credential ID.
    pub credential_id: Vec<u8>,
    /// Label as the client sealed it.
    pub sealed_label: Vec<u8>,
}

/// What a [`EchoRequest::BeginRecoveryProof`] challenge may be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofPurpose {
    /// Open a recovery with the current recovery key.
    Recover,
    /// Ask about an operation with the key that operation declared.
    Status,
}

/// Public half of a new recovery key. Its signing key is declared when the operation starts.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCandidate {
    /// Random name of the key.
    pub locator: [u8; 32],
    /// Sealed master key.
    pub envelope: Vec<u8>,
}

/// Account details released to the holder of the current recovery key.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryGrant {
    /// Current sealed master key.
    pub envelope: Vec<u8>,
    /// Lets the client check the username before changing anything.
    pub username_lookup_hash: [u8; 32],
    /// Version of the credential being replaced.
    pub credential_version: u64,
    /// Account revision the approval must name.
    pub revision: u64,
    /// Evaluated new password with the account's scope.
    pub start: BlindRegistrationStartResponse,
}

/// Outcome of one enrolment or recovery operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryStatus {
    /// It committed.
    Committed {
        /// What was committed.
        receipt: RecoveryReceipt,
        /// Whether its recovery file is still the current one.
        active: bool,
    },
    /// It had not committed and is now cancelled.
    Cancelled,
    /// The relay has no trace of it and it can no longer commit. Either it never committed, or
    /// its file was replaced so long ago that the receipt is gone.
    NoRecord,
    /// The relay could not read its own state. Ask again.
    Unknown,
}

/// Push / long-poll wake-up event returned by [`EchoRequest::WatchOctave`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OctaveWatchEvent {
    /// Highest server-assigned op sequence observed in this account's log for the `Octave`.
    pub latest_op_seq: u64,
    /// Monotonic ephemeral presence notification counter for this account in the `Octave`.
    pub presence_version: u64,
    /// `true` when new encrypted ops arrived past `after_op_seq`.
    pub has_new_ops: bool,
    /// `true` when new ephemeral presence frames arrived past `after_presence_version`.
    pub has_new_presence: bool,
    /// `true` when the wait elapsed with no new changes.
    pub timed_out: bool,
}

/// Top-level canonical RPC request sent from a client to `cantus-echo`.
///
/// Requests carry tokens, invites and login proofs, so `Debug` prints none of them.
#[derive(Clone, PartialEq, Eq)]
pub enum EchoRequest {
    /// Queries echo version and public verifying keys.
    ServerInfo,
    /// Authenticates this TCP connection with an already-issued signed [`IdentityToken`].
    ///
    /// Expiration and future-`iat` checks are enforced strictly against the echo's own clock.
    AuthenticateSession {
        /// Signed `Clef` identity token whose `(opus_id, octave_id, user_id)` binds this connection.
        token: IdentityToken,
    },
    /// Executes one blind `Cadence` [`SyncWireRequest`] (`PushOps`, `PullOps`, `Presence`, `Blobs`,
    /// `PurgeRecordOps`).
    Sync(SyncWireRequest),
    /// Subscribes `device_id` to in-memory ephemeral live presence broadcasts for `(opus_id, octave_id)`.
    RegisterPresencePeer {
        /// Target `Opus` identifier.
        opus_id: OpusId,
        /// Target `Octave` identifier.
        octave_id: OctaveId,
        /// Subscribing client device identifier.
        device_id: DeviceId,
    },
    /// Blocks until new encrypted ops or presence frames arrive for `(opus_id, octave_id)` or
    /// `timeout_ms` elapses (capped at 30 seconds server-side).
    WatchOctave {
        /// Target `Opus` identifier.
        opus_id: OpusId,
        /// Target `Octave` identifier.
        octave_id: OctaveId,
        /// Last op sequence number already synced by the caller.
        after_op_seq: u64,
        /// Last presence notification version observed by the caller.
        after_presence_version: u64,
        /// Maximum wait duration in milliseconds.
        timeout_ms: u64,
    },
    /// Blind Mode 3 `OPAQUE` password login Step 1 (`KE1`).
    BeginPasswordLogin {
        /// Owning `Opus` identifier.
        opus_id: OpusId,
        /// Client-computed `BLAKE3` lookup hash of `(opus_id, lowercase_username)`.
        username_lookup_hash: [u8; 32],
        /// Client-generated `KE1` (`blinded_element`, `client_nonce`, `client_ephemeral_pk`).
        ke1: OpaqueLoginRequest,
    },
    /// Blind Mode 3 `OPAQUE` password login Step 2 (`KE3` + optional TOTP / recovery code).
    FinishPasswordLogin {
        /// Verified `KE3` `client_mac` proof (never contains plaintext password).
        proof: LoginProof,
    },
    /// Blind Mode 3 `OPAQUE` registration Step 1 (OPRF blind evaluation).
    BeginBlindRegistration {
        /// Blind registration start request.
        request: BlindRegistrationStartRequest,
        /// Optional single-use admin-issued registration invite token bound to `(opus_id, octave_id)`.
        invite_token: Option<[u8; 32]>,
        /// Random reference for this enrolment.
        operation_id: [u8; 16],
        /// Public signing key of the account's first recovery file.
        recovery_key: VerifyingKey,
    },
    /// Blind Mode 3 `OPAQUE` registration Step 2 (commits blind user + `OpaqueRegistrationRecord`).
    FinishBlindRegistration {
        /// Reference given to `BeginBlindRegistration`.
        operation_id: [u8; 16],
        /// Blind registration payload.
        payload: Box<BlindRegistrationPayload>,
        /// The account's first recovery key.
        recovery: RecoveryCandidate,
        /// Optional single-use admin-issued registration invite token (consumed atomically on commit).
        invite_token: Option<[u8; 32]>,
        /// Signature by the recovery key over the complete change.
        signature: [u8; 64],
    },
    /// Ask for a one-use challenge. Every locator gets the same kind of answer.
    BeginRecoveryProof {
        /// Step the challenge is for.
        purpose: ProofPurpose,
        /// Operation it is for.
        operation_id: [u8; 16],
        /// Public name of the recovery key that will sign.
        locator: [u8; 32],
    },
    /// Prove the current recovery key and open the operation named in `BeginRecoveryProof`.
    AuthoriseRecovery {
        /// Public signing key of the next recovery file.
        next_key: VerifyingKey,
        /// Blinded new password.
        password: OpaqueRegistrationRequest,
        /// Signature by the current recovery key.
        signature: [u8; 64],
    },
    /// Fix the exact change and start its password trial.
    StageRecovery {
        /// Replacement password credential.
        credential: Box<PasswordCredentialRecord>,
        /// Replacement recovery key.
        recovery: RecoveryCandidate,
        /// First message of a password exchange against `credential`.
        trial: OpaqueLoginRequest,
    },
    /// Approve and commit the staged change.
    CommitRecovery {
        /// Last message of the password trial.
        trial: OpaqueLoginFinish,
        /// Approval by the current recovery key.
        current_signature: [u8; 64],
        /// Confirmation by the next recovery key.
        next_signature: [u8; 64],
    },
    /// Report the operation named in `BeginRecoveryProof`, cancelling it if uncommitted.
    ReconcileRecovery {
        /// Signature by the key that operation declared.
        signature: [u8; 64],
    },
    /// Enrolment and recovery events of the signed-in account.
    ListSecurityEvents,
    /// Start creating a passkey. Needs a login on this connection in the last five minutes.
    BeginPasskeyRegistration,
    /// Submit the created credential. Nothing is stored until it is activated.
    StagePasskey(Box<PasskeyRegistration>),
    /// Prove the staged credential can sign in, then store it.
    ActivatePasskey(Box<PasskeyProof>),
    /// Start a sign-in with whichever passkey the user picks.
    BeginPasskeyLogin,
    /// Finish the sign-in this connection began.
    FinishPasskeyLogin(Box<PasskeyProof>),
    /// List the account's passkeys.
    ListPasskeys,
    /// Remove a passkey and end the account's sessions. Needs a login like registration.
    RemovePasskey {
        /// Credential to remove.
        credential_id: Vec<u8>,
    },
    /// Commits a client-signed `seq == 1` cryptographic group creation event.
    ///
    /// Authoritative founding members and initial epoch are derived server-side solely by
    /// replaying `event`.
    CommitGroupCreate {
        /// Blind group header record.
        group: GroupRecord,
        /// Admin-signed `seq = 1` roster event.
        event: SignedRosterEvent,
    },
    /// Commits a client-signed hash-chained roster update or member revocation + epoch rotation.
    ///
    /// Authoritative `current_epoch` and active `members` are derived server-side strictly by
    /// replaying the verified roster chain.
    CommitRosterUpdate {
        /// Target group identifier.
        group_id: GroupId,
        /// Admin-signed chained roster event.
        event: SignedRosterEvent,
    },
    /// Retrieves the verified hash-chained Admin-signed roster event history for `group_id`.
    ListGroupRoster {
        /// Target group identifier.
        group_id: GroupId,
    },
}

/// Top-level canonical RPC response returned by `cantus-echo`.
///
/// `Debug` prints no contents.
#[derive(Clone, PartialEq, Eq)]
pub enum EchoResponse {
    /// Echo metadata and public keys.
    ServerInfo(EchoServerInfo),
    /// Wrapped blind `Cadence` [`SyncWireResponse`].
    Sync(SyncWireResponse),
    /// Empty acknowledgment.
    OkEmpty,
    /// Push / long-poll wake-up event for an `Octave`.
    WatchUpdate(OctaveWatchEvent),
    /// Nonce for the passkey step this connection began. The client derives the challenge.
    PasskeyChallenge([u8; 32]),
    /// The account's passkeys, oldest first.
    Passkeys(Vec<PasskeySummary>),
    /// RFC 9807 `OPAQUE` password login challenge (`KE2`, or fake `KE2` for unknown/disabled accounts).
    OpaqueLoginChallenge(Box<OpaqueLoginChallenge>),
    /// RFC 9807 `OPAQUE` registration OPRF evaluation response.
    BlindRegistrationStart(BlindRegistrationStartResponse, ProofChallenge),
    /// Challenge for a signed recovery step.
    ProofChallenge(ProofChallenge),
    /// The current recovery key was accepted.
    RecoveryAuthorised(Box<RecoveryGrant>),
    /// The change is fixed. Finish the trial and sign the approval challenge.
    RecoveryStaged(Box<OpaqueLoginChallenge>, ProofChallenge),
    /// Outcome of an enrolment, recovery or reconciliation.
    RecoveryStatus(RecoveryStatus),
    /// Security events of the signed-in account.
    SecurityEvents(Vec<SecurityEvent>),
    /// Authenticated session carrying offline-verifiable `IdentityToken` + encrypted UMK envelope.
    AuthenticatedSession(AuthenticatedSession),
    /// Ordered Admin-signed hash-chained group roster events.
    GroupRoster(Vec<SignedRosterEvent>),
    /// Structured error string.
    Error(String),
}

fn read_fixed<const N: usize>(
    dec: &mut WireDecoder<'_>,
    label: &str,
) -> Result<[u8; N], EchoError> {
    dec.read_bytes()?
        .try_into()
        .map_err(|_| EchoError::Protocol(format!("invalid {label} length")))
}

pub(crate) fn encode_blind_registration(
    enc: &mut WireEncoder,
    p: &BlindRegistrationPayload,
) -> Result<(), EchoError> {
    enc.write_id16(p.user.user_id.as_bytes());
    enc.write_id16(p.user.opus_id.as_bytes());
    enc.write_id16(p.user.octave_id.as_bytes());
    enc.write_bytes(&p.user.username_lookup_hash)?;
    enc.write_bytes(p.user.encryption_public_key.x25519_bytes())?;
    enc.write_bytes(p.user.encryption_public_key.mlkem_bytes())?;
    enc.write_bytes(p.user.signing_verifying_key.as_bytes())?;
    enc.write_bytes(&p.user.encrypted_profile)?;
    enc.write_bytes(&p.user.recovery_wrapped_umk)?;
    enc.write_bool(p.user.disabled);
    enc.write_u64(p.user.created_at_ms);

    encode_password_credential(enc, &p.credential)
}

pub(crate) fn encode_password_credential(
    enc: &mut WireEncoder,
    credential: &PasswordCredentialRecord,
) -> Result<(), EchoError> {
    enc.write_id16(credential.user_id.as_bytes());
    enc.write_u32(credential.argon2_params.memory_kib);
    enc.write_u32(credential.argon2_params.iterations);
    enc.write_u32(credential.argon2_params.lanes);
    enc.write_bytes(&credential.opaque_record.to_bytes())?;
    enc.write_bytes(&credential.encrypted_umk)?;
    enc.write_u64(credential.credential_version);
    Ok(())
}

fn decode_password_credential(
    dec: &mut WireDecoder<'_>,
) -> Result<PasswordCredentialRecord, EchoError> {
    Ok(PasswordCredentialRecord {
        user_id: UserId::from_bytes(dec.read_id16()?),
        argon2_params: Argon2Params {
            memory_kib: dec.read_u32()?,
            iterations: dec.read_u32()?,
            lanes: dec.read_u32()?,
        },
        opaque_record: OpaqueRegistrationRecord::from_bytes(dec.read_bytes()?)?,
        encrypted_umk: dec.read_bytes()?.to_vec(),
        credential_version: dec.read_u64()?,
    })
}

fn encode_candidate(enc: &mut WireEncoder, c: &RecoveryCandidate) -> Result<(), EchoError> {
    enc.write_bytes(&c.locator)?;
    enc.write_bytes(&c.envelope)?;
    Ok(())
}

fn decode_candidate(dec: &mut WireDecoder<'_>) -> Result<RecoveryCandidate, EchoError> {
    Ok(RecoveryCandidate {
        locator: read_fixed(dec, "locator")?,
        envelope: dec.read_bytes()?.to_vec(),
    })
}

fn encode_passkey_proof(enc: &mut WireEncoder, proof: &PasskeyProof) -> Result<(), EchoError> {
    enc.write_bytes(&proof.credential_id)?;
    enc.write_bytes(&proof.user_handle)?;
    enc.write_bytes(&proof.client_data)?;
    enc.write_bytes(&proof.authenticator_data)?;
    enc.write_bytes(&proof.signature)?;
    Ok(())
}

fn decode_passkey_proof(dec: &mut WireDecoder<'_>) -> Result<PasskeyProof, EchoError> {
    Ok(PasskeyProof {
        credential_id: dec.read_bytes()?.to_vec(),
        user_handle: dec.read_bytes()?.to_vec(),
        client_data: dec.read_bytes()?.to_vec(),
        authenticator_data: dec.read_bytes()?.to_vec(),
        signature: dec.read_bytes()?.to_vec(),
    })
}

fn encode_proof(enc: &mut WireEncoder, proof: &ProofChallenge) -> Result<(), EchoError> {
    enc.write_bytes(&proof.nonce)?;
    enc.write_u64(proof.expires_at_ms);
    Ok(())
}

fn decode_proof(dec: &mut WireDecoder<'_>) -> Result<ProofChallenge, EchoError> {
    Ok(ProofChallenge {
        nonce: read_fixed(dec, "challenge")?,
        expires_at_ms: dec.read_u64()?,
    })
}

fn encode_registration_start(
    enc: &mut WireEncoder,
    resp: &BlindRegistrationStartResponse,
) -> Result<(), EchoError> {
    enc.write_id16(resp.user_id.as_bytes());
    enc.write_id16(resp.opus_id.as_bytes());
    enc.write_id16(resp.octave_id.as_bytes());
    enc.write_u32(resp.argon2_params.memory_kib);
    enc.write_u32(resp.argon2_params.iterations);
    enc.write_u32(resp.argon2_params.lanes);
    enc.write_bytes(&resp.opaque_response.evaluated_element)?;
    enc.write_bytes(&resp.opaque_response.server_public_key)?;
    Ok(())
}

fn decode_registration_start(
    dec: &mut WireDecoder<'_>,
) -> Result<BlindRegistrationStartResponse, EchoError> {
    Ok(BlindRegistrationStartResponse {
        user_id: UserId::from_bytes(dec.read_id16()?),
        opus_id: OpusId::from_bytes(dec.read_id16()?),
        octave_id: OctaveId::from_bytes(dec.read_id16()?),
        argon2_params: Argon2Params {
            memory_kib: dec.read_u32()?,
            iterations: dec.read_u32()?,
            lanes: dec.read_u32()?,
        },
        opaque_response: OpaqueRegistrationResponse {
            evaluated_element: read_fixed::<32>(dec, "evaluated_element")?,
            server_public_key: read_fixed::<32>(dec, "server_public_key")?,
        },
    })
}

fn decode_purpose(dec: &mut WireDecoder<'_>) -> Result<RecoveryPurpose, EchoError> {
    RecoveryPurpose::from_u8(dec.read_u8()?)
        .ok_or_else(|| EchoError::Protocol("unknown recovery purpose".to_owned()))
}

fn encode_status(enc: &mut WireEncoder, status: &RecoveryStatus) -> Result<(), EchoError> {
    match status {
        RecoveryStatus::Committed { receipt, active } => {
            enc.write_u8(1);
            enc.write_bytes(&receipt.operation_id)?;
            enc.write_u8(receipt.purpose.to_u8());
            enc.write_id16(receipt.user_id.as_bytes());
            enc.write_bytes(&receipt.fingerprint)?;
            enc.write_bytes(receipt.verifying_key.as_bytes())?;
            enc.write_u64(receipt.generation);
            enc.write_u64(receipt.committed_at_ms);
            enc.write_bool(*active);
        }
        RecoveryStatus::Cancelled => enc.write_u8(2),
        RecoveryStatus::NoRecord => enc.write_u8(3),
        RecoveryStatus::Unknown => enc.write_u8(4),
    }
    Ok(())
}

fn decode_status(dec: &mut WireDecoder<'_>) -> Result<RecoveryStatus, EchoError> {
    Ok(match dec.read_u8()? {
        1 => RecoveryStatus::Committed {
            receipt: RecoveryReceipt {
                operation_id: read_fixed(dec, "operation")?,
                purpose: decode_purpose(dec)?,
                user_id: UserId::from_bytes(dec.read_id16()?),
                fingerprint: read_fixed(dec, "fingerprint")?,
                verifying_key: VerifyingKey::from_bytes(read_fixed(dec, "recovery key")?),
                generation: dec.read_u64()?,
                committed_at_ms: dec.read_u64()?,
            },
            active: dec.read_bool()?,
        },
        2 => RecoveryStatus::Cancelled,
        3 => RecoveryStatus::NoRecord,
        4 => RecoveryStatus::Unknown,
        _ => return Err(EchoError::Protocol("unknown recovery status".to_owned())),
    })
}

fn decode_blind_registration(
    dec: &mut WireDecoder<'_>,
) -> Result<BlindRegistrationPayload, EchoError> {
    let user_id = UserId::from_bytes(dec.read_id16()?);
    let opus_id = OpusId::from_bytes(dec.read_id16()?);
    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
    let username_lookup_hash = read_fixed::<32>(dec, "lookup hash")?;
    let x25519_pk = read_fixed::<32>(dec, "x25519 pk")?;
    let mlkem_ek = dec.read_bytes()?.to_vec();
    let encryption_public_key = HybridPublicKey::from_parts(x25519_pk, mlkem_ek)?;
    let sig_pk = read_fixed::<32>(dec, "signing pk")?;
    let encrypted_profile = dec.read_bytes()?.to_vec();
    let recovery_wrapped_umk = dec.read_bytes()?.to_vec();
    let disabled = dec.read_bool()?;
    let created_at_ms = dec.read_u64()?;

    let credential = decode_password_credential(dec)?;

    Ok(BlindRegistrationPayload {
        user: UserRecord {
            user_id,
            opus_id,
            octave_id,
            username_lookup_hash,
            encryption_public_key,
            signing_verifying_key: VerifyingKey::from_bytes(sig_pk),
            encrypted_profile,
            recovery_wrapped_umk,
            disabled,
            min_token_issued_at_ms: 0,
            revision: 0,
            session_generation: 0,
            created_at_ms,
        },
        credential,
    })
}

fn encode_group_record(enc: &mut WireEncoder, g: &GroupRecord) -> Result<(), EchoError> {
    enc.write_id16(g.group_id.as_bytes());
    enc.write_id16(g.opus_id.as_bytes());
    enc.write_id16(g.octave_id.as_bytes());
    enc.write_bytes(g.admin_verifying_key.as_bytes())?;
    enc.write_u32(g.current_epoch);
    enc.write_bytes(&g.encrypted_metadata)?;
    enc.write_u64(g.created_at_ms);
    Ok(())
}

fn decode_group_record(dec: &mut WireDecoder<'_>) -> Result<GroupRecord, EchoError> {
    let group_id = GroupId::from_bytes(dec.read_id16()?);
    let opus_id = OpusId::from_bytes(dec.read_id16()?);
    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
    let admin_vk = read_fixed::<32>(dec, "admin vk")?;
    let current_epoch = dec.read_u32()?;
    let encrypted_metadata = dec.read_bytes()?.to_vec();
    let created_at_ms = dec.read_u64()?;
    Ok(GroupRecord {
        group_id,
        opus_id,
        octave_id,
        admin_verifying_key: VerifyingKey::from_bytes(admin_vk),
        current_epoch,
        encrypted_metadata,
        created_at_ms,
    })
}

fn encode_opaque_challenge(
    enc: &mut WireEncoder,
    ch: &OpaqueLoginChallenge,
) -> Result<(), EchoError> {
    enc.write_bytes(&ch.challenge_id)?;
    enc.write_id16(ch.user_id.as_bytes());
    enc.write_id16(ch.opus_id.as_bytes());
    enc.write_id16(ch.octave_id.as_bytes());
    enc.write_bytes(&ch.ke2.evaluated_element)?;
    enc.write_bytes(&ch.ke2.masking_nonce)?;
    enc.write_bytes(&ch.ke2.masked_response)?;
    enc.write_bytes(&ch.ke2.server_nonce)?;
    enc.write_bytes(&ch.ke2.server_ephemeral_pk)?;
    enc.write_bytes(&ch.ke2.server_mac)?;
    enc.write_u32(ch.ke2.argon2_params.memory_kib);
    enc.write_u32(ch.ke2.argon2_params.iterations);
    enc.write_u32(ch.ke2.argon2_params.lanes);
    enc.write_u64(ch.expires_at_ms);
    Ok(())
}

fn decode_opaque_challenge(dec: &mut WireDecoder<'_>) -> Result<OpaqueLoginChallenge, EchoError> {
    let challenge_id = read_fixed::<16>(dec, "challenge_id")?;
    let user_id = UserId::from_bytes(dec.read_id16()?);
    let opus_id = OpusId::from_bytes(dec.read_id16()?);
    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
    let evaluated_element = read_fixed::<32>(dec, "evaluated_element")?;
    let masking_nonce = read_fixed::<32>(dec, "masking_nonce")?;
    let masked_response = read_fixed::<96>(dec, "masked_response")?;
    let server_nonce = read_fixed::<32>(dec, "server_nonce")?;
    let server_ephemeral_pk = read_fixed::<32>(dec, "server_ephemeral_pk")?;
    let server_mac = read_fixed::<32>(dec, "server_mac")?;
    let argon2_params = Argon2Params {
        memory_kib: dec.read_u32()?,
        iterations: dec.read_u32()?,
        lanes: dec.read_u32()?,
    };
    let expires_at_ms = dec.read_u64()?;
    Ok(OpaqueLoginChallenge {
        challenge_id,
        user_id,
        opus_id,
        octave_id,
        ke2: OpaqueLoginResponse {
            evaluated_element,
            masking_nonce,
            masked_response,
            server_nonce,
            server_ephemeral_pk,
            server_mac,
            argon2_params,
        },
        expires_at_ms,
    })
}

impl std::fmt::Debug for EchoRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EchoRequest([REDACTED])")
    }
}

impl std::fmt::Debug for EchoResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EchoResponse([REDACTED])")
    }
}

impl EchoRequest {
    /// Encodes this request into canonical binary bytes.
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> Result<Vec<u8>, EchoError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(ECHO_MAGIC)?;
        enc.write_u8(ECHO_WIRE_VERSION);
        match self {
            Self::ServerInfo => enc.write_u8(REQ_SERVER_INFO),
            Self::AuthenticateSession { token } => {
                enc.write_u8(REQ_AUTHENTICATE_SESSION);
                enc.write_bytes(&token.to_bytes()?)?;
            }
            Self::Sync(sync_req) => {
                enc.write_u8(REQ_SYNC);
                enc.write_bytes(&sync_req.encode()?)?;
            }
            Self::RegisterPresencePeer {
                opus_id,
                octave_id,
                device_id,
            } => {
                enc.write_u8(REQ_REGISTER_PRESENCE_PEER);
                enc.write_id16(opus_id.as_bytes());
                enc.write_id16(octave_id.as_bytes());
                enc.write_id16(device_id.as_bytes());
            }
            Self::BeginPasswordLogin {
                opus_id,
                username_lookup_hash,
                ke1,
            } => {
                enc.write_u8(REQ_BEGIN_LOGIN);
                enc.write_id16(opus_id.as_bytes());
                enc.write_bytes(username_lookup_hash)?;
                enc.write_bytes(&ke1.blinded_element)?;
                enc.write_bytes(&ke1.client_nonce)?;
                enc.write_bytes(&ke1.client_ephemeral_pk)?;
            }
            Self::FinishPasswordLogin { proof } => {
                enc.write_u8(REQ_FINISH_LOGIN);
                enc.write_bytes(&proof.challenge_id)?;
                enc.write_bytes(&proof.ke3.client_mac)?;
                match proof.totp_code {
                    Some(code) => {
                        enc.write_bool(true);
                        enc.write_u32(code);
                    }
                    None => enc.write_bool(false),
                }
                match &proof.totp_recovery_code {
                    Some(rc) => {
                        enc.write_bool(true);
                        enc.write_str(rc)?;
                    }
                    None => enc.write_bool(false),
                }
            }
            Self::BeginBlindRegistration {
                request: req,
                invite_token,
                operation_id,
                recovery_key,
            } => {
                enc.write_u8(REQ_BEGIN_BLIND_REGISTRATION);
                enc.write_id16(req.opus_id.as_bytes());
                enc.write_id16(req.octave_id.as_bytes());
                enc.write_bytes(&req.username_lookup_hash)?;
                enc.write_bytes(&req.opaque_request.blinded_element)?;
                enc.write_bytes(operation_id)?;
                enc.write_bytes(recovery_key.as_bytes())?;
                match invite_token {
                    Some(tok) => {
                        enc.write_bool(true);
                        enc.write_bytes(tok)?;
                    }
                    None => enc.write_bool(false),
                }
            }
            Self::BeginRecoveryProof {
                purpose,
                operation_id,
                locator,
            } => {
                enc.write_u8(REQ_BEGIN_RECOVERY_PROOF);
                enc.write_bool(*purpose == ProofPurpose::Status);
                enc.write_bytes(operation_id)?;
                enc.write_bytes(locator)?;
            }
            Self::AuthoriseRecovery {
                next_key,
                password,
                signature,
            } => {
                enc.write_u8(REQ_AUTHORISE_RECOVERY);
                enc.write_bytes(next_key.as_bytes())?;
                enc.write_bytes(&password.blinded_element)?;
                enc.write_bytes(signature)?;
            }
            Self::StageRecovery {
                credential,
                recovery,
                trial,
            } => {
                enc.write_u8(REQ_STAGE_RECOVERY);
                encode_password_credential(&mut enc, credential)?;
                encode_candidate(&mut enc, recovery)?;
                enc.write_bytes(&trial.blinded_element)?;
                enc.write_bytes(&trial.client_nonce)?;
                enc.write_bytes(&trial.client_ephemeral_pk)?;
            }
            Self::CommitRecovery {
                trial,
                current_signature,
                next_signature,
            } => {
                enc.write_u8(REQ_COMMIT_RECOVERY);
                enc.write_bytes(&trial.client_mac)?;
                enc.write_bytes(current_signature)?;
                enc.write_bytes(next_signature)?;
            }
            Self::ReconcileRecovery { signature } => {
                enc.write_u8(REQ_RECONCILE_RECOVERY);
                enc.write_bytes(signature)?;
            }
            Self::ListSecurityEvents => enc.write_u8(REQ_LIST_SECURITY_EVENTS),
            Self::FinishBlindRegistration {
                operation_id,
                payload,
                recovery,
                invite_token,
                signature,
            } => {
                enc.write_u8(REQ_FINISH_BLIND_REGISTRATION);
                enc.write_bytes(operation_id)?;
                encode_blind_registration(&mut enc, payload)?;
                encode_candidate(&mut enc, recovery)?;
                enc.write_bytes(signature)?;
                match invite_token {
                    Some(tok) => {
                        enc.write_bool(true);
                        enc.write_bytes(tok)?;
                    }
                    None => enc.write_bool(false),
                }
            }
            Self::BeginPasskeyRegistration => enc.write_u8(REQ_BEGIN_PASSKEY_REGISTRATION),
            Self::StagePasskey(request) => {
                enc.write_u8(REQ_STAGE_PASSKEY);
                enc.write_bytes(&request.credential_id)?;
                enc.write_bytes(&request.client_data)?;
                enc.write_bytes(&request.attestation)?;
                enc.write_bytes(&request.sealed_master_key)?;
                enc.write_bytes(&request.sealed_label)?;
            }
            Self::ActivatePasskey(proof) => {
                enc.write_u8(REQ_ACTIVATE_PASSKEY);
                encode_passkey_proof(&mut enc, proof)?;
            }
            Self::BeginPasskeyLogin => enc.write_u8(REQ_BEGIN_PASSKEY_LOGIN),
            Self::FinishPasskeyLogin(proof) => {
                enc.write_u8(REQ_FINISH_PASSKEY_LOGIN);
                encode_passkey_proof(&mut enc, proof)?;
            }
            Self::ListPasskeys => enc.write_u8(REQ_LIST_PASSKEYS),
            Self::RemovePasskey { credential_id } => {
                enc.write_u8(REQ_REMOVE_PASSKEY);
                enc.write_bytes(credential_id)?;
            }
            Self::CommitGroupCreate { group, event } => {
                enc.write_u8(REQ_COMMIT_GROUP_CREATE);
                encode_group_record(&mut enc, group)?;
                enc.write_bytes(&event.to_bytes()?)?;
            }
            Self::CommitRosterUpdate { group_id, event } => {
                enc.write_u8(REQ_COMMIT_ROSTER_UPDATE);
                enc.write_id16(group_id.as_bytes());
                enc.write_bytes(&event.to_bytes()?)?;
            }
            Self::ListGroupRoster { group_id } => {
                enc.write_u8(REQ_LIST_GROUP_ROSTER);
                enc.write_id16(group_id.as_bytes());
            }
            Self::WatchOctave {
                opus_id,
                octave_id,
                after_op_seq,
                after_presence_version,
                timeout_ms,
            } => {
                enc.write_u8(REQ_WATCH_OCTAVE);
                enc.write_id16(opus_id.as_bytes());
                enc.write_id16(octave_id.as_bytes());
                enc.write_u64(*after_op_seq);
                enc.write_u64(*after_presence_version);
                enc.write_u64(*timeout_ms);
            }
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`EchoRequest`].
    #[allow(clippy::too_many_lines)]
    pub fn decode(bytes: &[u8]) -> Result<Self, EchoError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != ECHO_MAGIC || dec.read_u8()? != ECHO_WIRE_VERSION {
            return Err(EchoError::Protocol("invalid echo wire header".to_owned()));
        }
        let req = match dec.read_u8()? {
            REQ_SERVER_INFO => Self::ServerInfo,
            REQ_AUTHENTICATE_SESSION => Self::AuthenticateSession {
                token: IdentityToken::from_bytes(dec.read_bytes()?)?,
            },
            REQ_SYNC => Self::Sync(SyncWireRequest::decode(dec.read_bytes()?)?),
            REQ_REGISTER_PRESENCE_PEER => Self::RegisterPresencePeer {
                opus_id: OpusId::from_bytes(dec.read_id16()?),
                octave_id: OctaveId::from_bytes(dec.read_id16()?),
                device_id: DeviceId::from_bytes(dec.read_id16()?),
            },
            REQ_WATCH_OCTAVE => Self::WatchOctave {
                opus_id: OpusId::from_bytes(dec.read_id16()?),
                octave_id: OctaveId::from_bytes(dec.read_id16()?),
                after_op_seq: dec.read_u64()?,
                after_presence_version: dec.read_u64()?,
                timeout_ms: dec.read_u64()?,
            },
            REQ_BEGIN_LOGIN => {
                let opus_id = OpusId::from_bytes(dec.read_id16()?);
                let username_lookup_hash = read_fixed::<32>(&mut dec, "lookup hash")?;
                let blinded_element = read_fixed::<32>(&mut dec, "blinded_element")?;
                let client_nonce = read_fixed::<32>(&mut dec, "client_nonce")?;
                let client_ephemeral_pk = read_fixed::<32>(&mut dec, "client_ephemeral_pk")?;
                Self::BeginPasswordLogin {
                    opus_id,
                    username_lookup_hash,
                    ke1: OpaqueLoginRequest {
                        blinded_element,
                        client_nonce,
                        client_ephemeral_pk,
                    },
                }
            }
            REQ_FINISH_LOGIN => {
                let challenge_id = read_fixed::<16>(&mut dec, "challenge_id")?;
                let client_mac = read_fixed::<32>(&mut dec, "client_mac")?;
                let totp_code = if dec.read_bool()? {
                    Some(dec.read_u32()?)
                } else {
                    None
                };
                let totp_recovery_code = if dec.read_bool()? {
                    Some(dec.read_str()?.to_owned())
                } else {
                    None
                };
                Self::FinishPasswordLogin {
                    proof: LoginProof {
                        challenge_id,
                        ke3: OpaqueLoginFinish { client_mac },
                        totp_code,
                        totp_recovery_code,
                    },
                }
            }
            REQ_BEGIN_BLIND_REGISTRATION => {
                let request = BlindRegistrationStartRequest {
                    opus_id: OpusId::from_bytes(dec.read_id16()?),
                    octave_id: OctaveId::from_bytes(dec.read_id16()?),
                    username_lookup_hash: read_fixed::<32>(&mut dec, "lookup hash")?,
                    opaque_request: OpaqueRegistrationRequest {
                        blinded_element: read_fixed::<32>(&mut dec, "blinded_element")?,
                    },
                };
                let operation_id = read_fixed(&mut dec, "operation")?;
                let recovery_key = VerifyingKey::from_bytes(read_fixed(&mut dec, "recovery key")?);
                let invite_token = if dec.read_bool()? {
                    Some(read_fixed::<32>(&mut dec, "invite_token")?)
                } else {
                    None
                };
                Self::BeginBlindRegistration {
                    request,
                    invite_token,
                    operation_id,
                    recovery_key,
                }
            }
            REQ_FINISH_BLIND_REGISTRATION => {
                let operation_id = read_fixed(&mut dec, "operation")?;
                let payload = Box::new(decode_blind_registration(&mut dec)?);
                let recovery = decode_candidate(&mut dec)?;
                let signature = read_fixed(&mut dec, "signature")?;
                let invite_token = if dec.read_bool()? {
                    Some(read_fixed::<32>(&mut dec, "invite_token")?)
                } else {
                    None
                };
                Self::FinishBlindRegistration {
                    operation_id,
                    payload,
                    recovery,
                    invite_token,
                    signature,
                }
            }
            REQ_BEGIN_RECOVERY_PROOF => Self::BeginRecoveryProof {
                purpose: if dec.read_bool()? {
                    ProofPurpose::Status
                } else {
                    ProofPurpose::Recover
                },
                operation_id: read_fixed(&mut dec, "operation")?,
                locator: read_fixed(&mut dec, "locator")?,
            },
            REQ_AUTHORISE_RECOVERY => Self::AuthoriseRecovery {
                next_key: VerifyingKey::from_bytes(read_fixed(&mut dec, "recovery key")?),
                password: OpaqueRegistrationRequest {
                    blinded_element: read_fixed(&mut dec, "blinded_element")?,
                },
                signature: read_fixed(&mut dec, "signature")?,
            },
            REQ_STAGE_RECOVERY => Self::StageRecovery {
                credential: Box::new(decode_password_credential(&mut dec)?),
                recovery: decode_candidate(&mut dec)?,
                trial: OpaqueLoginRequest {
                    blinded_element: read_fixed(&mut dec, "blinded_element")?,
                    client_nonce: read_fixed(&mut dec, "client_nonce")?,
                    client_ephemeral_pk: read_fixed(&mut dec, "client_ephemeral_pk")?,
                },
            },
            REQ_COMMIT_RECOVERY => Self::CommitRecovery {
                trial: OpaqueLoginFinish {
                    client_mac: read_fixed(&mut dec, "client_mac")?,
                },
                current_signature: read_fixed(&mut dec, "signature")?,
                next_signature: read_fixed(&mut dec, "signature")?,
            },
            REQ_RECONCILE_RECOVERY => Self::ReconcileRecovery {
                signature: read_fixed(&mut dec, "signature")?,
            },
            REQ_LIST_SECURITY_EVENTS => Self::ListSecurityEvents,
            REQ_BEGIN_PASSKEY_REGISTRATION => Self::BeginPasskeyRegistration,
            REQ_STAGE_PASSKEY => Self::StagePasskey(Box::new(PasskeyRegistration {
                credential_id: dec.read_bytes()?.to_vec(),
                client_data: dec.read_bytes()?.to_vec(),
                attestation: dec.read_bytes()?.to_vec(),
                sealed_master_key: dec.read_bytes()?.to_vec(),
                sealed_label: dec.read_bytes()?.to_vec(),
            })),
            REQ_ACTIVATE_PASSKEY => {
                Self::ActivatePasskey(Box::new(decode_passkey_proof(&mut dec)?))
            }
            REQ_BEGIN_PASSKEY_LOGIN => Self::BeginPasskeyLogin,
            REQ_FINISH_PASSKEY_LOGIN => {
                Self::FinishPasskeyLogin(Box::new(decode_passkey_proof(&mut dec)?))
            }
            REQ_LIST_PASSKEYS => Self::ListPasskeys,
            REQ_REMOVE_PASSKEY => Self::RemovePasskey {
                credential_id: dec.read_bytes()?.to_vec(),
            },
            REQ_COMMIT_GROUP_CREATE => Self::CommitGroupCreate {
                group: decode_group_record(&mut dec)?,
                event: SignedRosterEvent::from_bytes(dec.read_bytes()?)?,
            },
            REQ_COMMIT_ROSTER_UPDATE => Self::CommitRosterUpdate {
                group_id: GroupId::from_bytes(dec.read_id16()?),
                event: SignedRosterEvent::from_bytes(dec.read_bytes()?)?,
            },
            REQ_LIST_GROUP_ROSTER => Self::ListGroupRoster {
                group_id: GroupId::from_bytes(dec.read_id16()?),
            },
            tag => {
                return Err(EchoError::Protocol(format!(
                    "unknown echo request tag 0x{tag:02x}"
                )));
            }
        };
        dec.finish()?;
        Ok(req)
    }
}

impl EchoResponse {
    /// Encodes this response into canonical binary bytes.
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> Result<Vec<u8>, EchoError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(ECHO_MAGIC)?;
        enc.write_u8(ECHO_WIRE_VERSION);
        match self {
            Self::ServerInfo(info) => {
                enc.write_u8(RESP_SERVER_INFO);
                enc.write_str(&info.four_part_version)?;
                enc.write_bytes(info.node_verifying_key.as_bytes())?;
                enc.write_bytes(info.authority_verifying_key.as_bytes())?;
            }
            Self::Sync(sync_resp) => {
                enc.write_u8(RESP_SYNC);
                enc.write_bytes(&sync_resp.encode()?)?;
            }
            Self::OkEmpty => enc.write_u8(RESP_OK_EMPTY),
            Self::WatchUpdate(ev) => {
                enc.write_u8(RESP_WATCH_UPDATE);
                enc.write_u64(ev.latest_op_seq);
                enc.write_u64(ev.presence_version);
                enc.write_bool(ev.has_new_ops);
                enc.write_bool(ev.has_new_presence);
                enc.write_bool(ev.timed_out);
            }
            Self::PasskeyChallenge(nonce) => {
                enc.write_u8(RESP_PASSKEY_CHALLENGE);
                enc.write_bytes(nonce)?;
            }
            Self::Passkeys(passkeys) => {
                enc.write_u8(RESP_PASSKEYS);
                let count = u32::try_from(passkeys.len())
                    .map_err(|_| EchoError::Protocol("too many passkeys".to_owned()))?;
                enc.write_array_header(count);
                for passkey in passkeys {
                    enc.write_bytes(&passkey.credential_id)?;
                    enc.write_bytes(&passkey.sealed_label)?;
                }
            }
            Self::OpaqueLoginChallenge(ch) => {
                enc.write_u8(RESP_OPAQUE_LOGIN_CHALLENGE);
                encode_opaque_challenge(&mut enc, ch)?;
            }
            Self::BlindRegistrationStart(resp, proof) => {
                enc.write_u8(RESP_BLIND_REGISTRATION_START);
                encode_registration_start(&mut enc, resp)?;
                encode_proof(&mut enc, proof)?;
            }
            Self::ProofChallenge(proof) => {
                enc.write_u8(RESP_PROOF_CHALLENGE);
                encode_proof(&mut enc, proof)?;
            }
            Self::RecoveryAuthorised(grant) => {
                enc.write_u8(RESP_RECOVERY_AUTHORISED);
                enc.write_bytes(&grant.envelope)?;
                enc.write_bytes(&grant.username_lookup_hash)?;
                enc.write_u64(grant.credential_version);
                enc.write_u64(grant.revision);
                encode_registration_start(&mut enc, &grant.start)?;
            }
            Self::RecoveryStaged(challenge, proof) => {
                enc.write_u8(RESP_RECOVERY_STAGED);
                encode_opaque_challenge(&mut enc, challenge)?;
                encode_proof(&mut enc, proof)?;
            }
            Self::RecoveryStatus(status) => {
                enc.write_u8(RESP_RECOVERY_STATUS);
                encode_status(&mut enc, status)?;
            }
            Self::SecurityEvents(events) => {
                enc.write_u8(RESP_SECURITY_EVENTS);
                let count = u32::try_from(events.len())
                    .map_err(|_| EchoError::Protocol("too many security events".to_owned()))?;
                enc.write_array_header(count);
                for event in events {
                    enc.write_u8(event.purpose.to_u8());
                    enc.write_u64(event.at_ms);
                }
            }
            Self::AuthenticatedSession(sess) => {
                enc.write_u8(RESP_AUTH_SESSION);
                enc.write_bytes(&sess.token.to_bytes()?)?;
                match &sess.encrypted_umk {
                    Some(umk) => {
                        enc.write_bool(true);
                        enc.write_bytes(umk)?;
                    }
                    None => enc.write_bool(false),
                }
                enc.write_u64(sess.credential_version);
            }
            Self::GroupRoster(events) => {
                enc.write_u8(RESP_GROUP_ROSTER);
                let count = u32::try_from(events.len())
                    .map_err(|_| EchoError::Protocol("too many roster events".to_owned()))?;
                enc.write_array_header(count);
                for ev in events {
                    enc.write_bytes(&ev.to_bytes()?)?;
                }
            }
            Self::Error(msg) => {
                enc.write_u8(RESP_ERROR);
                enc.write_str(msg)?;
            }
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`EchoResponse`].
    #[allow(clippy::too_many_lines)]
    pub fn decode(bytes: &[u8]) -> Result<Self, EchoError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != ECHO_MAGIC || dec.read_u8()? != ECHO_WIRE_VERSION {
            return Err(EchoError::Protocol("invalid echo wire header".to_owned()));
        }
        let resp = match dec.read_u8()? {
            RESP_SERVER_INFO => {
                let four_part_version = dec.read_str()?.to_owned();
                let node_vk = read_fixed::<32>(&mut dec, "node key")?;
                let auth_vk = read_fixed::<32>(&mut dec, "authority key")?;
                Self::ServerInfo(EchoServerInfo {
                    four_part_version,
                    node_verifying_key: VerifyingKey::from_bytes(node_vk),
                    authority_verifying_key: VerifyingKey::from_bytes(auth_vk),
                })
            }
            RESP_SYNC => Self::Sync(SyncWireResponse::decode(dec.read_bytes()?)?),
            RESP_OK_EMPTY => Self::OkEmpty,
            RESP_WATCH_UPDATE => Self::WatchUpdate(OctaveWatchEvent {
                latest_op_seq: dec.read_u64()?,
                presence_version: dec.read_u64()?,
                has_new_ops: dec.read_bool()?,
                has_new_presence: dec.read_bool()?,
                timed_out: dec.read_bool()?,
            }),
            RESP_PASSKEY_CHALLENGE => Self::PasskeyChallenge(read_fixed(&mut dec, "nonce")?),
            RESP_PASSKEYS => {
                let count = dec.enter_array()? as usize;
                if count > MAX_PASSKEYS_PER_USER {
                    return Err(EchoError::Protocol("too many passkeys".to_owned()));
                }
                let mut passkeys = Vec::with_capacity(count);
                for _ in 0..count {
                    passkeys.push(PasskeySummary {
                        credential_id: dec.read_bytes()?.to_vec(),
                        sealed_label: dec.read_bytes()?.to_vec(),
                    });
                }
                dec.exit_array();
                Self::Passkeys(passkeys)
            }
            RESP_OPAQUE_LOGIN_CHALLENGE => {
                Self::OpaqueLoginChallenge(Box::new(decode_opaque_challenge(&mut dec)?))
            }
            RESP_BLIND_REGISTRATION_START => Self::BlindRegistrationStart(
                decode_registration_start(&mut dec)?,
                decode_proof(&mut dec)?,
            ),
            RESP_PROOF_CHALLENGE => Self::ProofChallenge(decode_proof(&mut dec)?),
            RESP_RECOVERY_AUTHORISED => Self::RecoveryAuthorised(Box::new(RecoveryGrant {
                envelope: dec.read_bytes()?.to_vec(),
                username_lookup_hash: read_fixed(&mut dec, "lookup hash")?,
                credential_version: dec.read_u64()?,
                revision: dec.read_u64()?,
                start: decode_registration_start(&mut dec)?,
            })),
            RESP_RECOVERY_STAGED => Self::RecoveryStaged(
                Box::new(decode_opaque_challenge(&mut dec)?),
                decode_proof(&mut dec)?,
            ),
            RESP_RECOVERY_STATUS => Self::RecoveryStatus(decode_status(&mut dec)?),
            RESP_SECURITY_EVENTS => {
                let count = dec.enter_array()? as usize;
                let mut events = Vec::with_capacity(count.min(1_024));
                for _ in 0..count {
                    events.push(SecurityEvent {
                        purpose: decode_purpose(&mut dec)?,
                        at_ms: dec.read_u64()?,
                    });
                }
                dec.exit_array();
                Self::SecurityEvents(events)
            }
            RESP_AUTH_SESSION => {
                let token = IdentityToken::from_bytes(dec.read_bytes()?)?;
                let encrypted_umk = if dec.read_bool()? {
                    Some(dec.read_bytes()?.to_vec())
                } else {
                    None
                };
                let credential_version = dec.read_u64()?;
                Self::AuthenticatedSession(AuthenticatedSession {
                    token,
                    encrypted_umk,
                    credential_version,
                })
            }
            RESP_GROUP_ROSTER => {
                let count = dec.enter_array()? as usize;
                let mut events = Vec::with_capacity(count.min(1_024));
                for _ in 0..count {
                    events.push(SignedRosterEvent::from_bytes(dec.read_bytes()?)?);
                }
                dec.exit_array();
                Self::GroupRoster(events)
            }
            RESP_ERROR => Self::Error(dec.read_str()?.to_owned()),
            tag => {
                return Err(EchoError::Protocol(format!(
                    "unknown echo response tag 0x{tag:02x}"
                )));
            }
        };
        dec.finish()?;
        Ok(resp)
    }
}
