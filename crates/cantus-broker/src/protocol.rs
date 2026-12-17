//! Canonical binary RPC wire protocol for `cantus-broker` (Clef blind auth + Cadence relay).

use cantus_cadence::{SyncWireRequest, SyncWireResponse};
use cantus_clef::{
    AuthenticatedSession, BlindRegistrationPayload, GroupRecord, IdentityToken, LoginChallenge,
    LoginProof, PasskeyAssertion, PasskeyCredentialRecord, PasswordCredentialRecord,
    SignedRosterEvent, UserRecord,
};
use cantus_core::codec::{WireDecoder, WireEncoder};
use cantus_core::{DeviceId, GroupId, OctaveId, OpusId, UserId};
use cantus_fermata::{Argon2Params, HybridPublicKey, VerifyingKey};

use crate::error::BrokerError;

const BROKER_MAGIC: &[u8; 4] = b"CNBK";
const BROKER_WIRE_VERSION: u8 = 1;

const REQ_SERVER_INFO: u8 = 0x01;
const REQ_SYNC: u8 = 0x02;
const REQ_REGISTER_PRESENCE_PEER: u8 = 0x03;
const REQ_WATCH_OCTAVE: u8 = 0x04;
const REQ_BEGIN_LOGIN: u8 = 0x10;
const REQ_FINISH_LOGIN: u8 = 0x11;
const REQ_REGISTER_BLIND_USER: u8 = 0x12;
const REQ_REGISTER_PASSKEY: u8 = 0x13;
const REQ_BEGIN_PASSKEY_LOGIN: u8 = 0x14;
const REQ_FINISH_PASSKEY_LOGIN: u8 = 0x15;
const REQ_COMMIT_GROUP_CREATE: u8 = 0x20;
const REQ_COMMIT_ROSTER_UPDATE: u8 = 0x21;
const REQ_LIST_GROUP_ROSTER: u8 = 0x22;

const RESP_SERVER_INFO: u8 = 0x81;
const RESP_SYNC: u8 = 0x82;
const RESP_OK_EMPTY: u8 = 0x83;
const RESP_WATCH_UPDATE: u8 = 0x84;
const RESP_LOGIN_CHALLENGE: u8 = 0x90;
const RESP_AUTH_SESSION: u8 = 0x91;
const RESP_GROUP_ROSTER: u8 = 0xa0;
const RESP_ERROR: u8 = 0xff;

/// Transport security mode between [`crate::BrokerClient`] and [`crate::BrokerServer`].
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

/// Public metadata returned by [`BrokerRequest::ServerInfo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerServerInfo {
    /// Four-part build version string (e.g., `"1.0.0.12"`).
    pub four_part_version: String,
    /// Broker node's `Ed25519` transport identity key.
    pub node_verifying_key: VerifyingKey,
    /// `Clef` `Opus` authority verifying key for offline `IdentityToken` verification.
    pub authority_verifying_key: VerifyingKey,
}

/// Push / long-poll wake-up event returned by [`BrokerRequest::WatchOctave`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OctaveWatchEvent {
    /// Highest server-assigned op sequence observed for this `Octave`.
    pub latest_op_seq: u64,
    /// Monotonic ephemeral presence notification counter for this `Octave`.
    pub presence_version: u64,
    /// `true` when new encrypted ops arrived past `after_op_seq`.
    pub has_new_ops: bool,
    /// `true` when new ephemeral presence frames arrived past `after_presence_version`.
    pub has_new_presence: bool,
    /// `true` when the wait elapsed with no new changes.
    pub timed_out: bool,
}

/// Top-level canonical RPC request sent from a client to `cantus-broker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerRequest {
    /// Queries broker version and public verifying keys.
    ServerInfo,
    /// Executes one blind `Cadence` [`SyncWireRequest`] (`PushOps`, `PullOps`, `Presence`, `Blobs`).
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
    /// Blind Mode 3 password login Step 1 (receives only the client-hashed username digest).
    BeginPasswordLogin {
        /// Owning `Opus` identifier.
        opus_id: OpusId,
        /// Client-computed `BLAKE3` lookup hash of `(opus_id, lowercase_username)`.
        username_lookup_hash: [u8; 32],
        /// Timestamp in Unix milliseconds.
        now_ms: u64,
    },
    /// Blind Mode 3 password login Step 2 (verifies zero-knowledge `Ed25519` proof + optional TOTP).
    FinishPasswordLogin {
        /// Signed zero-knowledge challenge proof (never contains plaintext password).
        proof: LoginProof,
        /// Timestamp in Unix milliseconds.
        now_ms: u64,
    },
    /// Blind Mode 3 user registration carrying zero plaintext username, email, or password.
    RegisterBlindUser(BlindRegistrationPayload),
    /// Registers a WebAuthn / Passkey public credential (and optional PRF-wrapped UMK), requiring
    /// a valid, non-revoked [`IdentityToken`] proving ownership of `passkey.user_id`.
    RegisterPasskey {
        /// Authenticated caller session token whose `user_id` must match `passkey.user_id`.
        session_token: IdentityToken,
        /// Passkey public credential record to register.
        passkey: PasskeyCredentialRecord,
        /// Timestamp in Unix milliseconds used to validate token expiration.
        now_ms: u64,
    },
    /// Passwordless Passkey login Step 1 from `credential_id`.
    BeginPasskeyLogin {
        /// Passkey authenticator credential ID.
        credential_id: Vec<u8>,
        /// Timestamp in Unix milliseconds.
        now_ms: u64,
    },
    /// Passwordless Passkey login Step 2 verifying signature and monotonic counter.
    FinishPasskeyLogin {
        /// Signed Passkey assertion.
        assertion: PasskeyAssertion,
        /// Timestamp in Unix milliseconds.
        now_ms: u64,
    },
    /// Commits a client-signed `seq == 1` cryptographic group creation event.
    CommitGroupCreate {
        /// Blind group header record.
        group: GroupRecord,
        /// Founding member `UserId`s.
        members: Vec<UserId>,
        /// Admin-signed `seq = 1` roster event.
        event: SignedRosterEvent,
    },
    /// Commits a client-signed hash-chained roster update or member revocation + epoch rotation.
    CommitRosterUpdate {
        /// Target group identifier.
        group_id: GroupId,
        /// Resulting group epoch number.
        new_epoch: u32,
        /// Resulting active member list.
        members: Vec<UserId>,
        /// Admin-signed chained roster event.
        event: SignedRosterEvent,
    },
    /// Retrieves the verified hash-chained Admin-signed roster event history for `group_id`.
    ListGroupRoster {
        /// Target group identifier.
        group_id: GroupId,
    },
}

/// Top-level canonical RPC response returned by `cantus-broker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerResponse {
    /// Broker metadata and public keys.
    ServerInfo(BrokerServerInfo),
    /// Wrapped blind `Cadence` [`SyncWireResponse`].
    Sync(SyncWireResponse),
    /// Empty acknowledgment.
    OkEmpty,
    /// Push / long-poll wake-up event for an `Octave`.
    WatchUpdate(OctaveWatchEvent),
    /// One-time zero-knowledge login challenge.
    LoginChallenge(LoginChallenge),
    /// Authenticated session carrying offline-verifiable `IdentityToken` + encrypted UMK envelope.
    AuthenticatedSession(AuthenticatedSession),
    /// Ordered Admin-signed hash-chained group roster events.
    GroupRoster(Vec<SignedRosterEvent>),
    /// Structured error string.
    Error(String),
}

fn encode_blind_registration(
    enc: &mut WireEncoder,
    p: &BlindRegistrationPayload,
) -> Result<(), BrokerError> {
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

    enc.write_id16(p.credential.user_id.as_bytes());
    enc.write_bytes(&p.credential.pw_salt)?;
    enc.write_u32(p.credential.argon2_params.memory_kib);
    enc.write_u32(p.credential.argon2_params.iterations);
    enc.write_u32(p.credential.argon2_params.lanes);
    enc.write_bytes(p.credential.auth_verifying_key.as_bytes())?;
    enc.write_bytes(&p.credential.encrypted_umk)?;
    enc.write_u64(p.credential.credential_version);
    Ok(())
}

fn decode_blind_registration(
    dec: &mut WireDecoder<'_>,
) -> Result<BlindRegistrationPayload, BrokerError> {
    let user_id = UserId::from_bytes(dec.read_id16()?);
    let opus_id = OpusId::from_bytes(dec.read_id16()?);
    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
    let username_lookup_hash: [u8; 32] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| BrokerError::Protocol("invalid lookup hash".to_owned()))?;
    let x25519_pk: [u8; 32] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| BrokerError::Protocol("invalid x25519 pk".to_owned()))?;
    let mlkem_ek = dec.read_bytes()?.to_vec();
    let encryption_public_key = HybridPublicKey::from_parts(x25519_pk, mlkem_ek)?;
    let sig_pk: [u8; 32] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| BrokerError::Protocol("invalid signing pk".to_owned()))?;
    let encrypted_profile = dec.read_bytes()?.to_vec();
    let recovery_wrapped_umk = dec.read_bytes()?.to_vec();
    let disabled = dec.read_bool()?;
    let created_at_ms = dec.read_u64()?;

    let cred_user_id = UserId::from_bytes(dec.read_id16()?);
    let pw_salt: [u8; 16] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| BrokerError::Protocol("invalid pw_salt".to_owned()))?;
    let argon2_params = Argon2Params {
        memory_kib: dec.read_u32()?,
        iterations: dec.read_u32()?,
        lanes: dec.read_u32()?,
    };
    let auth_vk: [u8; 32] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| BrokerError::Protocol("invalid auth vk".to_owned()))?;
    let encrypted_umk = dec.read_bytes()?.to_vec();
    let credential_version = dec.read_u64()?;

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
            created_at_ms,
        },
        credential: PasswordCredentialRecord {
            user_id: cred_user_id,
            pw_salt,
            argon2_params,
            auth_verifying_key: VerifyingKey::from_bytes(auth_vk),
            encrypted_umk,
            credential_version,
        },
    })
}

fn encode_group_record(enc: &mut WireEncoder, g: &GroupRecord) -> Result<(), BrokerError> {
    enc.write_id16(g.group_id.as_bytes());
    enc.write_id16(g.opus_id.as_bytes());
    enc.write_id16(g.octave_id.as_bytes());
    enc.write_bytes(g.admin_verifying_key.as_bytes())?;
    enc.write_u32(g.current_epoch);
    enc.write_bytes(&g.encrypted_metadata)?;
    enc.write_u64(g.created_at_ms);
    Ok(())
}

fn decode_group_record(dec: &mut WireDecoder<'_>) -> Result<GroupRecord, BrokerError> {
    let group_id = GroupId::from_bytes(dec.read_id16()?);
    let opus_id = OpusId::from_bytes(dec.read_id16()?);
    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
    let admin_vk: [u8; 32] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| BrokerError::Protocol("invalid admin vk".to_owned()))?;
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

fn encode_member_ids(enc: &mut WireEncoder, members: &[UserId]) -> Result<(), BrokerError> {
    let count = u32::try_from(members.len())
        .map_err(|_| BrokerError::Protocol("too many members".to_owned()))?;
    enc.write_array_header(count);
    for id in members {
        enc.write_id16(id.as_bytes());
    }
    Ok(())
}

fn decode_member_ids(dec: &mut WireDecoder<'_>) -> Result<Vec<UserId>, BrokerError> {
    let count = dec.enter_array()? as usize;
    let mut members = Vec::with_capacity(count);
    for _ in 0..count {
        members.push(UserId::from_bytes(dec.read_id16()?));
    }
    dec.exit_array();
    Ok(members)
}

impl BrokerRequest {
    /// Encodes this request into canonical binary bytes.
    #[allow(clippy::too_many_lines)]
    pub fn encode(&self) -> Result<Vec<u8>, BrokerError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(BROKER_MAGIC)?;
        enc.write_u8(BROKER_WIRE_VERSION);
        match self {
            Self::ServerInfo => enc.write_u8(REQ_SERVER_INFO),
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
                now_ms,
            } => {
                enc.write_u8(REQ_BEGIN_LOGIN);
                enc.write_id16(opus_id.as_bytes());
                enc.write_bytes(username_lookup_hash)?;
                enc.write_u64(*now_ms);
            }
            Self::FinishPasswordLogin { proof, now_ms } => {
                enc.write_u8(REQ_FINISH_LOGIN);
                enc.write_bytes(&proof.challenge_id)?;
                enc.write_bytes(&proof.client_nonce)?;
                enc.write_bytes(&proof.signature)?;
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
                enc.write_u64(*now_ms);
            }
            Self::RegisterBlindUser(payload) => {
                enc.write_u8(REQ_REGISTER_BLIND_USER);
                encode_blind_registration(&mut enc, payload)?;
            }
            Self::RegisterPasskey {
                session_token,
                passkey: pk,
                now_ms,
            } => {
                enc.write_u8(REQ_REGISTER_PASSKEY);
                enc.write_bytes(&session_token.to_bytes()?)?;
                enc.write_bytes(&pk.credential_id)?;
                enc.write_id16(pk.user_id.as_bytes());
                enc.write_str(&pk.rp_id)?;
                enc.write_bytes(pk.public_key.as_bytes())?;
                enc.write_u32(pk.sign_count);
                match &pk.prf_wrapped_umk {
                    Some(w) => {
                        enc.write_bool(true);
                        enc.write_bytes(w)?;
                    }
                    None => enc.write_bool(false),
                }
                enc.write_u64(pk.created_at_ms);
                enc.write_u64(*now_ms);
            }
            Self::BeginPasskeyLogin {
                credential_id,
                now_ms,
            } => {
                enc.write_u8(REQ_BEGIN_PASSKEY_LOGIN);
                enc.write_bytes(credential_id)?;
                enc.write_u64(*now_ms);
            }
            Self::FinishPasskeyLogin { assertion, now_ms } => {
                enc.write_u8(REQ_FINISH_PASSKEY_LOGIN);
                enc.write_bytes(&assertion.credential_id)?;
                enc.write_bytes(&assertion.challenge_id)?;
                enc.write_bytes(&assertion.client_nonce)?;
                enc.write_u32(assertion.sign_count);
                enc.write_bytes(&assertion.signature)?;
                enc.write_u64(*now_ms);
            }
            Self::CommitGroupCreate {
                group,
                members,
                event,
            } => {
                enc.write_u8(REQ_COMMIT_GROUP_CREATE);
                encode_group_record(&mut enc, group)?;
                encode_member_ids(&mut enc, members)?;
                enc.write_bytes(&event.to_bytes()?)?;
            }
            Self::CommitRosterUpdate {
                group_id,
                new_epoch,
                members,
                event,
            } => {
                enc.write_u8(REQ_COMMIT_ROSTER_UPDATE);
                enc.write_id16(group_id.as_bytes());
                enc.write_u32(*new_epoch);
                encode_member_ids(&mut enc, members)?;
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

    /// Decodes a canonical binary [`BrokerRequest`].
    #[allow(clippy::too_many_lines)]
    pub fn decode(bytes: &[u8]) -> Result<Self, BrokerError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != BROKER_MAGIC || dec.read_u8()? != BROKER_WIRE_VERSION {
            return Err(BrokerError::Protocol(
                "invalid broker wire header".to_owned(),
            ));
        }
        let req = match dec.read_u8()? {
            REQ_SERVER_INFO => Self::ServerInfo,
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
                let username_lookup_hash: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid lookup hash length".to_owned()))?;
                let now_ms = dec.read_u64()?;
                Self::BeginPasswordLogin {
                    opus_id,
                    username_lookup_hash,
                    now_ms,
                }
            }
            REQ_FINISH_LOGIN => {
                let challenge_id: [u8; 16] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid challenge_id".to_owned()))?;
                let client_nonce: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid client_nonce".to_owned()))?;
                let signature: [u8; 64] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid login signature".to_owned()))?;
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
                let now_ms = dec.read_u64()?;
                Self::FinishPasswordLogin {
                    proof: LoginProof {
                        challenge_id,
                        client_nonce,
                        signature,
                        totp_code,
                        totp_recovery_code,
                    },
                    now_ms,
                }
            }
            REQ_REGISTER_BLIND_USER => {
                Self::RegisterBlindUser(decode_blind_registration(&mut dec)?)
            }
            REQ_REGISTER_PASSKEY => {
                let session_token = IdentityToken::from_bytes(dec.read_bytes()?)?;
                let credential_id = dec.read_bytes()?.to_vec();
                let user_id = UserId::from_bytes(dec.read_id16()?);
                let rp_id = dec.read_str()?.to_owned();
                let pk_bytes: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid passkey pk".to_owned()))?;
                let sign_count = dec.read_u32()?;
                let prf_wrapped_umk = if dec.read_bool()? {
                    Some(dec.read_bytes()?.to_vec())
                } else {
                    None
                };
                let created_at_ms = dec.read_u64()?;
                let now_ms = dec.read_u64()?;
                Self::RegisterPasskey {
                    session_token,
                    passkey: PasskeyCredentialRecord {
                        credential_id,
                        user_id,
                        rp_id,
                        public_key: VerifyingKey::from_bytes(pk_bytes),
                        sign_count,
                        prf_wrapped_umk,
                        created_at_ms,
                    },
                    now_ms,
                }
            }
            REQ_BEGIN_PASSKEY_LOGIN => Self::BeginPasskeyLogin {
                credential_id: dec.read_bytes()?.to_vec(),
                now_ms: dec.read_u64()?,
            },
            REQ_FINISH_PASSKEY_LOGIN => {
                let credential_id = dec.read_bytes()?.to_vec();
                let challenge_id: [u8; 16] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid challenge_id".to_owned()))?;
                let client_nonce: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid client_nonce".to_owned()))?;
                let sign_count = dec.read_u32()?;
                let signature: [u8; 64] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid passkey sig".to_owned()))?;
                let now_ms = dec.read_u64()?;
                Self::FinishPasskeyLogin {
                    assertion: PasskeyAssertion {
                        credential_id,
                        challenge_id,
                        client_nonce,
                        sign_count,
                        signature,
                    },
                    now_ms,
                }
            }
            REQ_COMMIT_GROUP_CREATE => Self::CommitGroupCreate {
                group: decode_group_record(&mut dec)?,
                members: decode_member_ids(&mut dec)?,
                event: SignedRosterEvent::from_bytes(dec.read_bytes()?)?,
            },
            REQ_COMMIT_ROSTER_UPDATE => Self::CommitRosterUpdate {
                group_id: GroupId::from_bytes(dec.read_id16()?),
                new_epoch: dec.read_u32()?,
                members: decode_member_ids(&mut dec)?,
                event: SignedRosterEvent::from_bytes(dec.read_bytes()?)?,
            },
            REQ_LIST_GROUP_ROSTER => Self::ListGroupRoster {
                group_id: GroupId::from_bytes(dec.read_id16()?),
            },
            tag => {
                return Err(BrokerError::Protocol(format!(
                    "unknown broker request tag 0x{tag:02x}"
                )));
            }
        };
        dec.finish()?;
        Ok(req)
    }
}

impl BrokerResponse {
    /// Encodes this response into canonical binary bytes.
    pub fn encode(&self) -> Result<Vec<u8>, BrokerError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(BROKER_MAGIC)?;
        enc.write_u8(BROKER_WIRE_VERSION);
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
            Self::LoginChallenge(ch) => {
                enc.write_u8(RESP_LOGIN_CHALLENGE);
                enc.write_bytes(&ch.challenge_id)?;
                enc.write_id16(ch.user_id.as_bytes());
                enc.write_id16(ch.opus_id.as_bytes());
                enc.write_id16(ch.octave_id.as_bytes());
                enc.write_bytes(&ch.pw_salt)?;
                enc.write_u32(ch.argon2_params.memory_kib);
                enc.write_u32(ch.argon2_params.iterations);
                enc.write_u32(ch.argon2_params.lanes);
                enc.write_bytes(&ch.server_nonce)?;
                enc.write_u64(ch.expires_at_ms);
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
                    .map_err(|_| BrokerError::Protocol("too many roster events".to_owned()))?;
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

    /// Decodes a canonical binary [`BrokerResponse`].
    pub fn decode(bytes: &[u8]) -> Result<Self, BrokerError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != BROKER_MAGIC || dec.read_u8()? != BROKER_WIRE_VERSION {
            return Err(BrokerError::Protocol(
                "invalid broker wire header".to_owned(),
            ));
        }
        let resp = match dec.read_u8()? {
            RESP_SERVER_INFO => {
                let four_part_version = dec.read_str()?.to_owned();
                let node_vk: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid node key".to_owned()))?;
                let auth_vk: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid authority key".to_owned()))?;
                Self::ServerInfo(BrokerServerInfo {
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
            RESP_LOGIN_CHALLENGE => {
                let challenge_id: [u8; 16] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid challenge_id".to_owned()))?;
                let user_id = UserId::from_bytes(dec.read_id16()?);
                let opus_id = OpusId::from_bytes(dec.read_id16()?);
                let octave_id = OctaveId::from_bytes(dec.read_id16()?);
                let pw_salt: [u8; 16] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid pw_salt".to_owned()))?;
                let argon2_params = Argon2Params {
                    memory_kib: dec.read_u32()?,
                    iterations: dec.read_u32()?,
                    lanes: dec.read_u32()?,
                };
                let server_nonce: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| BrokerError::Protocol("invalid server_nonce".to_owned()))?;
                let expires_at_ms = dec.read_u64()?;
                Self::LoginChallenge(LoginChallenge {
                    challenge_id,
                    user_id,
                    opus_id,
                    octave_id,
                    pw_salt,
                    argon2_params,
                    server_nonce,
                    expires_at_ms,
                })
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
                let mut events = Vec::with_capacity(count);
                for _ in 0..count {
                    events.push(SignedRosterEvent::from_bytes(dec.read_bytes()?)?);
                }
                dec.exit_array();
                Self::GroupRoster(events)
            }
            RESP_ERROR => Self::Error(dec.read_str()?.to_owned()),
            tag => {
                return Err(BrokerError::Protocol(format!(
                    "unknown broker response tag 0x{tag:02x}"
                )));
            }
        };
        dec.finish()?;
        Ok(resp)
    }
}
