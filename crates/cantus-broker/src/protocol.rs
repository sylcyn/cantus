//! Canonical binary RPC wire protocol for `cantus-broker` (Clef blind auth + Cadence relay).

use cantus_cadence::{SyncWireRequest, SyncWireResponse};
use cantus_clef::{AuthenticatedSession, IdentityToken, LoginChallenge, LoginProof};
use cantus_core::codec::{WireDecoder, WireEncoder};
use cantus_core::{DeviceId, OctaveId, OpusId, UserId};
use cantus_fermata::{Argon2Params, VerifyingKey};

use crate::error::BrokerError;

const BROKER_MAGIC: &[u8; 4] = b"CNBK";
const BROKER_WIRE_VERSION: u8 = 1;

const REQ_SERVER_INFO: u8 = 0x01;
const REQ_SYNC: u8 = 0x02;
const REQ_REGISTER_PRESENCE_PEER: u8 = 0x03;
const REQ_BEGIN_LOGIN: u8 = 0x10;
const REQ_FINISH_LOGIN: u8 = 0x11;

const RESP_SERVER_INFO: u8 = 0x81;
const RESP_SYNC: u8 = 0x82;
const RESP_OK_EMPTY: u8 = 0x83;
const RESP_LOGIN_CHALLENGE: u8 = 0x90;
const RESP_AUTH_SESSION: u8 = 0x91;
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
    /// Blind Mode 3 password login Step 1 (receives only the client-hashed username digest).
    BeginPasswordLogin {
        /// Owning `Opus` identifier.
        opus_id: OpusId,
        /// Client-computed `BLAKE3` lookup hash of `(opus_id, lowercase_username)`.
        username_lookup_hash: [u8; 32],
        /// Client-supplied or broker clock timestamp in Unix milliseconds.
        now_ms: u64,
    },
    /// Blind Mode 3 password login Step 2 (verifies zero-knowledge `Ed25519` proof + optional TOTP).
    FinishPasswordLogin {
        /// Signed zero-knowledge challenge proof (never contains plaintext password).
        proof: LoginProof,
        /// Timestamp in Unix milliseconds.
        now_ms: u64,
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
    /// One-time zero-knowledge login challenge.
    LoginChallenge(LoginChallenge),
    /// Authenticated session carrying offline-verifiable `IdentityToken` + encrypted UMK envelope.
    AuthenticatedSession(AuthenticatedSession),
    /// Structured error string.
    Error(String),
}

impl BrokerRequest {
    /// Encodes this request into canonical binary bytes.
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
                enc.write_u64(*now_ms);
            }
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`BrokerRequest`].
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
                let now_ms = dec.read_u64()?;
                Self::FinishPasswordLogin {
                    proof: LoginProof {
                        challenge_id,
                        client_nonce,
                        signature,
                        totp_code,
                    },
                    now_ms,
                }
            }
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
