//! Canonical Sans-I/O wire framing for [`SyncTransport`] operations.
//!
//! Shared by both `cantus-echo` (`TcpRelayTransport`) and `cantus-cadence` (`LanPeerTransport`)
//! so cloud relays and direct LAN peers speak the exact same deterministic binary protocol.

use std::io::{Read, Write};

use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{DeviceId, OctaveId, OpusId, RecordId};

use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::{EncryptedOpEnvelope, OpId};
use crate::domain::presence::EncryptedPresenceFrame;
use crate::error::CadenceError;
use crate::ports::transport::{SyncTransport, pull_budget_prefix_len};

const WIRE_MAGIC: &[u8; 4] = b"CDWR";
const WIRE_VERSION: u8 = 1;

/// Maximum permitted byte size of one framed message on the wire (16 MiB).
pub const MAX_WIRE_FRAME_LEN: usize = 16 * 1024 * 1024;

const REQ_PUSH_OPS: u8 = 0x01;
const REQ_PULL_OPS: u8 = 0x02;
const REQ_BROADCAST_PRESENCE: u8 = 0x03;
const REQ_POLL_PRESENCE: u8 = 0x04;
const REQ_PUT_BLOB_CHUNK: u8 = 0x05;
const REQ_FETCH_BLOB_CHUNK: u8 = 0x06;
const REQ_PURGE_RECORD_OPS: u8 = 0x07;

const RESP_PUSH_OPS_ACK: u8 = 0x81;
const RESP_PULL_OPS_DATA: u8 = 0x82;
const RESP_OK_EMPTY: u8 = 0x83;
const RESP_POLL_PRESENCE_DATA: u8 = 0x84;
const RESP_BLOB_CHUNK_DATA: u8 = 0x85;
const RESP_PURGE_RECORD_OPS_ACK: u8 = 0x86;
const RESP_ERROR: u8 = 0xff;

/// Canonical wire RPC request corresponding to [`SyncTransport`] methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncWireRequest {
    /// Push encrypted durable ops for `(opus_id, octave_id)`.
    PushOps {
        /// Target `Opus` identifier.
        opus_id: OpusId,
        /// Target `Octave` identifier.
        octave_id: OctaveId,
        /// Batch of blind `Fermata`-encrypted operations.
        ops: Vec<EncryptedOpEnvelope>,
    },
    /// Pull encrypted durable ops strictly after `since_seq`.
    PullOps {
        /// Target `Opus` identifier.
        opus_id: OpusId,
        /// Target `Octave` identifier.
        octave_id: OctaveId,
        /// Last seen monotonic sequence number.
        since_seq: u64,
        /// Maximum ops to return in one batch.
        limit: u32,
    },
    /// Broadcast one ephemeral encrypted presence frame.
    BroadcastPresence {
        /// Encrypted cursor/typing presence frame.
        frame: EncryptedPresenceFrame,
    },
    /// Poll queued ephemeral encrypted presence frames for `receiver_device_id`.
    PollPresence {
        /// Target `Opus` identifier.
        opus_id: OpusId,
        /// Target `Octave` identifier.
        octave_id: OctaveId,
        /// Receiving client device identifier.
        receiver_device_id: DeviceId,
    },
    /// Store one content-addressed encrypted attachment chunk.
    PutBlobChunk {
        /// Blind encrypted attachment chunk.
        chunk: EncryptedBlobChunk,
    },
    /// Fetch one content-addressed encrypted attachment chunk by `BLAKE3` digest.
    FetchBlobChunk {
        /// Target `Opus` identifier.
        opus_id: OpusId,
        /// Target `Octave` identifier.
        octave_id: OctaveId,
        /// Content-addressed chunk digest.
        chunk_hash: [u8; 32],
    },
    /// Purge all historical encrypted ops for `record_id` except the `ShredRecord` tombstone `keep_op_id`.
    PurgeRecordOps {
        /// Target `Opus` identifier.
        opus_id: OpusId,
        /// Target `Octave` identifier.
        octave_id: OctaveId,
        /// Permanently shredded record identifier.
        record_id: RecordId,
        /// `OpId` of the permanent `ShredRecord` tombstone to retain for offline peers.
        keep_op_id: OpId,
    },
}

/// Canonical wire RPC response for a [`SyncWireRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncWireResponse {
    /// Acknowledgments mapping each pushed `OpId` to its assigned sequence number.
    PushOpsAck {
        /// `(op_id, server_seq)` pairs.
        acks: Vec<(OpId, u64)>,
    },
    /// Batch of blind durable operations pulled after the requested cursor.
    PullOpsData {
        /// Ordered encrypted op envelopes.
        ops: Vec<EncryptedOpEnvelope>,
    },
    /// Empty success acknowledgment (used by `BroadcastPresence` and `PutBlobChunk`).
    OkEmpty,
    /// Queued ephemeral presence frames for the requesting device.
    PollPresenceData {
        /// Encrypted presence frames.
        frames: Vec<EncryptedPresenceFrame>,
    },
    /// Optional content-addressed encrypted blob chunk.
    BlobChunkData {
        /// Returned chunk if present on the relay/peer.
        chunk: Option<EncryptedBlobChunk>,
    },
    /// Count of historical encrypted ops purged from the blind relay for a shredded record.
    PurgeRecordOpsAck {
        /// Number of historical encrypted op rows removed.
        purged: u64,
    },
    /// Structured remote error message.
    Error {
        /// Human-readable error description.
        message: String,
    },
}

/// Dispatches a decoded [`SyncWireRequest`] against any [`SyncTransport`] implementation.
pub fn dispatch_sync_request<T: SyncTransport>(
    transport: &T,
    request: &SyncWireRequest,
) -> SyncWireResponse {
    match request {
        SyncWireRequest::PushOps {
            opus_id,
            octave_id,
            ops,
        } => match transport.push_ops(*opus_id, *octave_id, ops) {
            Ok(acks) => SyncWireResponse::PushOpsAck { acks },
            Err(err) => SyncWireResponse::Error {
                message: err.to_string(),
            },
        },
        SyncWireRequest::PullOps {
            opus_id,
            octave_id,
            since_seq,
            limit,
        } => {
            const MAX_PULL_BATCH_LIMIT: usize = 1_024;
            let clamped = usize::try_from(*limit)
                .unwrap_or(MAX_PULL_BATCH_LIMIT)
                .min(MAX_PULL_BATCH_LIMIT);
            match transport.pull_ops(*opus_id, *octave_id, *since_seq, clamped) {
                Ok(mut ops) => {
                    // Never build a response larger than the wire frame, whatever the transport
                    // returned; the client keeps pulling until a batch comes back empty.
                    ops.truncate(pull_budget_prefix_len(&ops));
                    SyncWireResponse::PullOpsData { ops }
                }
                Err(err) => SyncWireResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        SyncWireRequest::BroadcastPresence { frame } => match transport.broadcast_presence(frame) {
            Ok(()) => SyncWireResponse::OkEmpty,
            Err(err) => SyncWireResponse::Error {
                message: err.to_string(),
            },
        },
        SyncWireRequest::PollPresence {
            opus_id,
            octave_id,
            receiver_device_id,
        } => match transport.poll_presence(*opus_id, *octave_id, *receiver_device_id) {
            Ok(frames) => SyncWireResponse::PollPresenceData { frames },
            Err(err) => SyncWireResponse::Error {
                message: err.to_string(),
            },
        },
        SyncWireRequest::PutBlobChunk { chunk } => match transport.put_blob_chunk(chunk) {
            Ok(()) => SyncWireResponse::OkEmpty,
            Err(err) => SyncWireResponse::Error {
                message: err.to_string(),
            },
        },
        SyncWireRequest::FetchBlobChunk {
            opus_id,
            octave_id,
            chunk_hash,
        } => match transport.fetch_blob_chunk(*opus_id, *octave_id, chunk_hash) {
            Ok(chunk) => SyncWireResponse::BlobChunkData { chunk },
            Err(err) => SyncWireResponse::Error {
                message: err.to_string(),
            },
        },
        SyncWireRequest::PurgeRecordOps {
            opus_id,
            octave_id,
            record_id,
            keep_op_id,
        } => match transport.purge_record_ops(*opus_id, *octave_id, *record_id, *keep_op_id) {
            Ok(purged) => SyncWireResponse::PurgeRecordOpsAck {
                purged: purged as u64,
            },
            Err(err) => SyncWireResponse::Error {
                message: err.to_string(),
            },
        },
    }
}

fn encode_op_envelope(enc: &mut WireEncoder, op: &EncryptedOpEnvelope) -> Result<(), CadenceError> {
    enc.write_id16(op.op_id.as_bytes());
    enc.write_id16(op.opus_id.as_bytes());
    enc.write_id16(op.octave_id.as_bytes());
    enc.write_id16(op.record_id.as_bytes());
    enc.write_id16(op.device_id.as_bytes());
    enc.write_hlc(&op.hlc);
    enc.write_bytes(&op.fermata_envelope)?;
    match op.server_seq {
        Some(seq) => {
            enc.write_bool(true);
            enc.write_u64(seq);
        }
        None => enc.write_bool(false),
    }
    enc.write_bool(op.is_shred);
    Ok(())
}

fn decode_op_envelope(dec: &mut WireDecoder<'_>) -> Result<EncryptedOpEnvelope, CadenceError> {
    let op_id = OpId::from_bytes(dec.read_id16()?);
    let opus_id = OpusId::from_bytes(dec.read_id16()?);
    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
    let record_id = RecordId::from_bytes(dec.read_id16()?);
    let device_id = DeviceId::from_bytes(dec.read_id16()?);
    let hlc = dec.read_hlc()?;
    let fermata_envelope = dec.read_bytes()?.to_vec();
    let server_seq = if dec.read_bool()? {
        Some(dec.read_u64()?)
    } else {
        None
    };
    let is_shred = dec.read_bool()?;
    Ok(EncryptedOpEnvelope {
        op_id,
        opus_id,
        octave_id,
        record_id,
        device_id,
        hlc,
        fermata_envelope,
        server_seq,
        is_shred,
    })
}

fn encode_presence_frame(
    enc: &mut WireEncoder,
    frame: &EncryptedPresenceFrame,
) -> Result<(), CadenceError> {
    enc.write_id16(frame.opus_id.as_bytes());
    enc.write_id16(frame.octave_id.as_bytes());
    enc.write_id16(frame.record_id.as_bytes());
    enc.write_id16(frame.sender_device_id.as_bytes());
    enc.write_bytes(&frame.fermata_envelope)?;
    Ok(())
}

fn decode_presence_frame(
    dec: &mut WireDecoder<'_>,
) -> Result<EncryptedPresenceFrame, CadenceError> {
    Ok(EncryptedPresenceFrame {
        opus_id: OpusId::from_bytes(dec.read_id16()?),
        octave_id: OctaveId::from_bytes(dec.read_id16()?),
        record_id: RecordId::from_bytes(dec.read_id16()?),
        sender_device_id: DeviceId::from_bytes(dec.read_id16()?),
        fermata_envelope: dec.read_bytes()?.to_vec(),
    })
}

fn encode_blob_chunk(
    enc: &mut WireEncoder,
    chunk: &EncryptedBlobChunk,
) -> Result<(), CadenceError> {
    enc.write_bytes(&chunk.chunk_hash)?;
    enc.write_id16(chunk.opus_id.as_bytes());
    enc.write_id16(chunk.octave_id.as_bytes());
    enc.write_bytes(&chunk.fermata_envelope)?;
    Ok(())
}

fn decode_blob_chunk(dec: &mut WireDecoder<'_>) -> Result<EncryptedBlobChunk, CadenceError> {
    let chunk_hash: [u8; 32] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| CadenceError::InvalidOperation)?;
    let opus_id = OpusId::from_bytes(dec.read_id16()?);
    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
    let fermata_envelope = dec.read_bytes()?.to_vec();
    Ok(EncryptedBlobChunk {
        chunk_hash,
        opus_id,
        octave_id,
        fermata_envelope,
    })
}

impl SyncWireRequest {
    /// Encodes this request into canonical binary bytes.
    pub fn encode(&self) -> Result<Vec<u8>, CadenceError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(WIRE_MAGIC)?;
        enc.write_u8(WIRE_VERSION);
        match self {
            Self::PushOps {
                opus_id,
                octave_id,
                ops,
            } => {
                enc.write_u8(REQ_PUSH_OPS);
                enc.write_id16(opus_id.as_bytes());
                enc.write_id16(octave_id.as_bytes());
                let count = u32::try_from(ops.len()).map_err(|_| CadenceError::InvalidOperation)?;
                enc.write_array_header(count);
                for op in ops {
                    encode_op_envelope(&mut enc, op)?;
                }
            }
            Self::PullOps {
                opus_id,
                octave_id,
                since_seq,
                limit,
            } => {
                enc.write_u8(REQ_PULL_OPS);
                enc.write_id16(opus_id.as_bytes());
                enc.write_id16(octave_id.as_bytes());
                enc.write_u64(*since_seq);
                enc.write_u32(*limit);
            }
            Self::BroadcastPresence { frame } => {
                enc.write_u8(REQ_BROADCAST_PRESENCE);
                encode_presence_frame(&mut enc, frame)?;
            }
            Self::PollPresence {
                opus_id,
                octave_id,
                receiver_device_id,
            } => {
                enc.write_u8(REQ_POLL_PRESENCE);
                enc.write_id16(opus_id.as_bytes());
                enc.write_id16(octave_id.as_bytes());
                enc.write_id16(receiver_device_id.as_bytes());
            }
            Self::PutBlobChunk { chunk } => {
                enc.write_u8(REQ_PUT_BLOB_CHUNK);
                encode_blob_chunk(&mut enc, chunk)?;
            }
            Self::FetchBlobChunk {
                opus_id,
                octave_id,
                chunk_hash,
            } => {
                enc.write_u8(REQ_FETCH_BLOB_CHUNK);
                enc.write_id16(opus_id.as_bytes());
                enc.write_id16(octave_id.as_bytes());
                enc.write_bytes(chunk_hash)?;
            }
            Self::PurgeRecordOps {
                opus_id,
                octave_id,
                record_id,
                keep_op_id,
            } => {
                enc.write_u8(REQ_PURGE_RECORD_OPS);
                enc.write_id16(opus_id.as_bytes());
                enc.write_id16(octave_id.as_bytes());
                enc.write_id16(record_id.as_bytes());
                enc.write_id16(keep_op_id.as_bytes());
            }
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`SyncWireRequest`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CadenceError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != WIRE_MAGIC || dec.read_u8()? != WIRE_VERSION {
            return Err(CadenceError::InvalidOperation);
        }
        let req = match dec.read_u8()? {
            REQ_PUSH_OPS => {
                let opus_id = OpusId::from_bytes(dec.read_id16()?);
                let octave_id = OctaveId::from_bytes(dec.read_id16()?);
                let count = dec.enter_array()? as usize;
                let mut ops = Vec::with_capacity(count.min(1_024));
                for _ in 0..count {
                    ops.push(decode_op_envelope(&mut dec)?);
                }
                dec.exit_array();
                Self::PushOps {
                    opus_id,
                    octave_id,
                    ops,
                }
            }
            REQ_PULL_OPS => Self::PullOps {
                opus_id: OpusId::from_bytes(dec.read_id16()?),
                octave_id: OctaveId::from_bytes(dec.read_id16()?),
                since_seq: dec.read_u64()?,
                limit: dec.read_u32()?,
            },
            REQ_BROADCAST_PRESENCE => Self::BroadcastPresence {
                frame: decode_presence_frame(&mut dec)?,
            },
            REQ_POLL_PRESENCE => Self::PollPresence {
                opus_id: OpusId::from_bytes(dec.read_id16()?),
                octave_id: OctaveId::from_bytes(dec.read_id16()?),
                receiver_device_id: DeviceId::from_bytes(dec.read_id16()?),
            },
            REQ_PUT_BLOB_CHUNK => Self::PutBlobChunk {
                chunk: decode_blob_chunk(&mut dec)?,
            },
            REQ_FETCH_BLOB_CHUNK => {
                let opus_id = OpusId::from_bytes(dec.read_id16()?);
                let octave_id = OctaveId::from_bytes(dec.read_id16()?);
                let chunk_hash: [u8; 32] = dec
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| CadenceError::InvalidOperation)?;
                Self::FetchBlobChunk {
                    opus_id,
                    octave_id,
                    chunk_hash,
                }
            }
            REQ_PURGE_RECORD_OPS => Self::PurgeRecordOps {
                opus_id: OpusId::from_bytes(dec.read_id16()?),
                octave_id: OctaveId::from_bytes(dec.read_id16()?),
                record_id: RecordId::from_bytes(dec.read_id16()?),
                keep_op_id: OpId::from_bytes(dec.read_id16()?),
            },
            _ => return Err(CadenceError::InvalidOperation),
        };
        dec.finish()?;
        Ok(req)
    }
}

impl SyncWireResponse {
    /// Encodes this response into canonical binary bytes.
    pub fn encode(&self) -> Result<Vec<u8>, CadenceError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(WIRE_MAGIC)?;
        enc.write_u8(WIRE_VERSION);
        match self {
            Self::PushOpsAck { acks } => {
                enc.write_u8(RESP_PUSH_OPS_ACK);
                let count =
                    u32::try_from(acks.len()).map_err(|_| CadenceError::InvalidOperation)?;
                enc.write_array_header(count);
                for (op_id, seq) in acks {
                    enc.write_id16(op_id.as_bytes());
                    enc.write_u64(*seq);
                }
            }
            Self::PullOpsData { ops } => {
                enc.write_u8(RESP_PULL_OPS_DATA);
                let count = u32::try_from(ops.len()).map_err(|_| CadenceError::InvalidOperation)?;
                enc.write_array_header(count);
                for op in ops {
                    encode_op_envelope(&mut enc, op)?;
                }
            }
            Self::OkEmpty => enc.write_u8(RESP_OK_EMPTY),
            Self::PollPresenceData { frames } => {
                enc.write_u8(RESP_POLL_PRESENCE_DATA);
                let count =
                    u32::try_from(frames.len()).map_err(|_| CadenceError::InvalidOperation)?;
                enc.write_array_header(count);
                for frame in frames {
                    encode_presence_frame(&mut enc, frame)?;
                }
            }
            Self::BlobChunkData { chunk } => {
                enc.write_u8(RESP_BLOB_CHUNK_DATA);
                match chunk {
                    Some(c) => {
                        enc.write_bool(true);
                        encode_blob_chunk(&mut enc, c)?;
                    }
                    None => enc.write_bool(false),
                }
            }
            Self::PurgeRecordOpsAck { purged } => {
                enc.write_u8(RESP_PURGE_RECORD_OPS_ACK);
                enc.write_u64(*purged);
            }
            Self::Error { message } => {
                enc.write_u8(RESP_ERROR);
                enc.write_str(message)?;
            }
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`SyncWireResponse`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CadenceError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != WIRE_MAGIC || dec.read_u8()? != WIRE_VERSION {
            return Err(CadenceError::InvalidOperation);
        }
        let resp = match dec.read_u8()? {
            RESP_PUSH_OPS_ACK => {
                let count = dec.enter_array()? as usize;
                let mut acks = Vec::with_capacity(count.min(1_024));
                for _ in 0..count {
                    let op_id = OpId::from_bytes(dec.read_id16()?);
                    let seq = dec.read_u64()?;
                    acks.push((op_id, seq));
                }
                dec.exit_array();
                Self::PushOpsAck { acks }
            }
            RESP_PULL_OPS_DATA => {
                let count = dec.enter_array()? as usize;
                let mut ops = Vec::with_capacity(count.min(1_024));
                for _ in 0..count {
                    ops.push(decode_op_envelope(&mut dec)?);
                }
                dec.exit_array();
                Self::PullOpsData { ops }
            }
            RESP_OK_EMPTY => Self::OkEmpty,
            RESP_POLL_PRESENCE_DATA => {
                let count = dec.enter_array()? as usize;
                let mut frames = Vec::with_capacity(count.min(1_024));
                for _ in 0..count {
                    frames.push(decode_presence_frame(&mut dec)?);
                }
                dec.exit_array();
                Self::PollPresenceData { frames }
            }
            RESP_BLOB_CHUNK_DATA => {
                let chunk = if dec.read_bool()? {
                    Some(decode_blob_chunk(&mut dec)?)
                } else {
                    None
                };
                Self::BlobChunkData { chunk }
            }
            RESP_PURGE_RECORD_OPS_ACK => Self::PurgeRecordOpsAck {
                purged: dec.read_u64()?,
            },
            RESP_ERROR => Self::Error {
                message: dec.read_str()?.to_owned(),
            },
            _ => return Err(CadenceError::InvalidOperation),
        };
        dec.finish()?;
        Ok(resp)
    }
}

/// Writes one length-prefixed (`u32` big-endian) frame to a stream.
pub fn write_length_prefixed<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), CadenceError> {
    if payload.len() > MAX_WIRE_FRAME_LEN {
        return Err(CadenceError::Transport(format!(
            "wire frame length {} exceeds maximum {}",
            payload.len(),
            MAX_WIRE_FRAME_LEN
        )));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| CadenceError::Transport("frame length overflow".to_owned()))?;
    writer
        .write_all(&len.to_be_bytes())
        .and_then(|()| writer.write_all(payload))
        .and_then(|()| writer.flush())
        .map_err(|e| CadenceError::Transport(format!("stream write failed: {e}")))
}

/// Reads one length-prefixed (`u32` big-endian) frame from a stream with strict bounds checking.
///
/// Returns `Ok(None)` when the peer closes the connection cleanly before starting a new frame.
pub fn read_length_prefixed<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, CadenceError> {
    read_length_prefixed_limited(reader, MAX_WIRE_FRAME_LEN)
}

/// Maximum frame length accepted from a peer before its handshake has completed (64 KiB).
pub const MAX_HANDSHAKE_FRAME_LEN: usize = 64 * 1024;

/// Like [`read_length_prefixed`], but refuses any frame longer than `max_len` (itself clamped to
/// [`MAX_WIRE_FRAME_LEN`]) before allocating for it. Use a small `max_len` such as
/// [`MAX_HANDSHAKE_FRAME_LEN`] for frames read from a peer that has not authenticated yet.
pub fn read_length_prefixed_limited<R: Read>(
    reader: &mut R,
    max_len: usize,
) -> Result<Option<Vec<u8>>, CadenceError> {
    let max_len = max_len.min(MAX_WIRE_FRAME_LEN);
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(CadenceError::Transport(
                    "unexpected EOF inside frame length header".to_owned(),
                ));
            }
            Ok(n) => read_so_far += n,
            Err(e) => return Err(CadenceError::Transport(format!("stream read failed: {e}"))),
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(CadenceError::Transport(format!(
            "incoming wire frame length {len} exceeds maximum {max_len}"
        )));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| CadenceError::Transport(format!("frame body read failed: {e}")))?;
    Ok(Some(payload))
}
