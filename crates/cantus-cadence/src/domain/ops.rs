//! Canonical replicated sync operations and `Fermata`-sealed blind relay op envelopes.

use cantus_fermata::{
    EnvelopeContext, EpochKey, PaddingProfile, VaultEnvelope, VaultRecipient, blake3_hash,
    blake3_keyed_hash, kdf_derive_key,
};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{DeviceId, Hlc, OctaveId, OpusId, RecordId};

use crate::domain::record::{ConflictPolicy, FieldValue};
use crate::domain::text_crdt::TextOp;
use crate::error::CadenceError;

const OP_MAGIC: &[u8; 4] = b"CDOP";
const OP_VERSION_V1: u8 = 1;
const OP_VERSION_V2: u8 = 2;
const OP_ID_KEY_CTX: &str = "cantus.cadence.v1.op-id-key";

const KIND_SET_FIELD: u8 = 0x01;
const KIND_TEXT_DELTA: u8 = 0x02;
const KIND_SOFT_DELETE: u8 = 0x03;
const KIND_RESTORE: u8 = 0x04;
const KIND_SHRED: u8 = 0x05;
const MAX_TEXT_OPS_PER_DELTA: usize = 65_536;

/// Maximum sealed size in bytes of one [`EncryptedOpEnvelope`] payload (8 MiB), kept well under
/// the 16 MiB wire frame so every op a device creates can also be pushed and pulled.
pub const MAX_OP_ENVELOPE_BYTES: usize = 8 * 1024 * 1024;

/// Deterministic 16-byte unique identifier for one replicated CRDT operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpId([u8; 16]);

impl OpId {
    /// Creates an `OpId` from raw 16 bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 16-byte representation.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Derives a deterministic unkeyed `OpId` from canonical operation bytes.
    ///
    /// Prefer [`Self::from_canonical_op_keyed`] (used automatically by [`SyncOp::seal`]) so
    /// untrusted relays cannot offline-guess low-entropy plaintext payloads.
    pub fn from_canonical_op(op_bytes: &[u8]) -> Self {
        let digest = blake3_hash(op_bytes);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Self(out)
    }

    /// Derives a deterministic, keyed `OpId` bound to `epoch_key` using a domain-separated
    /// `BLAKE3` keyed MAC. Identical ops sealed under the same epoch deduplicate reliably while
    /// preventing blind relays from dictionary-testing low-entropy field values.
    pub fn from_canonical_op_keyed(epoch_key: &EpochKey, op_bytes: &[u8]) -> Self {
        let mut mac_key = kdf_derive_key(OP_ID_KEY_CTX, epoch_key.as_bytes());
        let digest = blake3_keyed_hash(&mac_key, op_bytes);
        cantus_tonic::secret::zeroize_slice(&mut mac_key);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Self(out)
    }
}

/// Specific CRDT mutation carried inside a [`SyncOp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOpKind {
    /// Sets a scalar field value under `policy` (or resolves conflicts if `resolve_conflicts`).
    SetField {
        /// Target field name.
        field: String,
        /// New scalar value.
        value: FieldValue,
        /// Per-field conflict resolution policy.
        policy: ConflictPolicy,
        /// When `true`, clears previously retained conflicts upon applying this write.
        resolve_conflicts: bool,
        /// Causal `Hlc` of the field value observed locally immediately prior to this write
        /// (`None` for brand-new fields or legacy v1 ops).
        base_hlc: Option<Hlc>,
    },
    /// Applies one or more causal RGA collaborative text deltas to a text field.
    TextDelta {
        /// Target collaborative text field name.
        field: String,
        /// Ordered replicated [`TextOp`]s.
        ops: Vec<TextOp>,
    },
    /// Moves the record to Trash while keeping concurrent offline edits intact.
    SoftDelete,
    /// Restores a soft-deleted record from Trash.
    RestoreFromTrash,
    /// Permanently hard-deletes and crypto-shreds the record (late edits dropped forever).
    ShredRecord,
}

/// Plaintext replicated CRDT operation (never sent unencrypted over any transport).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOp {
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Target record identifier.
    pub record_id: RecordId,
    /// Logical collection name (encrypted inside the `Fermata` envelope—invisible to relays).
    pub collection: String,
    /// Causal timestamp of this operation.
    pub hlc: Hlc,
    /// Mutation payload.
    pub kind: SyncOpKind,
}

impl SyncOp {
    /// Encodes this operation into canonical binary bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CadenceError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(OP_MAGIC)?;
        enc.write_u8(OP_VERSION_V2);
        enc.write_id16(self.opus_id.as_bytes());
        enc.write_id16(self.octave_id.as_bytes());
        enc.write_id16(self.record_id.as_bytes());
        enc.write_str(&self.collection)?;
        enc.write_hlc(&self.hlc);

        match &self.kind {
            SyncOpKind::SetField {
                field,
                value,
                policy,
                resolve_conflicts,
                base_hlc,
            } => {
                enc.write_u8(KIND_SET_FIELD);
                enc.write_str(field)?;
                value.encode(&mut enc)?;
                let p_byte = match policy {
                    ConflictPolicy::LastWriteWins => 1,
                    ConflictPolicy::PreserveConflicts => 2,
                };
                enc.write_u8(p_byte);
                enc.write_bool(*resolve_conflicts);
                match base_hlc {
                    Some(ts) => {
                        enc.write_bool(true);
                        enc.write_hlc(ts);
                    }
                    None => enc.write_bool(false),
                }
            }
            SyncOpKind::TextDelta { field, ops } => {
                enc.write_u8(KIND_TEXT_DELTA);
                enc.write_str(field)?;
                if ops.len() > MAX_TEXT_OPS_PER_DELTA {
                    return Err(CadenceError::OpTooLarge {
                        len: ops.len(),
                        max: MAX_TEXT_OPS_PER_DELTA,
                    });
                }
                let count = u32::try_from(ops.len()).map_err(|_| CadenceError::InvalidOperation)?;
                enc.write_array_header(count);
                for op in ops {
                    op.encode(&mut enc)?;
                }
            }
            SyncOpKind::SoftDelete => enc.write_u8(KIND_SOFT_DELETE),
            SyncOpKind::RestoreFromTrash => enc.write_u8(KIND_RESTORE),
            SyncOpKind::ShredRecord => enc.write_u8(KIND_SHRED),
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`SyncOp`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CadenceError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != OP_MAGIC {
            return Err(CadenceError::InvalidOperation);
        }
        let op_version = dec.read_u8()?;
        if op_version != OP_VERSION_V1 && op_version != OP_VERSION_V2 {
            return Err(CadenceError::UnsupportedOpVersion);
        }
        let opus_id = OpusId::from_bytes(dec.read_id16()?);
        let octave_id = OctaveId::from_bytes(dec.read_id16()?);
        let record_id = RecordId::from_bytes(dec.read_id16()?);
        let collection = dec.read_str()?.to_owned();
        let hlc = dec.read_hlc()?;

        let kind = match dec.read_u8()? {
            KIND_SET_FIELD => {
                let field = dec.read_str()?.to_owned();
                let value = FieldValue::decode(&mut dec)?;
                let policy = match dec.read_u8()? {
                    1 => ConflictPolicy::LastWriteWins,
                    2 => ConflictPolicy::PreserveConflicts,
                    _ => return Err(CadenceError::UnsupportedOpVersion),
                };
                let resolve_conflicts = dec.read_bool()?;
                let base_hlc = if op_version == OP_VERSION_V2 && dec.read_bool()? {
                    Some(dec.read_hlc()?)
                } else {
                    None
                };
                SyncOpKind::SetField {
                    field,
                    value,
                    policy,
                    resolve_conflicts,
                    base_hlc,
                }
            }
            KIND_TEXT_DELTA => {
                let field = dec.read_str()?.to_owned();
                let count = dec.enter_array()? as usize;
                if count > MAX_TEXT_OPS_PER_DELTA {
                    return Err(CadenceError::InvalidOperation);
                }
                let mut ops = Vec::with_capacity(count.min(1_024));
                for _ in 0..count {
                    ops.push(TextOp::decode(&mut dec)?);
                }
                dec.exit_array();
                SyncOpKind::TextDelta { field, ops }
            }
            KIND_SOFT_DELETE => SyncOpKind::SoftDelete,
            KIND_RESTORE => SyncOpKind::RestoreFromTrash,
            KIND_SHRED => SyncOpKind::ShredRecord,
            _ => return Err(CadenceError::UnsupportedOpVersion),
        };
        dec.finish()?;

        Ok(Self {
            opus_id,
            octave_id,
            record_id,
            collection,
            hlc,
            kind,
        })
    }

    /// Seals this operation into an opaque [`EncryptedOpEnvelope`] for blind storage or relay sync.
    pub fn seal(
        &self,
        epoch_key: &EpochKey,
        padding: PaddingProfile,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let mut raw = self.to_canonical_bytes()?;
        let op_id = OpId::from_canonical_op_keyed(epoch_key, &raw);
        let is_shred = matches!(self.kind, SyncOpKind::ShredRecord);
        let aad_version = op_aad_version(&op_id, is_shred);
        let ctx = EnvelopeContext {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id: self.record_id,
            version: aad_version,
        };
        let fermata_envelope =
            VaultEnvelope::seal(&ctx, &raw, &[VaultRecipient::Epoch(epoch_key)], padding);
        cantus_tonic::secret::zeroize_slice(&mut raw);
        let fermata_envelope = fermata_envelope?;
        if fermata_envelope.len() > MAX_OP_ENVELOPE_BYTES {
            return Err(CadenceError::OpTooLarge {
                len: fermata_envelope.len(),
                max: MAX_OP_ENVELOPE_BYTES,
            });
        }

        Ok(EncryptedOpEnvelope {
            op_id,
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id: self.record_id,
            device_id: self.hlc.device_id,
            hlc: self.hlc,
            fermata_envelope,
            server_seq: None,
            is_shred,
        })
    }
}

/// Blind, `Fermata`-encrypted sync operation transmitted over untrusted relays or local LAN peers.
///
/// The blind relay sees only opaque UUIDs and padded `Fermata` ciphertext—never collection names,
/// field names, or document text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedOpEnvelope {
    /// Deterministic 16-byte op identifier (deduplicates repeated deliveries).
    pub op_id: OpId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Target record identifier (bound into `Fermata` AAD).
    pub record_id: RecordId,
    /// Originating client device identifier.
    pub device_id: DeviceId,
    /// Causal `Hlc` timestamp.
    pub hlc: Hlc,
    /// Padded, AAD-bound `Fermata` Vault envelope containing the canonical [`SyncOp`].
    pub fermata_envelope: Vec<u8>,
    /// Monotonic relay sequence number assigned by a blind relay upon ingestion (`None` locally).
    pub server_seq: Option<u64>,
    /// AAD-bound flag indicating this envelope carries a [`SyncOpKind::ShredRecord`] tombstone,
    /// allowing blind relays to verify `PurgeRecordOps` anchors without decrypting op bodies.
    pub is_shred: bool,
}

impl EncryptedOpEnvelope {
    /// Opens and authenticates the underlying [`SyncOp`] using `epoch_key`.
    pub fn open(&self, epoch_key: &EpochKey) -> Result<SyncOp, CadenceError> {
        let ctx = EnvelopeContext {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id: self.record_id,
            version: op_aad_version(&self.op_id, self.is_shred),
        };
        let mut pt = VaultEnvelope::open_with_epoch(&ctx, &self.fermata_envelope, epoch_key)?;
        let expected_keyed = OpId::from_canonical_op_keyed(epoch_key, &pt);
        let expected_legacy = OpId::from_canonical_op(&pt);
        let op = SyncOp::from_canonical_bytes(&pt);
        cantus_tonic::secret::zeroize_slice(&mut pt);
        // Accept current keyed v2 OpIds AND read-only legacy v1 unkeyed OpIds (both remain
        // strictly AAD-authenticated via `op_aad_version(&self.op_id, self.is_shred)`).
        if self.op_id != expected_keyed && self.op_id != expected_legacy {
            return Err(CadenceError::InvalidOperation);
        }
        let op = op?;
        // A flagged envelope must carry a shred (relays purge on the flag). An unflagged shred is
        // an envelope sealed before the flag existed: it authenticated under the flag-free AAD
        // above and stays valid.
        if self.is_shred && !matches!(op.kind, SyncOpKind::ShredRecord) {
            return Err(CadenceError::InvalidOperation);
        }
        Ok(op)
    }
}

fn op_aad_version(op_id: &OpId, is_shred: bool) -> u64 {
    let b = op_id.as_bytes();
    let base = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    base ^ u64::from(is_shred)
}
