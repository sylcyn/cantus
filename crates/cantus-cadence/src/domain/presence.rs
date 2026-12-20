//! Ephemeral in-memory live presence (cursors, text selections, and typing indicators).
//!
//! Presence frames are `Fermata`-encrypted over `SyncChannel::EphemeralPresence`, never persisted
//! to durable storage or SQLite, and automatically pruned after a short silence TTL.

use std::collections::BTreeMap;

use cantus_fermata::{EnvelopeContext, EpochKey, PaddingProfile, VaultEnvelope, VaultRecipient};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{DeviceId, OctaveId, OpusId, RecordId, UserId};

use crate::domain::text_crdt::{CharId, CursorAnchor};
use crate::error::CadenceError;

const PRESENCE_MAGIC: &[u8; 4] = b"CDPR";
const PRESENCE_VERSION: u8 = 1;
const PRESENCE_AAD_VERSION: u64 = 0x5052_4553; // "PRES"

/// Default presence Time-To-Live in milliseconds (10 seconds of silence prunes stale cursors).
pub const DEFAULT_PRESENCE_TTL_MS: u64 = 10_000;

/// Live ephemeral cursor/selection update for one user device editing a record field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceUpdate {
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// User editing the field.
    pub user_id: UserId,
    /// Specific client device emitting this cursor update.
    pub device_id: DeviceId,
    /// Record currently focused.
    pub record_id: RecordId,
    /// Field name currently focused (e.g., `"body"` or `"title"`).
    pub field_name: String,
    /// Stable CRDT cursor anchor (`None` = start of field).
    pub cursor_anchor: CursorAnchor,
    /// Optional selection end anchor when highlighting a text range.
    pub selection_end: Option<CursorAnchor>,
    /// Whether the user is actively typing.
    pub typing: bool,
    /// Wall-clock timestamp in Unix milliseconds for TTL expiry.
    pub updated_at_ms: u64,
}

impl PresenceUpdate {
    /// Encodes and seals this presence update into a `Fermata` `Bucket256` encrypted frame.
    pub fn seal(&self, epoch_key: &EpochKey) -> Result<EncryptedPresenceFrame, CadenceError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(PRESENCE_MAGIC)?;
        enc.write_u8(PRESENCE_VERSION);
        enc.write_id16(self.user_id.as_bytes());
        enc.write_id16(self.device_id.as_bytes());
        enc.write_str(&self.field_name)?;
        write_opt_char_id(&mut enc, self.cursor_anchor.after);
        match self.selection_end {
            Some(sel) => {
                enc.write_bool(true);
                write_opt_char_id(&mut enc, sel.after);
            }
            None => enc.write_bool(false),
        }
        enc.write_bool(self.typing);
        enc.write_u64(self.updated_at_ms);
        let raw = enc.finish();

        let ctx = EnvelopeContext {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id: self.record_id,
            version: PRESENCE_AAD_VERSION,
        };
        let fermata_envelope = VaultEnvelope::seal(
            &ctx,
            &raw,
            &[VaultRecipient::Epoch(epoch_key)],
            PaddingProfile::Bucket256,
        )?;

        Ok(EncryptedPresenceFrame {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id: self.record_id,
            sender_device_id: self.device_id,
            fermata_envelope,
        })
    }
}

/// Blind encrypted presence frame routed purely in memory over `SyncChannel::EphemeralPresence`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedPresenceFrame {
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Target record identifier.
    pub record_id: RecordId,
    /// Originating device identifier (so relays avoid echoing back to the sender).
    pub sender_device_id: DeviceId,
    /// Padded `Fermata` Vault envelope hiding cursor coordinates and field names.
    pub fermata_envelope: Vec<u8>,
}

impl EncryptedPresenceFrame {
    /// Decrypts and authenticates the live [`PresenceUpdate`] using `epoch_key`.
    pub fn open(&self, epoch_key: &EpochKey) -> Result<PresenceUpdate, CadenceError> {
        let ctx = EnvelopeContext {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id: self.record_id,
            version: PRESENCE_AAD_VERSION,
        };
        let raw = VaultEnvelope::open_with_epoch(&ctx, &self.fermata_envelope, epoch_key)?;

        let mut dec = WireDecoder::new(&raw);
        if dec.read_bytes()? != PRESENCE_MAGIC {
            return Err(CadenceError::InvalidOperation);
        }
        if dec.read_u8()? != PRESENCE_VERSION {
            return Err(CadenceError::InvalidOperation);
        }
        let user_id = UserId::from_bytes(dec.read_id16()?);
        let device_id = DeviceId::from_bytes(dec.read_id16()?);
        let field_name = dec.read_str()?.to_owned();
        let cursor_anchor = CursorAnchor {
            after: read_opt_char_id(&mut dec)?,
        };
        let selection_end = if dec.read_bool()? {
            Some(CursorAnchor {
                after: read_opt_char_id(&mut dec)?,
            })
        } else {
            None
        };
        let typing = dec.read_bool()?;
        let updated_at_ms = dec.read_u64()?;
        dec.finish()?;

        Ok(PresenceUpdate {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            user_id,
            device_id,
            record_id: self.record_id,
            field_name,
            cursor_anchor,
            selection_end,
            typing,
            updated_at_ms,
        })
    }
}

/// Strictly in-memory live presence tracker with automatic TTL expiration.
#[derive(Debug, Clone)]
pub struct PresenceTracker {
    ttl_ms: u64,
    entries: BTreeMap<(RecordId, DeviceId), PresenceUpdate>,
}

impl PresenceTracker {
    /// Creates a new tracker with custom cursor TTL in milliseconds.
    pub const fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms,
            entries: BTreeMap::new(),
        }
    }

    /// Inserts or refreshes a remote device's live cursor state.
    pub fn upsert(&mut self, update: PresenceUpdate) {
        let key = (update.record_id, update.device_id);
        let should_replace = self
            .entries
            .get(&key)
            .is_none_or(|cur| update.updated_at_ms >= cur.updated_at_ms);
        if should_replace {
            self.entries.insert(key, update);
        }
    }

    /// Removes all presence entries whose `updated_at_ms + ttl_ms <= now_ms`.
    pub fn prune_expired(&mut self, now_ms: u64) {
        self.entries
            .retain(|_, v| v.updated_at_ms.saturating_add(self.ttl_ms) > now_ms);
    }

    /// Lists all active non-expired cursors currently focusing `record_id`.
    pub fn active_for_record(&self, record_id: RecordId, now_ms: u64) -> Vec<&PresenceUpdate> {
        self.entries
            .values()
            .filter(|v| {
                v.record_id == record_id && v.updated_at_ms.saturating_add(self.ttl_ms) > now_ms
            })
            .collect()
    }
}

impl Default for PresenceTracker {
    fn default() -> Self {
        Self::new(DEFAULT_PRESENCE_TTL_MS)
    }
}

fn write_opt_char_id(enc: &mut WireEncoder, id: Option<CharId>) {
    match id {
        Some(cid) => {
            enc.write_bool(true);
            cid.encode(enc);
        }
        None => enc.write_bool(false),
    }
}

fn read_opt_char_id(dec: &mut WireDecoder<'_>) -> Result<Option<CharId>, CadenceError> {
    if dec.read_bool()? {
        Ok(Some(CharId::decode(dec)?))
    } else {
        Ok(None)
    }
}
