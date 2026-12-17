//! Field-level HLC CRDT record model with opt-in conflict preservation and two-stage deletion
//! (Soft-Delete Trash preserving concurrent offline edits vs. Hard-Shred permanent tombstones).

use std::collections::BTreeMap;

use cantus_core::codec::{WireDecoder, WireEncoder};
use cantus_core::{Hlc, OctaveId, OpusId, RecordFilter, RecordId};

use crate::domain::text_crdt::{TextCrdt, TextOp};
use crate::error::CadenceError;

const VAL_NULL: u8 = 0x00;
const VAL_BOOL: u8 = 0x01;
const VAL_INT64: u8 = 0x02;
const VAL_TEXT: u8 = 0x03;
const VAL_BYTES: u8 = 0x04;
const VAL_COLLAB_TEXT: u8 = 0x05;
const VAL_TEXT_LIST: u8 = 0x06;
const VAL_FLOAT64: u8 = 0x07;

const POLICY_LWW: u8 = 0x01;
const POLICY_PRESERVE_CONFLICTS: u8 = 0x02;

/// Per-field conflict resolution policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ConflictPolicy {
    /// Deterministic Hybrid Logical Clock Last-Write-Wins (default for scalar fields).
    #[default]
    LastWriteWins,
    /// Opt-in policy that retains concurrent sibling values until explicitly resolved by the app.
    PreserveConflicts,
}

impl ConflictPolicy {
    const fn to_u8(self) -> u8 {
        match self {
            Self::LastWriteWins => POLICY_LWW,
            Self::PreserveConflicts => POLICY_PRESERVE_CONFLICTS,
        }
    }

    const fn from_u8(b: u8) -> Result<Self, CadenceError> {
        match b {
            POLICY_LWW => Ok(Self::LastWriteWins),
            POLICY_PRESERVE_CONFLICTS => Ok(Self::PreserveConflicts),
            _ => Err(CadenceError::InvalidOperation),
        }
    }
}

/// Typed field value stored inside a [`RecordState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    /// Explicit null / cleared scalar value.
    Null,
    /// Boolean flag.
    Bool(bool),
    /// Signed 64-bit integer (e.g., Unix date/time, currency minor units, priority).
    Int64(i64),
    /// Atomic short UTF-8 string (e.g., email, phone number, enum label).
    Text(String),
    /// Arbitrary binary bytes (e.g., encoded [`crate::domain::blobs::BlobManifest`]).
    Bytes(Vec<u8>),
    /// Character-level collaborative free-form text CRDT.
    CollaborativeText(TextCrdt),
    /// Ordered list of UTF-8 strings (e.g., tags, labels, categories).
    TextList(Vec<String>),
    /// Canonical IEEE-754 64-bit float bit representation (`-0.0` normalized to `+0.0`,
    /// preserving `Eq` across `RecordState`). Construct via [`Self::from_f64`].
    Float64Bits(u64),
}

impl FieldValue {
    /// Constructs a canonical [`FieldValue::Float64Bits`] from an `f64`.
    pub fn from_f64(v: f64) -> Self {
        let normalized = if v == 0.0 {
            0.0_f64
        } else if v.is_nan() {
            f64::NAN
        } else {
            v
        };
        Self::Float64Bits(normalized.to_bits())
    }

    /// Returns the decoded `f64` if this value is [`Self::Float64Bits`].
    pub const fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float64Bits(bits) => Some(f64::from_bits(*bits)),
            _ => None,
        }
    }

    /// Encodes this value into canonical binary bytes.
    pub fn encode(&self, enc: &mut WireEncoder) -> Result<(), CadenceError> {
        match self {
            Self::Null => enc.write_u8(VAL_NULL),
            Self::Bool(b) => {
                enc.write_u8(VAL_BOOL);
                enc.write_bool(*b);
            }
            Self::Int64(i) => {
                enc.write_u8(VAL_INT64);
                enc.write_u64(i.cast_unsigned());
            }
            Self::Text(s) => {
                enc.write_u8(VAL_TEXT);
                enc.write_str(s)?;
            }
            Self::Bytes(b) => {
                enc.write_u8(VAL_BYTES);
                enc.write_bytes(b)?;
            }
            Self::CollaborativeText(crdt) => {
                enc.write_u8(VAL_COLLAB_TEXT);
                crdt.encode_state(enc)?;
            }
            Self::TextList(items) => {
                let count =
                    u32::try_from(items.len()).map_err(|_| CadenceError::InvalidOperation)?;
                enc.write_u8(VAL_TEXT_LIST);
                enc.write_array_header(count);
                for s in items {
                    enc.write_str(s)?;
                }
            }
            Self::Float64Bits(bits) => {
                enc.write_u8(VAL_FLOAT64);
                enc.write_u64(*bits);
            }
        }
        Ok(())
    }

    /// Decodes a canonical [`FieldValue`].
    pub fn decode(dec: &mut WireDecoder<'_>) -> Result<Self, CadenceError> {
        match dec.read_u8()? {
            VAL_NULL => Ok(Self::Null),
            VAL_BOOL => Ok(Self::Bool(dec.read_bool()?)),
            VAL_INT64 => Ok(Self::Int64(dec.read_u64()?.cast_signed())),
            VAL_TEXT => Ok(Self::Text(dec.read_str()?.to_owned())),
            VAL_BYTES => Ok(Self::Bytes(dec.read_bytes()?.to_vec())),
            VAL_COLLAB_TEXT => Ok(Self::CollaborativeText(TextCrdt::decode_state(dec)?)),
            VAL_TEXT_LIST => {
                let count = dec.enter_array()? as usize;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(dec.read_str()?.to_owned());
                }
                dec.exit_array();
                Ok(Self::TextList(items))
            }
            VAL_FLOAT64 => Ok(Self::Float64Bits(dec.read_u64()?)),
            _ => Err(CadenceError::InvalidOperation),
        }
    }
}

/// Alternate conflicting value retained when a field opts into [`ConflictPolicy::PreserveConflicts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldConflict {
    /// Causal timestamp of the competing write.
    pub hlc: Hlc,
    /// Competing value written concurrently.
    pub value: FieldValue,
}

/// Single CRDT field cell inside a [`RecordState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldCell {
    /// Current winning value (determined by highest `Hlc`).
    pub value: FieldValue,
    /// Causal timestamp of the current winning value.
    pub updated_at: Hlc,
    /// Active conflict resolution policy for this field.
    pub policy: ConflictPolicy,
    /// Unresolved concurrent values (non-empty only under [`ConflictPolicy::PreserveConflicts`]).
    pub conflicts: Vec<FieldConflict>,
}

/// Materialized offline-first CRDT state for one record (e.g., a Contact, Task, or Document).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordState {
    /// Opaque record identifier.
    pub record_id: RecordId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Logical app collection name (e.g., `"contacts"`, `"tasks"`, `"notes"`).
    pub collection: String,
    /// Field-level CRDT map.
    pub fields: BTreeMap<String, FieldCell>,
    /// Highest soft-delete (Trash) `Hlc` observed.
    pub trashed_at: Option<Hlc>,
    /// Highest restore-from-Trash `Hlc` observed.
    pub restored_at: Option<Hlc>,
    /// Permanent hard-delete / crypto-shred tombstone (`Some` strictly dominates forever).
    pub shredded_at: Option<Hlc>,
    /// Highest `Hlc` across any mutation applied to this record.
    pub updated_at: Hlc,
}

impl RecordState {
    /// Creates an empty materialized record shell.
    pub fn new(
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
        collection: impl Into<String>,
        created_at: Hlc,
    ) -> Self {
        Self {
            record_id,
            opus_id,
            octave_id,
            collection: collection.into(),
            fields: BTreeMap::new(),
            trashed_at: None,
            restored_at: None,
            shredded_at: None,
            updated_at: created_at,
        }
    }

    /// Returns `true` if this record has been permanently crypto-shredded.
    pub const fn is_shredded(&self) -> bool {
        self.shredded_at.is_some()
    }

    /// Returns `true` if this record is currently in Trash (soft-deleted).
    ///
    /// Soft-delete wins over concurrent offline edits for visibility while preserving those edits
    /// inside the trashed record until either restored or permanently shredded.
    pub fn is_trashed(&self) -> bool {
        match (self.trashed_at, self.restored_at) {
            (Some(t), None) => !self.is_shredded() && t >= self.trashed_at.unwrap_or(t),
            (Some(t), Some(r)) => !self.is_shredded() && t >= r,
            (None, _) => false,
        }
    }

    /// Evaluates whether this record matches a global [`RecordFilter`].
    ///
    /// Permanently shredded tombstones are excluded from all normal query views.
    pub fn matches_filter(&self, filter: RecordFilter) -> bool {
        if self.is_shredded() {
            return false;
        }
        filter.matches(self.is_trashed())
    }

    /// Applies a scalar field write deterministically according to `policy` and `hlc`.
    ///
    /// If the record is already permanently shredded, late writes are deterministically dropped.
    pub fn apply_set_field(
        &mut self,
        field_name: &str,
        value: FieldValue,
        hlc: Hlc,
        policy: ConflictPolicy,
        resolve_conflicts: bool,
    ) {
        if self.is_shredded() {
            return;
        }
        if hlc > self.updated_at {
            self.updated_at = hlc;
        }

        let Some(cell) = self.fields.get_mut(field_name) else {
            self.fields.insert(
                field_name.to_owned(),
                FieldCell {
                    value,
                    updated_at: hlc,
                    policy,
                    conflicts: Vec::new(),
                },
            );
            return;
        };

        // Effective policy escalates to PreserveConflicts if either side opted in.
        let effective_policy = if cell.policy == ConflictPolicy::PreserveConflicts
            || policy == ConflictPolicy::PreserveConflicts
        {
            ConflictPolicy::PreserveConflicts
        } else {
            ConflictPolicy::LastWriteWins
        };
        cell.policy = effective_policy;

        if hlc == cell.updated_at {
            return;
        }

        if resolve_conflicts && hlc > cell.updated_at {
            cell.value = value;
            cell.updated_at = hlc;
            cell.conflicts.clear();
            return;
        }

        match effective_policy {
            ConflictPolicy::LastWriteWins => {
                if hlc > cell.updated_at {
                    cell.value = value;
                    cell.updated_at = hlc;
                }
            }
            ConflictPolicy::PreserveConflicts => {
                if hlc > cell.updated_at {
                    if cell.value != value {
                        let prev = FieldConflict {
                            hlc: cell.updated_at,
                            value: core::mem::replace(&mut cell.value, value),
                        };
                        push_conflict_sorted(&mut cell.conflicts, prev);
                    }
                    cell.updated_at = hlc;
                } else if cell.value != value {
                    push_conflict_sorted(&mut cell.conflicts, FieldConflict { hlc, value });
                }
            }
        }
    }

    /// Applies replicated collaborative [`TextOp`] deltas to a text field.
    ///
    /// Late edits arriving after a permanent `shred` are deterministically dropped; edits arriving
    /// while soft-deleted in Trash are preserved cleanly in case the record is restored.
    pub fn apply_text_ops(
        &mut self,
        field_name: &str,
        ops: &[TextOp],
        hlc: Hlc,
    ) -> Result<(), CadenceError> {
        if self.is_shredded() {
            return Ok(());
        }
        if hlc > self.updated_at {
            self.updated_at = hlc;
        }

        let cell = self
            .fields
            .entry(field_name.to_owned())
            .or_insert_with(|| FieldCell {
                value: FieldValue::CollaborativeText(TextCrdt::new()),
                updated_at: hlc,
                policy: ConflictPolicy::LastWriteWins,
                conflicts: Vec::new(),
            });

        let FieldValue::CollaborativeText(crdt) = &mut cell.value else {
            return Err(CadenceError::FieldTypeMismatch);
        };
        crdt.apply_ops(ops);
        if hlc > cell.updated_at {
            cell.updated_at = hlc;
        }
        Ok(())
    }

    /// Soft-deletes the record (moves to Trash) while preserving all field data and concurrent edits.
    pub fn apply_soft_delete(&mut self, hlc: Hlc) {
        if self.is_shredded() {
            return;
        }
        if hlc > self.updated_at {
            self.updated_at = hlc;
        }
        if self.trashed_at.is_none_or(|cur| hlc > cur) {
            self.trashed_at = Some(hlc);
        }
    }

    /// Restores a soft-deleted record from Trash (unless permanently shredded).
    pub fn apply_restore(&mut self, hlc: Hlc) {
        if self.is_shredded() {
            return;
        }
        if hlc > self.updated_at {
            self.updated_at = hlc;
        }
        if self.restored_at.is_none_or(|cur| hlc > cur) {
            self.restored_at = Some(hlc);
        }
    }

    /// Permanently hard-deletes and wipes all fields; subsequent late offline edits are dropped.
    pub fn apply_shred(&mut self, hlc: Hlc) {
        if hlc > self.updated_at {
            self.updated_at = hlc;
        }
        if self.shredded_at.is_none_or(|cur| hlc > cur) {
            self.shredded_at = Some(hlc);
        }
        self.fields.clear();
    }

    /// Encodes the materialized record state into canonical binary bytes for encrypted local storage.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CadenceError> {
        let mut enc = WireEncoder::new();
        enc.write_u8(1); // snapshot schema version
        enc.write_id16(self.record_id.as_bytes());
        enc.write_id16(self.opus_id.as_bytes());
        enc.write_id16(self.octave_id.as_bytes());
        enc.write_str(&self.collection)?;
        write_opt_hlc(&mut enc, self.trashed_at);
        write_opt_hlc(&mut enc, self.restored_at);
        write_opt_hlc(&mut enc, self.shredded_at);
        enc.write_hlc(&self.updated_at);

        let field_count =
            u32::try_from(self.fields.len()).map_err(|_| CadenceError::InvalidOperation)?;
        enc.write_array_header(field_count);
        for (name, cell) in &self.fields {
            enc.write_str(name)?;
            cell.value.encode(&mut enc)?;
            enc.write_hlc(&cell.updated_at);
            enc.write_u8(cell.policy.to_u8());
            let c_count =
                u32::try_from(cell.conflicts.len()).map_err(|_| CadenceError::InvalidOperation)?;
            enc.write_array_header(c_count);
            for conflict in &cell.conflicts {
                enc.write_hlc(&conflict.hlc);
                conflict.value.encode(&mut enc)?;
            }
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`RecordState`] snapshot.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CadenceError> {
        let mut dec = WireDecoder::new(bytes);
        let ver = dec.read_u8()?;
        if ver != 1 {
            return Err(CadenceError::InvalidOperation);
        }
        let record_id = RecordId::from_bytes(dec.read_id16()?);
        let opus_id = OpusId::from_bytes(dec.read_id16()?);
        let octave_id = OctaveId::from_bytes(dec.read_id16()?);
        let collection = dec.read_str()?.to_owned();
        let trashed_at = read_opt_hlc(&mut dec)?;
        let restored_at = read_opt_hlc(&mut dec)?;
        let shredded_at = read_opt_hlc(&mut dec)?;
        let updated_at = dec.read_hlc()?;

        let field_count = dec.enter_array()? as usize;
        let mut fields = BTreeMap::new();
        for _ in 0..field_count {
            let name = dec.read_str()?.to_owned();
            let value = FieldValue::decode(&mut dec)?;
            let cell_hlc = dec.read_hlc()?;
            let policy = ConflictPolicy::from_u8(dec.read_u8()?)?;
            let c_count = dec.enter_array()? as usize;
            let mut conflicts = Vec::with_capacity(c_count);
            for _ in 0..c_count {
                let c_hlc = dec.read_hlc()?;
                let c_val = FieldValue::decode(&mut dec)?;
                conflicts.push(FieldConflict {
                    hlc: c_hlc,
                    value: c_val,
                });
            }
            dec.exit_array();
            fields.insert(
                name,
                FieldCell {
                    value,
                    updated_at: cell_hlc,
                    policy,
                    conflicts,
                },
            );
        }
        dec.exit_array();
        dec.finish()?;

        Ok(Self {
            record_id,
            opus_id,
            octave_id,
            collection,
            fields,
            trashed_at,
            restored_at,
            shredded_at,
            updated_at,
        })
    }
}

fn push_conflict_sorted(conflicts: &mut Vec<FieldConflict>, item: FieldConflict) {
    if conflicts.iter().any(|c| c.hlc == item.hlc) {
        return;
    }
    conflicts.push(item);
    conflicts.sort_by_key(|c| c.hlc);
}

fn write_opt_hlc(enc: &mut WireEncoder, hlc: Option<Hlc>) {
    match hlc {
        Some(ts) => {
            enc.write_bool(true);
            enc.write_hlc(&ts);
        }
        None => enc.write_bool(false),
    }
}

fn read_opt_hlc(dec: &mut WireDecoder<'_>) -> Result<Option<Hlc>, CadenceError> {
    if dec.read_bool()? {
        Ok(Some(dec.read_hlc()?))
    } else {
        Ok(None)
    }
}
