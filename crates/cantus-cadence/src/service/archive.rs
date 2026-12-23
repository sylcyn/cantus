//! Portable sovereign backup, export, import, and cascading GFS retention:
//!
//! * [`OctaveArchive`] — Framed AEAD streaming `.cantus` binary archive (independent
//!   frames bound to `(archive_id, frame_seq)` + `EndOfArchive` sentinel + blind `BLAKE3`
//!   bit-rot integrity verification without decryption keys).
//! * [`CadenceEngine::export_octave_json`](crate::CadenceEngine::export_octave_json) exports records as UTF-8 JSON.
//! * [`GfsRetentionPolicy`] — Sans-I/O Grandfather–Father–Son backup retention planner with a
//!   minimum hold floor.

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};

use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, KeyId, PaddingProfile, RecoveryKit, VaultEnvelope,
    VaultRecipient, blake3_hash, derive_password_key, kdf_derive_key, random_array,
};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::secret::{ct_eq, zeroize_slice};
use cantus_tonic::{Hlc, OctaveId, OpusId, RecordFilter, RecordId, SecretBytes};

use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::SyncOp;
use crate::domain::record::{ConflictPolicy, FieldValue, RecordState};
use crate::error::CadenceError;
use crate::outbox::Revisions;
use crate::ports::store::CadenceStore;
use crate::service::engine::{CadenceEngine, encode_snapshot_row};

const ARCHIVE_MAGIC: &[u8; 4] = b"CTAR";
const ARCHIVE_FORMAT_VERSION: u8 = 1;
const ARCHIVE_RECOVERY_CTX: &str = "cantus.cadence.archive.v1.recovery-key";
const ARCHIVE_PASS_CTX: &str = "cantus.cadence.archive.v1.passphrase-key";
const ARCHIVE_INTEGRITY_CTX: &[u8] = b"cantus.cadence.archive.v1.integrity\0";

const SCOPE_FULL_REPLICABLE: u8 = 1;
const SCOPE_COMPACT_SNAPSHOT: u8 = 2;

const KEY_MODE_EPOCH: u8 = 1;
const KEY_MODE_RECOVERY: u8 = 2;
const KEY_MODE_PASSPHRASE: u8 = 3;

const FRAME_RECORD: u8 = 1;
const FRAME_OP: u8 = 2;
const FRAME_BLOB: u8 = 3;
const FRAME_END_OF_ARCHIVE: u8 = 0xFF;

const MS_PER_DAY: u64 = 86_400_000;

/// Scope of data included inside an [`OctaveArchive`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ArchiveScope {
    /// Materialized records + durable CRDT ops (resumes seamless peer/broker sync after restore).
    #[default]
    FullReplicable,
    /// Current materialized record state (including Trash/Shred tombstones) without historical ops.
    CompactSnapshot,
}

/// Strategy used when importing an [`OctaveArchive`] into a [`CadenceEngine`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ImportMode {
    /// Deterministically merges imported records/ops by `Hlc` without overwriting newer local edits.
    #[default]
    Merge,
    /// Fails closed if the target `Octave` already contains any records (clean disaster recovery).
    RequireEmpty,
}

/// Export configuration passed to [`CadenceEngine::export_octave_archive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveExportOptions {
    /// Whether to include historical CRDT ops (`FullReplicable`) or snapshots only (`CompactSnapshot`).
    pub scope: ArchiveScope,
    /// Whether to bundle deduplicated encrypted attachment blobs (can disable for lightweight dailies).
    pub include_blobs: bool,
}

impl Default for ArchiveExportOptions {
    fn default() -> Self {
        Self {
            scope: ArchiveScope::FullReplicable,
            include_blobs: true,
        }
    }
}

impl ArchiveExportOptions {
    /// Fluent preset exporting records, full CRDT op history, and blobs (`FullReplicable`).
    pub const fn full_replicable() -> Self {
        Self {
            scope: ArchiveScope::FullReplicable,
            include_blobs: true,
        }
    }

    /// Fluent preset exporting materialized record state without historical ops (`CompactSnapshot`).
    pub const fn compact_snapshot() -> Self {
        Self {
            scope: ArchiveScope::CompactSnapshot,
            include_blobs: true,
        }
    }

    /// Sets the [`ArchiveScope`].
    #[must_use]
    pub const fn with_scope(mut self, scope: ArchiveScope) -> Self {
        self.scope = scope;
        self
    }

    /// Configures whether deduplicated encrypted attachment blobs are bundled.
    #[must_use]
    pub const fn include_blobs(mut self, include: bool) -> Self {
        self.include_blobs = include;
        self
    }
}

/// Key material used to seal or open an [`OctaveArchive`].
pub enum ArchiveKey<'a> {
    /// Seal/open directly under a workspace `EpochKey` (or `AppKey::as_epoch_key()`).
    Epoch(&'a EpochKey),
    /// Seal/open under a standalone checksummed [`RecoveryKit`] decoupled from login.
    RecoveryKit(&'a RecoveryKit),
    /// Seal/open under a standalone user passphrase stretched via `Argon2id`.
    Passphrase {
        /// Passphrase UTF-8 or raw bytes.
        passphrase: &'a [u8],
        /// `Argon2id` cost parameters (used on export; header parameters are used on import).
        params: Argon2Params,
    },
}

/// Public key-derivation metadata stored in the unencrypted archive header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveKeyMode {
    /// Sealed directly under an `EpochKey`.
    Epoch,
    /// Sealed under a standalone [`RecoveryKit`].
    RecoveryKit,
    /// Sealed under an `Argon2id`-derived passphrase key.
    PassphraseArgon2 {
        /// Random 16-byte salt generated during export.
        salt: [u8; 16],
        /// `Argon2id` parameters stored for verification/open.
        params: Argon2Params,
    },
}

/// Unencrypted manifest header parsed and integrity-verified by [`OctaveArchive::verify_integrity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveHeader {
    /// Binary format version (`1`).
    pub format_version: u8,
    /// Unique random 16-byte identifier bound into every frame's AEAD AAD.
    pub archive_id: [u8; 16],
    /// Source `OpusId`.
    pub opus_id: OpusId,
    /// Source `OctaveId`.
    pub octave_id: OctaveId,
    /// Export creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Included backup scope (`FullReplicable` vs. `CompactSnapshot`).
    pub scope: ArchiveScope,
    /// Key mode required to open the archive.
    pub key_mode: ArchiveKeyMode,
    /// Number of materialized record frames in this archive.
    pub record_count: u64,
    /// Number of CRDT op frames in this archive.
    pub op_count: u64,
    /// Number of encrypted attachment chunk frames in this archive.
    pub blob_count: u64,
    /// Total sealed frames (including the trailing `EndOfArchive` sentinel).
    pub frame_count: u64,
}

/// Summary returned by [`CadenceEngine::import_octave_archive`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportSummary {
    /// Records merged or restored into local storage.
    pub imported_records: usize,
    /// CRDT ops restored into local storage.
    pub imported_ops: usize,
    /// Attachment blob chunks restored into local storage.
    pub imported_blobs: usize,
}

/// Stateless helpers for inspecting and verifying `.cantus` [`OctaveArchive`] blobs blindly.
pub struct OctaveArchive;

impl OctaveArchive {
    /// Verifies the full-file `BLAKE3` integrity checksum and header structure **without any
    /// decryption key** (ideal for NAS/cloud bit-rot scrubbing).
    pub fn verify_integrity(bytes: &[u8]) -> Result<ArchiveHeader, CadenceError> {
        let (header, _) = parse_and_verify_outer(bytes)?;
        Ok(header)
    }
}

/// Exports an entire `Octave` from `engine` into a framed, authenticated `.cantus` archive.
pub(crate) fn export_octave_archive<S: CadenceStore>(
    engine: &CadenceEngine<S>,
    source_epoch_key: &EpochKey,
    options: ArchiveExportOptions,
    seal_key: &ArchiveKey<'_>,
    now_ms: u64,
) -> Result<(Vec<u8>, ArchiveHeader), CadenceError> {
    let archive_id = random_array::<16>()?;
    let (key_mode, derived_key) = derive_archive_seal_key(seal_key)?;

    let raw_rows = engine
        .store()
        .list_all_record_snapshots(engine.opus_id(), engine.octave_id())?;
    let mut records = Vec::with_capacity(raw_rows.len());
    let mut ops = Vec::new();
    for row in &raw_rows {
        let state = engine.open_snapshot_row(row, source_epoch_key)?;
        if options.scope == ArchiveScope::FullReplicable && !state.is_shredded() {
            for env in engine.store().list_record_ops(row.record_id)? {
                ops.push(engine.open_op_envelope(&env, source_epoch_key)?);
            }
        }
        records.push(state);
    }

    let blobs = if options.include_blobs {
        engine
            .store()
            .list_all_blobs(engine.opus_id(), engine.octave_id())?
    } else {
        Vec::new()
    };

    let frame_count = (records.len() + ops.len() + blobs.len() + 1) as u64;
    let header = ArchiveHeader {
        format_version: ARCHIVE_FORMAT_VERSION,
        archive_id,
        opus_id: engine.opus_id(),
        octave_id: engine.octave_id(),
        created_at_ms: now_ms,
        scope: options.scope,
        key_mode,
        record_count: records.len() as u64,
        op_count: ops.len() as u64,
        blob_count: blobs.len() as u64,
        frame_count,
    };

    let mut frame_envelopes = Vec::with_capacity(records.len() + ops.len() + blobs.len() + 1);
    let mut seq = 0u64;

    for rec in &records {
        let mut body = WireEncoder::new();
        body.write_u8(FRAME_RECORD);
        body.write_bytes(&rec.to_canonical_bytes()?)?;
        frame_envelopes.push(seal_frame(&header, seq, &body.finish(), &derived_key)?);
        seq += 1;
    }
    for op in &ops {
        let mut body = WireEncoder::new();
        body.write_u8(FRAME_OP);
        body.write_bytes(&op.to_canonical_bytes()?)?;
        frame_envelopes.push(seal_frame(&header, seq, &body.finish(), &derived_key)?);
        seq += 1;
    }
    for blob in &blobs {
        let mut body = WireEncoder::new();
        body.write_u8(FRAME_BLOB);
        body.write_bytes(&blob.chunk_hash)?;
        body.write_bytes(&blob.fermata_envelope)?;
        frame_envelopes.push(seal_frame(&header, seq, &body.finish(), &derived_key)?);
        seq += 1;
    }

    // Authenticated EndOfArchive sentinel frame bound to final `seq` (defeats truncation).
    let mut end_body = WireEncoder::new();
    end_body.write_u8(FRAME_END_OF_ARCHIVE);
    end_body.write_u64(seq);
    frame_envelopes.push(seal_frame(&header, seq, &end_body.finish(), &derived_key)?);

    let mut payload_enc = WireEncoder::new();
    encode_header(&mut payload_enc, &header)?;
    let fcount_u32 =
        u32::try_from(frame_envelopes.len()).map_err(|_| CadenceError::InvalidOperation)?;
    payload_enc.write_array_header(fcount_u32);
    for env in &frame_envelopes {
        payload_enc.write_bytes(env)?;
    }
    let payload_bytes = payload_enc.finish();
    let digest = compute_archive_digest(&payload_bytes);

    let mut final_enc = WireEncoder::with_capacity(payload_bytes.len() + 48);
    final_enc.write_bytes(&payload_bytes)?;
    final_enc.write_bytes(&digest)?;
    Ok((final_enc.finish(), header))
}

/// Verifies, decrypts, and restores an [`OctaveArchive`] into `engine`, re-sealing records under
/// `target_epoch_key` and updating local field & full-text indexes.
pub(crate) fn import_octave_archive<S: CadenceStore>(
    engine: &mut CadenceEngine<S>,
    archive_bytes: &[u8],
    open_key: &ArchiveKey<'_>,
    target_epoch_key: &EpochKey,
    mode: ImportMode,
    now_ms: u64,
) -> Result<ImportSummary, CadenceError> {
    if mode == ImportMode::RequireEmpty {
        let existing = engine
            .store()
            .list_all_record_snapshots(engine.opus_id(), engine.octave_id())?;
        if !existing.is_empty() {
            return Err(CadenceError::InvalidOperation);
        }
    }

    let (header, frames) = parse_and_verify_outer(archive_bytes)?;
    if header.octave_id != engine.octave_id() {
        return Err(CadenceError::InvalidOperation);
    }
    let derived_key = derive_archive_open_key(open_key, &header.key_mode)?;
    if frames.len() as u64 != header.frame_count {
        return Err(CadenceError::InvalidOperation);
    }

    let mut imported_records = Vec::new();
    let mut imported_ops = Vec::new();
    let mut imported_blobs = Vec::new();
    let mut saw_end = false;

    for (idx, frame_env) in frames.iter().enumerate() {
        let seq = idx as u64;
        let mut plain = open_frame(&header, seq, frame_env, &derived_key)?;
        let res = decode_frame_body(
            &plain,
            seq,
            engine.opus_id(),
            engine.octave_id(),
            &mut imported_records,
            &mut imported_ops,
            &mut imported_blobs,
            &mut saw_end,
        );
        zeroize_slice(&mut plain);
        res?;
    }

    if !saw_end {
        return Err(CadenceError::InvalidOperation);
    }

    // Imported timestamps obey the same forward drift bound as remote ops and advance the local
    // clock, so nothing in an archive can outrank every later local write. Checked before
    // anything is stored.
    let imported_hlcs = imported_ops
        .iter()
        .map(|op| op.hlc)
        .chain(imported_records.iter().flat_map(record_hlcs));
    engine.observe_imported_hlcs(imported_hlcs, now_ms)?;

    let mut merged_states = Vec::with_capacity(imported_records.len());
    let mut purges = Vec::new();
    // A shred is permanent. An older archive must not restore its ops, nor purge the shred op
    // itself while it may still be waiting for the relay.
    let mut already_shredded = BTreeSet::new();
    let mut expected = Revisions::new();
    for mut incoming in imported_records {
        let row = engine.store().get_record_snapshot(incoming.record_id)?;
        if row.as_ref().is_some_and(|row| row.shredded) {
            already_shredded.insert(incoming.record_id);
            continue;
        }
        incoming.opus_id = engine.opus_id();
        incoming.octave_id = engine.octave_id();
        let id = incoming.record_id;
        let final_state = match &row {
            Some(row) => {
                merge_record_states(engine.open_snapshot_row(row, target_epoch_key)?, incoming)
            }
            None => incoming,
        };
        expected.insert(id, row);
        if final_state.is_shredded() {
            purges.push(final_state.record_id);
        }
        merged_states.push(final_state);
    }

    imported_ops.retain(|op| !already_shredded.contains(&op.record_id));
    let mut re_sealed_ops = Vec::with_capacity(imported_ops.len());
    for mut op in imported_ops {
        op.opus_id = engine.opus_id();
        op.octave_id = engine.octave_id();
        re_sealed_ops.push(op.seal(target_epoch_key, PaddingProfile::Bucket256)?);
    }

    let mut snapshot_rows = Vec::with_capacity(merged_states.len());
    for state in &merged_states {
        snapshot_rows.push(encode_snapshot_row(state, target_epoch_key)?);
    }

    engine
        .store()
        .commit_batch(&purges, &re_sealed_ops, &snapshot_rows, &expected)?;
    // Records are committed even if a subsequent attachment write fails.
    for state in &merged_states {
        engine.update_index_for_record(state);
    }
    for blob in &imported_blobs {
        engine.store().save_blob_chunk(blob)?;
    }

    Ok(ImportSummary {
        imported_records: merged_states.len(),
        imported_ops: re_sealed_ops.len(),
        imported_blobs: imported_blobs.len(),
    })
}

/// Every timestamp of `rec` that takes part in conflict resolution.
fn record_hlcs(rec: &RecordState) -> Vec<Hlc> {
    let mut out = vec![rec.updated_at];
    out.extend(rec.trashed_at);
    out.extend(rec.restored_at);
    out.extend(rec.shredded_at);
    for cell in rec.fields.values() {
        out.push(cell.updated_at);
        out.extend(cell.resolved_at);
        out.extend(cell.conflicts.iter().map(|c| c.hlc));
        out.extend(cell.superseded.iter().copied());
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn decode_frame_body(
    plain: &[u8],
    seq: u64,
    target_opus: OpusId,
    target_octave: OctaveId,
    records: &mut Vec<RecordState>,
    ops: &mut Vec<SyncOp>,
    blobs: &mut Vec<EncryptedBlobChunk>,
    saw_end: &mut bool,
) -> Result<(), CadenceError> {
    if *saw_end {
        return Err(CadenceError::InvalidOperation);
    }
    let mut dec = WireDecoder::new(plain);
    match dec.read_u8()? {
        FRAME_RECORD => {
            let rec = RecordState::from_canonical_bytes(dec.read_bytes()?)?;
            dec.finish()?;
            records.push(rec);
        }
        FRAME_OP => {
            let op = SyncOp::from_canonical_bytes(dec.read_bytes()?)?;
            dec.finish()?;
            ops.push(op);
        }
        FRAME_BLOB => {
            let hash_bytes = dec.read_bytes()?;
            let chunk_hash: [u8; 32] = hash_bytes
                .try_into()
                .map_err(|_| CadenceError::InvalidOperation)?;
            let fermata_envelope = dec.read_bytes()?.to_vec();
            dec.finish()?;
            blobs.push(EncryptedBlobChunk {
                chunk_hash,
                opus_id: target_opus,
                octave_id: target_octave,
                fermata_envelope,
            });
        }
        FRAME_END_OF_ARCHIVE => {
            let expected_seq = dec.read_u64()?;
            dec.finish()?;
            if expected_seq != seq {
                return Err(CadenceError::InvalidOperation);
            }
            *saw_end = true;
        }
        _ => return Err(CadenceError::InvalidOperation),
    }
    Ok(())
}

fn merge_record_states(mut existing: RecordState, incoming: RecordState) -> RecordState {
    if let Some(shred_hlc) = incoming.shredded_at {
        existing.apply_shred(shred_hlc);
        return existing;
    }
    if existing.is_shredded() {
        return existing;
    }
    if let Some(t) = incoming.trashed_at {
        existing.apply_soft_delete(t);
    }
    if let Some(r) = incoming.restored_at {
        existing.apply_restore(r);
    }
    for (name, inc_cell) in incoming.fields {
        match inc_cell.value {
            text @ FieldValue::CollaborativeText(_) => {
                // Merges into a text field, or replaces a scalar one (collaborative text wins).
                existing.apply_set_field_causal(
                    &name,
                    text,
                    inc_cell.updated_at,
                    ConflictPolicy::LastWriteWins,
                    false,
                    None,
                );
            }
            scalar => {
                let resolved = inc_cell
                    .resolved_at
                    .is_some_and(|r| r >= inc_cell.updated_at);
                let base_hlc = inc_cell.superseded.last().copied();
                existing.apply_set_field_causal(
                    &name,
                    scalar,
                    inc_cell.updated_at,
                    inc_cell.policy,
                    resolved,
                    base_hlc,
                );
                if let Some(ex_cell) = existing.fields.get_mut(&name)
                    && !matches!(ex_cell.value, FieldValue::CollaborativeText(_))
                {
                    if let Some(r) = inc_cell.resolved_at
                        && ex_cell.resolved_at.is_none_or(|cur| r > cur)
                    {
                        ex_cell.resolved_at = Some(r);
                        ex_cell.conflicts.retain(|c| c.hlc >= r);
                    }
                    for h in inc_cell.superseded {
                        if !ex_cell.superseded.contains(&h) {
                            ex_cell.superseded.push(h);
                        }
                        ex_cell.conflicts.retain(|c| c.hlc != h);
                    }
                }
                for c in inc_cell.conflicts {
                    existing.apply_set_field_causal(
                        &name,
                        c.value,
                        c.hlc,
                        inc_cell.policy,
                        false,
                        None,
                    );
                }
            }
        }
    }
    existing
}

fn compute_archive_digest(payload_bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(ARCHIVE_INTEGRITY_CTX.len() + payload_bytes.len());
    buf.extend_from_slice(ARCHIVE_INTEGRITY_CTX);
    buf.extend_from_slice(payload_bytes);
    blake3_hash(&buf)
}

fn derive_archive_seal_key(
    key: &ArchiveKey<'_>,
) -> Result<(ArchiveKeyMode, EpochKey), CadenceError> {
    match key {
        ArchiveKey::Epoch(ek) => {
            let copy = EpochKey::from_bytes(
                ek.key_id(),
                ek.epoch(),
                SecretBytes::from_vec(ek.as_bytes().to_vec()),
            )?;
            Ok((ArchiveKeyMode::Epoch, copy))
        }
        ArchiveKey::RecoveryKit(kit) => {
            let derived = kit.derive_subkey(ARCHIVE_RECOVERY_CTX)?;
            Ok((ArchiveKeyMode::RecoveryKit, derived))
        }
        ArchiveKey::Passphrase { passphrase, params } => {
            let salt = random_array::<16>()?;
            let derived = derive_passphrase_epoch_key(passphrase, &salt, *params)?;
            Ok((
                ArchiveKeyMode::PassphraseArgon2 {
                    salt,
                    params: *params,
                },
                derived,
            ))
        }
    }
}

fn derive_archive_open_key(
    key: &ArchiveKey<'_>,
    header_mode: &ArchiveKeyMode,
) -> Result<EpochKey, CadenceError> {
    match (key, header_mode) {
        (ArchiveKey::Epoch(ek), ArchiveKeyMode::Epoch) => Ok(EpochKey::from_bytes(
            ek.key_id(),
            ek.epoch(),
            SecretBytes::from_vec(ek.as_bytes().to_vec()),
        )?),
        (ArchiveKey::RecoveryKit(kit), ArchiveKeyMode::RecoveryKit) => {
            Ok(kit.derive_subkey(ARCHIVE_RECOVERY_CTX)?)
        }
        (
            ArchiveKey::Passphrase { passphrase, .. },
            ArchiveKeyMode::PassphraseArgon2 { salt, params },
        ) => derive_passphrase_epoch_key(passphrase, salt, *params),
        _ => Err(CadenceError::Fermata(
            cantus_fermata::FermataError::DecryptionFailed,
        )),
    }
}

fn derive_passphrase_epoch_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<EpochKey, CadenceError> {
    let stretched = derive_password_key(passphrase, salt, params)?;
    let mut sub = kdf_derive_key(ARCHIVE_PASS_CTX, stretched.as_slice());
    let key_id = KeyId::derive(ARCHIVE_PASS_CTX, &sub);
    let secret = SecretBytes::from_vec(sub.to_vec());
    zeroize_slice(&mut sub);
    Ok(EpochKey::from_bytes(key_id, 1, secret)?)
}

fn seal_frame(
    header: &ArchiveHeader,
    seq: u64,
    plain_body: &[u8],
    key: &EpochKey,
) -> Result<Vec<u8>, CadenceError> {
    let ctx = EnvelopeContext {
        opus_id: header.opus_id,
        octave_id: header.octave_id,
        record_id: RecordId::from_bytes(header.archive_id),
        version: seq,
    };
    Ok(VaultEnvelope::seal(
        &ctx,
        plain_body,
        &[VaultRecipient::Epoch(key)],
        PaddingProfile::Bucket256,
    )?)
}

fn open_frame(
    header: &ArchiveHeader,
    seq: u64,
    env: &[u8],
    key: &EpochKey,
) -> Result<Vec<u8>, CadenceError> {
    let ctx = EnvelopeContext {
        opus_id: header.opus_id,
        octave_id: header.octave_id,
        record_id: RecordId::from_bytes(header.archive_id),
        version: seq,
    };
    Ok(VaultEnvelope::open_with_epoch(&ctx, env, key)?)
}

fn encode_header(enc: &mut WireEncoder, h: &ArchiveHeader) -> Result<(), CadenceError> {
    enc.write_bytes(ARCHIVE_MAGIC)?;
    enc.write_u8(h.format_version);
    enc.write_id16(&h.archive_id);
    enc.write_id16(h.opus_id.as_bytes());
    enc.write_id16(h.octave_id.as_bytes());
    enc.write_u64(h.created_at_ms);
    enc.write_u8(match h.scope {
        ArchiveScope::FullReplicable => SCOPE_FULL_REPLICABLE,
        ArchiveScope::CompactSnapshot => SCOPE_COMPACT_SNAPSHOT,
    });
    match &h.key_mode {
        ArchiveKeyMode::Epoch => enc.write_u8(KEY_MODE_EPOCH),
        ArchiveKeyMode::RecoveryKit => enc.write_u8(KEY_MODE_RECOVERY),
        ArchiveKeyMode::PassphraseArgon2 { salt, params } => {
            enc.write_u8(KEY_MODE_PASSPHRASE);
            enc.write_id16(salt);
            enc.write_u32(params.memory_kib);
            enc.write_u32(params.iterations);
            enc.write_u32(params.lanes);
        }
    }
    enc.write_u64(h.record_count);
    enc.write_u64(h.op_count);
    enc.write_u64(h.blob_count);
    enc.write_u64(h.frame_count);
    Ok(())
}

fn parse_and_verify_outer(bytes: &[u8]) -> Result<(ArchiveHeader, Vec<Vec<u8>>), CadenceError> {
    let mut outer = WireDecoder::new(bytes);
    let payload_bytes = outer.read_bytes()?;
    let stored_digest = outer.read_bytes()?;
    outer.finish()?;

    if stored_digest.len() != 32 {
        return Err(CadenceError::InvalidOperation);
    }
    let expected_digest = compute_archive_digest(payload_bytes);
    if !ct_eq(&expected_digest, stored_digest) {
        return Err(CadenceError::Fermata(
            cantus_fermata::FermataError::DecryptionFailed,
        ));
    }

    let mut dec = WireDecoder::new(payload_bytes);
    if dec.read_bytes()? != ARCHIVE_MAGIC {
        return Err(CadenceError::InvalidOperation);
    }
    let format_version = dec.read_u8()?;
    if format_version != ARCHIVE_FORMAT_VERSION {
        return Err(CadenceError::InvalidOperation);
    }
    let archive_id = dec.read_id16()?;
    let opus_id = OpusId::from_bytes(dec.read_id16()?);
    let octave_id = OctaveId::from_bytes(dec.read_id16()?);
    let created_at_ms = dec.read_u64()?;
    let scope = match dec.read_u8()? {
        SCOPE_FULL_REPLICABLE => ArchiveScope::FullReplicable,
        SCOPE_COMPACT_SNAPSHOT => ArchiveScope::CompactSnapshot,
        _ => return Err(CadenceError::InvalidOperation),
    };
    let key_mode = match dec.read_u8()? {
        KEY_MODE_EPOCH => ArchiveKeyMode::Epoch,
        KEY_MODE_RECOVERY => ArchiveKeyMode::RecoveryKit,
        KEY_MODE_PASSPHRASE => {
            let salt = dec.read_id16()?;
            let memory_kib = dec.read_u32()?;
            let iterations = dec.read_u32()?;
            let lanes = dec.read_u32()?;
            ArchiveKeyMode::PassphraseArgon2 {
                salt,
                params: Argon2Params {
                    memory_kib,
                    iterations,
                    lanes,
                },
            }
        }
        _ => return Err(CadenceError::InvalidOperation),
    };
    let record_count = dec.read_u64()?;
    let op_count = dec.read_u64()?;
    let blob_count = dec.read_u64()?;
    let frame_count = dec.read_u64()?;

    let arr_len = dec.enter_array()? as usize;
    let mut frames = Vec::with_capacity(arr_len.min(1_024));
    for _ in 0..arr_len {
        frames.push(dec.read_bytes()?.to_vec());
    }
    dec.exit_array();
    dec.finish()?;

    Ok((
        ArchiveHeader {
            format_version,
            archive_id,
            opus_id,
            octave_id,
            created_at_ms,
            scope,
            key_mode,
            record_count,
            op_count,
            blob_count,
            frame_count,
        },
        frames,
    ))
}

// =========================================================================
// Zero-Dependency RFC 8259 Plaintext JSON Escape Hatch
// =========================================================================

/// Exports decrypted records from `engine` as a clean, zero-lock-in RFC 8259 UTF-8 JSON document.
pub(crate) fn export_octave_json<S: CadenceStore>(
    engine: &CadenceEngine<S>,
    epoch_key: &EpochKey,
    filter: RecordFilter,
    now_ms: u64,
) -> Result<String, CadenceError> {
    let records = engine.query_records(None, filter, epoch_key)?;
    let mut out = String::with_capacity(256 + records.len() * 128);
    out.push_str("{\n  \"schema_version\": 1,\n");
    let _ = writeln!(out, "  \"opus_id\": \"{}\",", engine.opus_id());
    let _ = writeln!(out, "  \"octave_id\": \"{}\",", engine.octave_id());
    let _ = writeln!(out, "  \"exported_at_ms\": {now_ms},");
    out.push_str("  \"records\": [");

    for (idx, rec) in records.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n    {\n");
        let _ = writeln!(out, "      \"record_id\": \"{}\",", rec.record_id);
        out.push_str("      \"collection\": ");
        push_json_str(&mut out, &rec.collection);
        out.push_str(",\n");
        let _ = writeln!(out, "      \"trashed\": {},", rec.is_trashed());
        let _ = writeln!(
            out,
            "      \"updated_at_ms\": {},",
            rec.updated_at.physical_ms
        );
        out.push_str("      \"fields\": {");
        for (f_idx, (fname, cell)) in rec.fields.iter().enumerate() {
            if f_idx > 0 {
                out.push(',');
            }
            out.push_str("\n        ");
            push_json_str(&mut out, fname);
            out.push_str(": ");
            push_json_field_value(&mut out, &cell.value);
        }
        if !rec.fields.is_empty() {
            out.push_str("\n      ");
        }
        out.push_str("}\n    }");
    }

    if !records.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
    Ok(out)
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_field_value(out: &mut String, val: &FieldValue) {
    match val {
        FieldValue::Null => out.push_str("null"),
        FieldValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        FieldValue::Int64(n) => {
            let _ = write!(out, "{n}");
        }
        FieldValue::Text(s) => push_json_str(out, s),
        FieldValue::CollaborativeText(crdt) => push_json_str(out, &crdt.render_string()),
        FieldValue::Bytes(bytes) => {
            out.push_str("{\"hex\":\"");
            for b in bytes {
                let _ = write!(out, "{b:02x}");
            }
            out.push_str("\"}");
        }
        FieldValue::TextList(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_str(out, item);
            }
            out.push(']');
        }
        FieldValue::Float64Bits(bits) => {
            let v = f64::from_bits(*bits);
            if v.is_finite() {
                let _ = write!(out, "{v}");
            } else {
                out.push_str("null");
            }
        }
    }
}

// =========================================================================
// Sans-I/O Grandfather–Father–Son (GFS) Backup Retention Planner
// =========================================================================

/// Descriptor of an existing backup archive evaluated by [`GfsRetentionPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupDescriptor {
    /// Caller-chosen archive identifier (filename, object key, or hex archive ID).
    pub id: String,
    /// Archive creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// Deterministic keep/prune plan produced by [`GfsRetentionPolicy::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPlan {
    /// Backups retained under minimum hold, daily, weekly, monthly, or yearly rules (newest first).
    pub keep: Vec<BackupDescriptor>,
    /// Expired backups safe to delete (newest first).
    pub prune: Vec<BackupDescriptor>,
}

/// Fluent builder for [`GfsRetentionPolicy`].
#[derive(Debug, Clone, Copy)]
pub struct GfsRetentionPolicyBuilder {
    min_hold_days: u32,
    keep_daily: usize,
    keep_weekly: usize,
    keep_monthly: usize,
    keep_yearly: usize,
}

impl GfsRetentionPolicyBuilder {
    /// Minimum age floor in days: backups newer than this threshold are NEVER pruned.
    #[must_use]
    pub const fn min_hold_days(mut self, days: u32) -> Self {
        self.min_hold_days = days;
        self
    }

    /// Number of distinct recent daily buckets to keep (newest snapshot per day).
    #[must_use]
    pub const fn keep_daily(mut self, count: usize) -> Self {
        self.keep_daily = count;
        self
    }

    /// Number of distinct recent weekly buckets to keep (newest snapshot per 7-day window).
    #[must_use]
    pub const fn keep_weekly(mut self, count: usize) -> Self {
        self.keep_weekly = count;
        self
    }

    /// Number of distinct recent monthly buckets to keep (newest snapshot per 30-day window).
    #[must_use]
    pub const fn keep_monthly(mut self, count: usize) -> Self {
        self.keep_monthly = count;
        self
    }

    /// Number of distinct recent yearly buckets to keep (newest snapshot per 365-day window).
    #[must_use]
    pub const fn keep_yearly(mut self, count: usize) -> Self {
        self.keep_yearly = count;
        self
    }

    /// Finalizes the [`GfsRetentionPolicy`].
    #[must_use]
    pub const fn build(self) -> GfsRetentionPolicy {
        GfsRetentionPolicy {
            min_hold_days: self.min_hold_days,
            keep_daily: self.keep_daily,
            keep_weekly: self.keep_weekly,
            keep_monthly: self.keep_monthly,
            keep_yearly: self.keep_yearly,
        }
    }
}

/// Sans-I/O Grandfather–Father–Son (GFS) cascading backup retention policy.
///
/// Always retains the single newest backup overall, every backup younger than `min_hold_days`,
/// and the newest snapshot inside each distinct daily, weekly, monthly, and yearly bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GfsRetentionPolicy {
    /// Minimum hold period in days before any backup becomes eligible for pruning.
    pub min_hold_days: u32,
    /// Daily snapshot slots to keep.
    pub keep_daily: usize,
    /// Weekly snapshot slots to keep.
    pub keep_weekly: usize,
    /// Monthly snapshot slots to keep.
    pub keep_monthly: usize,
    /// Yearly snapshot slots to keep.
    pub keep_yearly: usize,
}

impl Default for GfsRetentionPolicy {
    fn default() -> Self {
        Self::builder().build()
    }
}

impl GfsRetentionPolicy {
    /// Starts a fluent [`GfsRetentionPolicyBuilder`] (defaults: 7d hold, 7 daily, 4 weekly, 12 monthly, 2 yearly).
    #[must_use]
    pub const fn builder() -> GfsRetentionPolicyBuilder {
        GfsRetentionPolicyBuilder {
            min_hold_days: 7,
            keep_daily: 7,
            keep_weekly: 4,
            keep_monthly: 12,
            keep_yearly: 2,
        }
    }

    /// Deterministically partitions `backups` into `keep` and `prune` sets as of `now_ms`.
    pub fn evaluate(&self, backups: &[BackupDescriptor], now_ms: u64) -> RetentionPlan {
        let mut sorted: Vec<BackupDescriptor> = backups.to_vec();
        sorted.sort_by(|a, b| {
            b.created_at_ms
                .cmp(&a.created_at_ms)
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut kept_indices: BTreeSet<usize> = BTreeSet::new();
        let hold_cutoff = now_ms.saturating_sub(u64::from(self.min_hold_days) * MS_PER_DAY);

        // Always keep the single newest backup overall + anything inside the min-hold floor.
        for (i, item) in sorted.iter().enumerate() {
            if i == 0 || item.created_at_ms >= hold_cutoff {
                kept_indices.insert(i);
            }
        }

        // Select newest backup per distinct bucket across daily, weekly, monthly, and yearly tiers.
        mark_buckets(&sorted, self.keep_daily, MS_PER_DAY, &mut kept_indices);
        mark_buckets(&sorted, self.keep_weekly, 7 * MS_PER_DAY, &mut kept_indices);
        mark_buckets(
            &sorted,
            self.keep_monthly,
            30 * MS_PER_DAY,
            &mut kept_indices,
        );
        mark_buckets(
            &sorted,
            self.keep_yearly,
            365 * MS_PER_DAY,
            &mut kept_indices,
        );

        let mut keep = Vec::new();
        let mut prune = Vec::new();
        for (i, item) in sorted.into_iter().enumerate() {
            if kept_indices.contains(&i) {
                keep.push(item);
            } else {
                prune.push(item);
            }
        }
        RetentionPlan { keep, prune }
    }
}

fn mark_buckets(
    sorted_desc: &[BackupDescriptor],
    max_buckets: usize,
    bucket_ms: u64,
    kept: &mut BTreeSet<usize>,
) {
    if max_buckets == 0 {
        return;
    }
    let mut seen_buckets: BTreeMap<u64, usize> = BTreeMap::new();
    for (i, item) in sorted_desc.iter().enumerate() {
        let bucket = item.created_at_ms / bucket_ms;
        if seen_buckets.contains_key(&bucket) {
            continue;
        }
        if seen_buckets.len() >= max_buckets {
            break;
        }
        seen_buckets.insert(bucket, i);
        kept.insert(i);
    }
}
