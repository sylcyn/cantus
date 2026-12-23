//! Pluggable [`AuditSink`]s, hot storage adapters (`MemoryAuditSink`, optional
//! `SqliteAuditSink`), cold bundle storage (`ColdBundleStore`), and [`ConsoleAuditSink`].

use std::collections::BTreeMap;
use std::sync::RwLock;

use cantus_tonic::{OctaveId, OpusId};

use crate::domain::{
    AuditBundle, AuditCheckpoint, AuditPayloadMode, PrunedRangeSummary, SignedAuditEntry,
};
use crate::error::ScoreError;

/// Pluggable sink receiving every signed audit entry produced by [`crate::ScoreLogger`].
pub trait AuditSink: Send + Sync {
    /// Opt in only when success acknowledges final acceptance, including
    /// persistence for durable stores. Background queues cannot opt in.
    fn acknowledges_delivery(&self) -> bool {
        false
    }

    /// Persists or emits one newly signed [`SignedAuditEntry`].
    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), ScoreError>;
}

/// Queryable, compactable audit storage implemented by [`MemoryAuditSink`].
#[cfg_attr(
    feature = "sqlite",
    doc = "The `sqlite` feature also provides [`crate::SqliteAuditSink`]."
)]
pub trait HotAuditStore: AuditSink {
    /// Returns the latest `(seq, entry_hash)` tip for `(opus_id, octave_id)` (`(0, [0; 32])` if empty).
    fn latest_tip(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<(u64, [u8; 32]), ScoreError>;
    /// Lists all active hot entries for `(opus_id, octave_id)` ordered by `seq ASC`.
    fn list_entries(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<SignedAuditEntry>, ScoreError>;
    /// Deletes hot entries with `seq <= up_to_seq` after they have been archived into cold bundles.
    fn delete_entries_up_to(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        up_to_seq: u64,
    ) -> Result<usize, ScoreError>;
    /// Persists the latest signed compaction [`AuditCheckpoint`].
    fn save_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<(), ScoreError>;
    /// Retrieves the latest signed compaction [`AuditCheckpoint`] for `(opus_id, octave_id)`.
    fn latest_checkpoint(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Option<AuditCheckpoint>, ScoreError>;
    /// Persists a signed [`PrunedRangeSummary`] attestation created by opt-in range thinning.
    fn save_pruned_summary(&self, summary: &PrunedRangeSummary) -> Result<(), ScoreError>;
    /// Lists all signed [`PrunedRangeSummary`] attestations for `(opus_id, octave_id)`.
    fn list_pruned_summaries(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<PrunedRangeSummary>, ScoreError>;

    /// Persists `checkpoint` and deletes every hot entry with `seq <= checkpoint.end_seq` as one
    /// atomic step, returning the number of entries deleted.
    ///
    /// The provided implementation performs the two writes one after the other and is therefore
    /// not crash-atomic; stores backed by a transactional engine should override it.
    fn commit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<usize, ScoreError> {
        self.save_checkpoint(checkpoint)?;
        self.delete_entries_up_to(checkpoint.opus_id, checkpoint.octave_id, checkpoint.end_seq)
    }

    /// Lists at most `limit` hot entries with `from_seq <= seq <= to_seq`, ordered by `seq`
    /// ascending, or descending when `descending` is set.
    ///
    /// The provided implementation filters [`Self::list_entries`]; stores that can range over
    /// `seq` directly should override it.
    fn list_entries_range(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        from_seq: u64,
        to_seq: u64,
        descending: bool,
        limit: usize,
    ) -> Result<Vec<SignedAuditEntry>, ScoreError> {
        let in_range = self
            .list_entries(opus_id, octave_id)?
            .into_iter()
            .filter(|e| e.seq >= from_seq && e.seq <= to_seq);
        Ok(if descending {
            in_range.rev().take(limit).collect()
        } else {
            in_range.take(limit).collect()
        })
    }
}

/// Pluggable cold-archive store holding compacted weekly/monthly [`AuditBundle`]s.
pub trait ColdBundleStore: Send + Sync {
    /// Stores an immutable cold [`AuditBundle`].
    fn put_bundle(&self, bundle: &AuditBundle) -> Result<(), ScoreError>;
    /// Lists all cold [`AuditBundle`]s for `(opus_id, octave_id)` ordered by `from_seq ASC`.
    ///
    /// The returned bundles are **unverified**: they are whatever the archive currently holds.
    /// Call [`AuditBundle::verify_with`] on each one, or use
    /// [`crate::retention::load_verified_bundles`], before trusting any field.
    fn list_bundles(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<AuditBundle>, ScoreError>;
    /// Like [`Self::list_bundles`], but skips archive items that cannot be decoded instead of
    /// failing, returning the (still unverified) decodable bundles together with the number of
    /// items skipped. An undecodable item cannot be attributed to an Opus, so it is counted for
    /// every `(opus_id, octave_id)`.
    fn list_readable_bundles(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<(Vec<AuditBundle>, usize), ScoreError> {
        Ok((self.list_bundles(opus_id, octave_id)?, 0))
    }
    /// Permanently deletes a cold [`AuditBundle`] by its `bundle_hash`.
    fn delete_bundle(&self, bundle_hash: [u8; 32]) -> Result<bool, ScoreError>;
}

#[derive(Default)]
struct MemoryHotState {
    entries: BTreeMap<(OpusId, OctaveId, u64), SignedAuditEntry>,
    checkpoints: BTreeMap<(OpusId, OctaveId), AuditCheckpoint>,
    pruned: BTreeMap<(OpusId, OctaveId), Vec<PrunedRangeSummary>>,
}

/// Thread-safe in-memory [`HotAuditStore`] & [`AuditSink`] (works on native and `wasm32`).
#[derive(Default)]
pub struct MemoryAuditSink {
    state: RwLock<MemoryHotState>,
}

impl MemoryAuditSink {
    /// Creates an empty in-memory audit sink.
    pub fn new() -> Self {
        Self::default()
    }
}

impl AuditSink for MemoryAuditSink {
    fn acknowledges_delivery(&self) -> bool {
        true
    }

    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), ScoreError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        let key = (entry.opus_id, entry.octave_id, entry.seq);
        if s.entries.contains_key(&key) {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "duplicate audit sequence {}",
                entry.seq
            )));
        }
        s.entries.insert(key, entry.clone());
        Ok(())
    }
}

impl HotAuditStore for MemoryAuditSink {
    fn latest_tip(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<(u64, [u8; 32]), ScoreError> {
        let s = self
            .state
            .read()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        if let Some(last) = s
            .entries
            .iter()
            .rev()
            .find(|((op, oc, _), _)| *op == opus_id && *oc == octave_id)
            .map(|(_, e)| e)
        {
            return Ok((last.seq, last.entry_hash));
        }
        if let Some(cp) = s.checkpoints.get(&(opus_id, octave_id)) {
            return Ok((cp.end_seq, cp.end_hash));
        }
        Ok((0, [0u8; 32]))
    }

    fn list_entries(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<SignedAuditEntry>, ScoreError> {
        let s = self
            .state
            .read()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        Ok(s.entries
            .iter()
            .filter(|((op, oc, _), _)| *op == opus_id && *oc == octave_id)
            .map(|(_, e)| e.clone())
            .collect())
    }

    fn delete_entries_up_to(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        up_to_seq: u64,
    ) -> Result<usize, ScoreError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        let before = s.entries.len();
        s.entries
            .retain(|(op, oc, seq), _| !(*op == opus_id && *oc == octave_id && *seq <= up_to_seq));
        Ok(before - s.entries.len())
    }

    fn save_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<(), ScoreError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        s.checkpoints.insert(
            (checkpoint.opus_id, checkpoint.octave_id),
            checkpoint.clone(),
        );
        Ok(())
    }

    fn latest_checkpoint(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Option<AuditCheckpoint>, ScoreError> {
        let s = self
            .state
            .read()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        Ok(s.checkpoints.get(&(opus_id, octave_id)).cloned())
    }

    fn save_pruned_summary(&self, summary: &PrunedRangeSummary) -> Result<(), ScoreError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        s.pruned
            .entry((summary.opus_id, summary.octave_id))
            .or_default()
            .push(summary.clone());
        Ok(())
    }

    fn list_pruned_summaries(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<PrunedRangeSummary>, ScoreError> {
        let s = self
            .state
            .read()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        Ok(s.pruned
            .get(&(opus_id, octave_id))
            .cloned()
            .unwrap_or_default())
    }

    fn commit_checkpoint(&self, checkpoint: &AuditCheckpoint) -> Result<usize, ScoreError> {
        let mut s = self
            .state
            .write()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        let (opus_id, octave_id, end_seq) =
            (checkpoint.opus_id, checkpoint.octave_id, checkpoint.end_seq);
        s.checkpoints
            .insert((opus_id, octave_id), checkpoint.clone());
        let before = s.entries.len();
        s.entries
            .retain(|(op, oc, seq), _| !(*op == opus_id && *oc == octave_id && *seq <= end_seq));
        Ok(before - s.entries.len())
    }

    fn list_entries_range(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        from_seq: u64,
        to_seq: u64,
        descending: bool,
        limit: usize,
    ) -> Result<Vec<SignedAuditEntry>, ScoreError> {
        if from_seq > to_seq {
            return Ok(Vec::new());
        }
        let s = self
            .state
            .read()
            .map_err(|_| ScoreError::Storage("audit memory lock poisoned".to_owned()))?;
        let range = s
            .entries
            .range((opus_id, octave_id, from_seq)..=(opus_id, octave_id, to_seq))
            .map(|(_, e)| e.clone());
        Ok(if descending {
            range.rev().take(limit).collect()
        } else {
            range.take(limit).collect()
        })
    }
}

/// Thread-safe in-memory [`ColdBundleStore`] holding compacted archival [`AuditBundle`]s.
#[derive(Default)]
pub struct MemoryColdBundleStore {
    bundles: RwLock<BTreeMap<[u8; 32], AuditBundle>>,
}

impl MemoryColdBundleStore {
    /// Creates an empty in-memory cold bundle store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl ColdBundleStore for MemoryColdBundleStore {
    fn put_bundle(&self, bundle: &AuditBundle) -> Result<(), ScoreError> {
        let mut map = self
            .bundles
            .write()
            .map_err(|_| ScoreError::Storage("cold bundle lock poisoned".to_owned()))?;
        map.insert(bundle.bundle_hash, bundle.clone());
        Ok(())
    }

    fn list_bundles(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<AuditBundle>, ScoreError> {
        let map = self
            .bundles
            .read()
            .map_err(|_| ScoreError::Storage("cold bundle lock poisoned".to_owned()))?;
        let mut out: Vec<AuditBundle> = map
            .values()
            .filter(|b| b.opus_id == opus_id && b.octave_id == octave_id)
            .cloned()
            .collect();
        out.sort_by_key(|b| b.from_seq);
        Ok(out)
    }

    fn delete_bundle(&self, bundle_hash: [u8; 32]) -> Result<bool, ScoreError> {
        let mut map = self
            .bundles
            .write()
            .map_err(|_| ScoreError::Storage("cold bundle lock poisoned".to_owned()))?;
        Ok(map.remove(&bundle_hash).is_some())
    }
}

/// Disk-backed [`ColdBundleStore`] writing immutable canonical `.scbd` archive files atomically
/// with owner-only OS permissions into a dedicated local directory.
#[cfg(not(target_arch = "wasm32"))]
pub struct FileColdBundleStore {
    dir: std::path::PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl FileColdBundleStore {
    /// Opens or creates a cold-bundle archive directory at `dir`.
    pub fn open_dir(dir: impl AsRef<std::path::Path>) -> Result<Self, ScoreError> {
        let path = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&path)
            .map_err(|e| ScoreError::Storage(format!("create cold bundle dir failed: {e}")))?;
        Ok(Self { dir: path })
    }

    /// Returns the root archive directory path.
    pub fn directory(&self) -> &std::path::Path {
        &self.dir
    }

    fn bundle_path(&self, bundle_hash: &[u8; 32]) -> std::path::PathBuf {
        let mut hex = String::with_capacity(64);
        for b in bundle_hash {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        self.dir.join(format!("bundle_{hex}.scbd"))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl FileColdBundleStore {
    fn scan_bundles(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        skip_undecodable: bool,
    ) -> Result<(Vec<AuditBundle>, usize), ScoreError> {
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|e| ScoreError::Storage(format!("read cold bundle dir failed: {e}")))?;
        let mut out = Vec::new();
        let mut skipped = 0usize;
        for entry in entries {
            let entry = entry
                .map_err(|e| ScoreError::Storage(format!("iterate cold bundle dir failed: {e}")))?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("scbd") {
                continue;
            }
            let bytes = std::fs::read(&path)
                .map_err(|e| ScoreError::Storage(format!("read cold bundle file failed: {e}")))?;
            let bundle = match AuditBundle::from_canonical_bytes(&bytes) {
                Ok(bundle) => bundle,
                Err(_) if skip_undecodable => {
                    skipped += 1;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if bundle.opus_id == opus_id && bundle.octave_id == octave_id {
                out.push(bundle);
            }
        }
        out.sort_by_key(|b| b.from_seq);
        Ok((out, skipped))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl ColdBundleStore for FileColdBundleStore {
    fn put_bundle(&self, bundle: &AuditBundle) -> Result<(), ScoreError> {
        let bytes = bundle.to_canonical_bytes()?;
        let final_path = self.bundle_path(&bundle.bundle_hash);
        cantus_tonic::os_security::write_owner_only_file(&final_path, &bytes)
            .map_err(|e| ScoreError::Storage(format!("write cold bundle file failed: {e}")))?;
        Ok(())
    }

    fn list_bundles(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<AuditBundle>, ScoreError> {
        Ok(self.scan_bundles(opus_id, octave_id, false)?.0)
    }

    fn list_readable_bundles(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<(Vec<AuditBundle>, usize), ScoreError> {
        self.scan_bundles(opus_id, octave_id, true)
    }

    fn delete_bundle(&self, bundle_hash: [u8; 32]) -> Result<bool, ScoreError> {
        let path = self.bundle_path(&bundle_hash);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(ScoreError::Storage(format!(
                "delete cold bundle file failed: {e}"
            ))),
        }
    }
}

/// Formatted console/line sink that automatically redacts encrypted payloads and
/// prints decoded action names when operating in explicit plaintext opt-in mode.
pub struct ConsoleAuditSink {
    sink_fn: Box<dyn Fn(&str) + Send + Sync>,
}

impl ConsoleAuditSink {
    /// Creates a sink printing formatted audit lines to standard output.
    pub fn stdout() -> Self {
        Self {
            sink_fn: Box::new(|line| println!("{line}")),
        }
    }

    /// Creates a sink delivering formatted audit lines to a custom callback (e.g., file or test buffer).
    pub fn with_writer<F>(writer: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        Self {
            sink_fn: Box::new(writer),
        }
    }
}

impl AuditSink for ConsoleAuditSink {
    fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), ScoreError> {
        let detail = match entry.payload_mode {
            AuditPayloadMode::EncryptedFermata => {
                format!("<encrypted fermata {} bytes>", entry.payload_bytes.len())
            }
            AuditPayloadMode::PlaintextOptIn => entry
                .open_event(None)
                .map_or_else(|_| "<invalid plaintext>".to_owned(), |ev| ev.action),
        };
        let line = format!(
            "[SCORE seq={} ts={} sev={:?} signer={}] {}",
            entry.seq, entry.timestamp_ms, entry.severity, entry.signer_key_id, detail
        );
        (self.sink_fn)(&line);
        Ok(())
    }
}

/// Optional SQLite-backed [`HotAuditStore`] sharing the exact `_cantus_migrations` table and
/// `SharedSqliteConnection` handle pattern as `cantus-clef` and `cantus-cadence`.
#[cfg(feature = "sqlite")]
pub mod sqlite {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use cantus_fermata::{KeyId, blake3_hash};
    use cantus_tonic::migration::migration_history_table_sql;
    use cantus_tonic::{MigrationBuilder, MigrationSpec, SqlDialect};
    use rusqlite::{Connection, OptionalExtension, params};

    use super::{
        AuditCheckpoint, AuditSink, HotAuditStore, OctaveId, OpusId, PrunedRangeSummary,
        ScoreError, SignedAuditEntry,
    };

    /// Shared SQLite connection handle compatible with `cantus-clef` and `cantus-cadence`.
    pub type SharedSqliteConnection = Arc<Mutex<Connection>>;

    const MIGRATION_COMPONENT: &str = "cantus-score";

    fn migration_v1_up(m: &mut MigrationBuilder) {
        m.create_table("score_audit_entries", |t| {
            t.blob("opus_id").not_null();
            t.blob("octave_id").not_null();
            t.int64("seq").not_null();
            t.int64("timestamp_ms").not_null();
            t.blob("entry_blob").not_null();
            t.primary_key(&["opus_id", "octave_id", "seq"]);
        });
        m.create_table("score_audit_checkpoints", |t| {
            t.blob("opus_id").not_null();
            t.blob("octave_id").not_null();
            t.int64("end_seq").not_null();
            t.blob("end_hash").not_null();
            t.int64("created_at_ms").not_null();
            t.blob("bundle_hash");
            t.blob("signer_key_id").not_null();
            t.blob("signature").not_null();
            t.primary_key(&["opus_id", "octave_id"]);
        });
        m.create_table("score_pruned_ranges", |t| {
            t.blob("opus_id").not_null();
            t.blob("octave_id").not_null();
            t.int64("from_seq").not_null();
            t.int64("to_seq").not_null();
            t.blob("prev_hash").not_null();
            t.blob("end_hash").not_null();
            t.int64("entry_count").not_null();
            t.blob("bundle_hash").not_null();
            t.int64("pruned_at_ms").not_null();
            t.blob("signer_key_id").not_null();
            t.blob("signature").not_null();
            t.primary_key(&["opus_id", "octave_id", "from_seq"]);
        });
    }

    fn migration_v1_down(m: &mut MigrationBuilder) {
        m.drop_table("score_pruned_ranges");
        m.drop_table("score_audit_checkpoints");
        m.drop_table("score_audit_entries");
    }

    /// Pure-Rust migration list for `cantus-score`.
    pub const MIGRATIONS: &[MigrationSpec] = &[MigrationSpec {
        version: 1,
        name: "initial_score_audit_schema",
        up: migration_v1_up,
        down: Some(migration_v1_down),
    }];

    fn enable_secure_delete(conn: &Connection) -> Result<(), ScoreError> {
        let mode: i64 = conn
            .query_row("PRAGMA secure_delete = ON;", [], |row| row.get(0))
            .map_err(|e| ScoreError::Storage(format!("enabling secure_delete failed: {e}")))?;
        if mode == 1 {
            Ok(())
        } else {
            Err(ScoreError::Storage(format!(
                "secure_delete not enabled (sqlite reported mode {mode})"
            )))
        }
    }

    fn run_migrations(conn: &mut Connection) -> Result<(), ScoreError> {
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(map_err)?;
        enable_secure_delete(conn)?;
        conn.execute_batch(migration_history_table_sql(SqlDialect::Sqlite))
            .map_err(map_err)?;

        for spec in MIGRATIONS {
            let sql = spec.render_up(SqlDialect::Sqlite)?;
            let checksum = blake3_hash(sql.as_bytes());
            let version = i64::from(spec.version);
            let existing: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT checksum FROM _cantus_migrations WHERE component = ?1 AND version = ?2",
                    params![MIGRATION_COMPONENT, version],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_err)?;
            if let Some(applied_checksum) = existing {
                if applied_checksum.as_slice() != checksum.as_slice() {
                    return Err(ScoreError::Storage(format!(
                        "checksum mismatch for {MIGRATION_COMPONENT} migration {} ({})",
                        spec.version, spec.name
                    )));
                }
                continue;
            }
            let tx = conn.transaction().map_err(map_err)?;
            tx.execute_batch(&sql).map_err(map_err)?;
            tx.execute(
                "INSERT INTO _cantus_migrations (component, version, name, checksum)
                 VALUES (?1, ?2, ?3, ?4)",
                params![MIGRATION_COMPONENT, version, spec.name, checksum.as_slice()],
            )
            .map_err(map_err)?;
            tx.commit().map_err(map_err)?;
        }
        Ok(())
    }

    #[allow(clippy::needless_pass_by_value)]
    fn map_err(err: rusqlite::Error) -> ScoreError {
        ScoreError::Storage(err.to_string())
    }

    fn to_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ScoreError> {
        bytes
            .try_into()
            .map_err(|_| ScoreError::Storage(format!("expected {N} bytes, got {}", bytes.len())))
    }

    fn upsert_checkpoint(conn: &Connection, cp: &AuditCheckpoint) -> Result<(), ScoreError> {
        let bh_ref = cp.bundle_hash.as_ref().map(<[u8; 32]>::as_slice);
        conn.execute(
            "INSERT INTO score_audit_checkpoints (
                opus_id, octave_id, end_seq, end_hash, created_at_ms, bundle_hash, signer_key_id, signature
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(opus_id, octave_id) DO UPDATE SET
                end_seq = excluded.end_seq,
                end_hash = excluded.end_hash,
                created_at_ms = excluded.created_at_ms,
                bundle_hash = excluded.bundle_hash,
                signer_key_id = excluded.signer_key_id,
                signature = excluded.signature",
            params![
                cp.opus_id.as_bytes().as_slice(),
                cp.octave_id.as_bytes().as_slice(),
                cp.end_seq.cast_signed(),
                cp.end_hash.as_slice(),
                cp.created_at_ms.cast_signed(),
                bh_ref,
                cp.signer_key_id.as_bytes().as_slice(),
                cp.signature.as_slice(),
            ],
        )
        .map_err(map_err)?;
        Ok(())
    }

    /// SQLite-backed [`HotAuditStore`] & [`AuditSink`].
    pub struct SqliteAuditSink {
        conn: SharedSqliteConnection,
    }

    impl SqliteAuditSink {
        /// Opens or creates a persistent SQLite audit database at `path`.
        pub fn open_file(path: impl AsRef<Path>) -> Result<Self, ScoreError> {
            cantus_tonic::os_security::ensure_owner_only_file(path.as_ref()).map_err(|e| {
                ScoreError::Storage(format!("creating owner-only audit file failed: {e}"))
            })?;
            let mut conn = Connection::open(path).map_err(map_err)?;
            run_migrations(&mut conn)?;
            Ok(Self {
                conn: Arc::new(Mutex::new(conn)),
            })
        }

        /// Opens an isolated in-memory SQLite audit database.
        pub fn open_in_memory() -> Result<Self, ScoreError> {
            let mut conn = Connection::open_in_memory().map_err(map_err)?;
            run_migrations(&mut conn)?;
            Ok(Self {
                conn: Arc::new(Mutex::new(conn)),
            })
        }

        /// Attaches `SqliteAuditSink` to an existing shared SQLite connection (`from_shared`).
        pub fn from_shared(conn: SharedSqliteConnection) -> Result<Self, ScoreError> {
            {
                let mut guard = conn
                    .lock()
                    .map_err(|_| ScoreError::Storage("sqlite lock poisoned".to_owned()))?;
                run_migrations(&mut guard)?;
            }
            Ok(Self { conn })
        }

        /// Returns a cloned handle to the underlying [`SharedSqliteConnection`].
        pub fn shared_connection(&self) -> SharedSqliteConnection {
            Arc::clone(&self.conn)
        }

        fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ScoreError> {
            self.conn
                .lock()
                .map_err(|_| ScoreError::Storage("sqlite lock poisoned".to_owned()))
        }
    }

    impl AuditSink for SqliteAuditSink {
        fn acknowledges_delivery(&self) -> bool {
            true
        }

        fn write_entry(&self, entry: &SignedAuditEntry) -> Result<(), ScoreError> {
            let blob = entry.to_canonical_bytes()?;
            let conn = self.lock()?;
            conn.execute(
                "INSERT INTO score_audit_entries (opus_id, octave_id, seq, timestamp_ms, entry_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    entry.opus_id.as_bytes().as_slice(),
                    entry.octave_id.as_bytes().as_slice(),
                    entry.seq.cast_signed(),
                    entry.timestamp_ms.cast_signed(),
                    blob.as_slice(),
                ],
            )
            .map_err(map_err)?;
            Ok(())
        }
    }

    impl HotAuditStore for SqliteAuditSink {
        fn latest_tip(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
        ) -> Result<(u64, [u8; 32]), ScoreError> {
            let conn = self.lock()?;
            let last_blob: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT entry_blob FROM score_audit_entries
                     WHERE opus_id = ?1 AND octave_id = ?2
                     ORDER BY seq DESC LIMIT 1",
                    params![
                        opus_id.as_bytes().as_slice(),
                        octave_id.as_bytes().as_slice()
                    ],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_err)?;
            drop(conn);
            if let Some(blob) = last_blob {
                let entry = SignedAuditEntry::from_canonical_bytes(&blob)?;
                return Ok((entry.seq, entry.entry_hash));
            }
            if let Some(cp) = self.latest_checkpoint(opus_id, octave_id)? {
                return Ok((cp.end_seq, cp.end_hash));
            }
            Ok((0, [0u8; 32]))
        }

        fn list_entries(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
        ) -> Result<Vec<SignedAuditEntry>, ScoreError> {
            let conn = self.lock()?;
            let mut stmt = conn
                .prepare(
                    "SELECT entry_blob FROM score_audit_entries
                     WHERE opus_id = ?1 AND octave_id = ?2
                     ORDER BY seq ASC",
                )
                .map_err(map_err)?;
            let mut rows = stmt
                .query(params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice()
                ])
                .map_err(map_err)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().map_err(map_err)? {
                let blob: Vec<u8> = row.get(0).map_err(map_err)?;
                out.push(SignedAuditEntry::from_canonical_bytes(&blob)?);
            }
            Ok(out)
        }

        fn delete_entries_up_to(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
            up_to_seq: u64,
        ) -> Result<usize, ScoreError> {
            let conn = self.lock()?;
            conn.execute(
                "DELETE FROM score_audit_entries
                 WHERE opus_id = ?1 AND octave_id = ?2 AND seq <= ?3",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    up_to_seq.cast_signed(),
                ],
            )
            .map_err(map_err)
        }

        fn save_checkpoint(&self, cp: &AuditCheckpoint) -> Result<(), ScoreError> {
            let conn = self.lock()?;
            upsert_checkpoint(&conn, cp)
        }

        fn latest_checkpoint(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
        ) -> Result<Option<AuditCheckpoint>, ScoreError> {
            let conn = self.lock()?;
            let row = conn
                .query_row(
                    "SELECT end_seq, end_hash, created_at_ms, bundle_hash, signer_key_id, signature
                     FROM score_audit_checkpoints WHERE opus_id = ?1 AND octave_id = ?2",
                    params![
                        opus_id.as_bytes().as_slice(),
                        octave_id.as_bytes().as_slice()
                    ],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<Vec<u8>>>(3)?,
                            r.get::<_, Vec<u8>>(4)?,
                            r.get::<_, Vec<u8>>(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_err)?;

            let Some((end_seq, end_hash, created_at_ms, bh_opt, signer_kid, sig)) = row else {
                return Ok(None);
            };
            let bundle_hash = bh_opt.map(|b| to_arr::<32>(&b)).transpose()?;
            Ok(Some(AuditCheckpoint {
                opus_id,
                octave_id,
                end_seq: end_seq.cast_unsigned(),
                end_hash: to_arr::<32>(&end_hash)?,
                created_at_ms: created_at_ms.cast_unsigned(),
                bundle_hash,
                signer_key_id: KeyId::from_bytes(to_arr::<16>(&signer_kid)?),
                signature: to_arr::<64>(&sig)?,
            }))
        }

        fn save_pruned_summary(&self, s: &PrunedRangeSummary) -> Result<(), ScoreError> {
            let conn = self.lock()?;
            conn.execute(
                "INSERT OR REPLACE INTO score_pruned_ranges (
                    opus_id, octave_id, from_seq, to_seq, prev_hash, end_hash, entry_count,
                    bundle_hash, pruned_at_ms, signer_key_id, signature
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    s.opus_id.as_bytes().as_slice(),
                    s.octave_id.as_bytes().as_slice(),
                    s.from_seq.cast_signed(),
                    s.to_seq.cast_signed(),
                    s.prev_hash.as_slice(),
                    s.end_hash.as_slice(),
                    s.entry_count.cast_signed(),
                    s.bundle_hash.as_slice(),
                    s.pruned_at_ms.cast_signed(),
                    s.signer_key_id.as_bytes().as_slice(),
                    s.signature.as_slice(),
                ],
            )
            .map_err(map_err)?;
            Ok(())
        }

        fn list_pruned_summaries(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
        ) -> Result<Vec<PrunedRangeSummary>, ScoreError> {
            let conn = self.lock()?;
            let mut stmt = conn
                .prepare(
                    "SELECT from_seq, to_seq, prev_hash, end_hash, entry_count, bundle_hash,
                            pruned_at_ms, signer_key_id, signature
                     FROM score_pruned_ranges
                     WHERE opus_id = ?1 AND octave_id = ?2
                     ORDER BY from_seq ASC",
                )
                .map_err(map_err)?;
            let mut rows = stmt
                .query(params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice()
                ])
                .map_err(map_err)?;
            let mut out = Vec::new();
            while let Some(r) = rows.next().map_err(map_err)? {
                out.push(PrunedRangeSummary {
                    opus_id,
                    octave_id,
                    from_seq: r.get::<_, i64>(0).map_err(map_err)?.cast_unsigned(),
                    to_seq: r.get::<_, i64>(1).map_err(map_err)?.cast_unsigned(),
                    prev_hash: to_arr::<32>(&r.get::<_, Vec<u8>>(2).map_err(map_err)?)?,
                    end_hash: to_arr::<32>(&r.get::<_, Vec<u8>>(3).map_err(map_err)?)?,
                    entry_count: r.get::<_, i64>(4).map_err(map_err)?.cast_unsigned(),
                    bundle_hash: to_arr::<32>(&r.get::<_, Vec<u8>>(5).map_err(map_err)?)?,
                    pruned_at_ms: r.get::<_, i64>(6).map_err(map_err)?.cast_unsigned(),
                    signer_key_id: KeyId::from_bytes(to_arr::<16>(
                        &r.get::<_, Vec<u8>>(7).map_err(map_err)?,
                    )?),
                    signature: to_arr::<64>(&r.get::<_, Vec<u8>>(8).map_err(map_err)?)?,
                });
            }
            Ok(out)
        }

        fn commit_checkpoint(&self, cp: &AuditCheckpoint) -> Result<usize, ScoreError> {
            let mut conn = self.lock()?;
            let tx = conn.transaction().map_err(map_err)?;
            upsert_checkpoint(&tx, cp)?;
            let deleted = tx
                .execute(
                    "DELETE FROM score_audit_entries
                     WHERE opus_id = ?1 AND octave_id = ?2 AND seq <= ?3",
                    params![
                        cp.opus_id.as_bytes().as_slice(),
                        cp.octave_id.as_bytes().as_slice(),
                        cp.end_seq.cast_signed(),
                    ],
                )
                .map_err(map_err)?;
            tx.commit().map_err(map_err)?;
            Ok(deleted)
        }

        fn list_entries_range(
            &self,
            opus_id: OpusId,
            octave_id: OctaveId,
            from_seq: u64,
            to_seq: u64,
            descending: bool,
            limit: usize,
        ) -> Result<Vec<SignedAuditEntry>, ScoreError> {
            let conn = self.lock()?;
            let mut stmt = conn
                .prepare(if descending {
                    "SELECT entry_blob FROM score_audit_entries
                     WHERE opus_id = ?1 AND octave_id = ?2 AND seq >= ?3 AND seq <= ?4
                     ORDER BY seq DESC LIMIT ?5"
                } else {
                    "SELECT entry_blob FROM score_audit_entries
                     WHERE opus_id = ?1 AND octave_id = ?2 AND seq >= ?3 AND seq <= ?4
                     ORDER BY seq ASC LIMIT ?5"
                })
                .map_err(map_err)?;
            let mut rows = stmt
                .query(params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    i64::try_from(from_seq).unwrap_or(i64::MAX),
                    i64::try_from(to_seq).unwrap_or(i64::MAX),
                    i64::try_from(limit).unwrap_or(i64::MAX),
                ])
                .map_err(map_err)?;
            let mut out = Vec::new();
            while let Some(row) = rows.next().map_err(map_err)? {
                let blob: Vec<u8> = row.get(0).map_err(map_err)?;
                out.push(SignedAuditEntry::from_canonical_bytes(&blob)?);
            }
            Ok(out)
        }
    }
}
