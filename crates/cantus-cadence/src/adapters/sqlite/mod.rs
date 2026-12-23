//! Verified SQLite implementation of [`CadenceStore`] supporting shared SQLite connections
//! (`from_shared`) alongside `SqliteClefStore` and application tables.

pub mod migrations;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cantus_tonic::hlc::HLC_ENCODED_LEN;
use cantus_tonic::{DeviceId, Hlc, MigrationReport, OctaveId, OpusId, RecordFilter, RecordId};
use rusqlite::{Connection, OptionalExtension, params};

use crate::adapters::migrations::{MIGRATION_COMPONENT, MIGRATIONS};
use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::{EncryptedOpEnvelope, OpId};
use crate::error::CadenceError;
use crate::ports::store::{
    CadenceStore, MAX_PERSISTED_QUARANTINE, MAX_UNAUTHENTICATED_QUARANTINE, PendingRecordPurge,
    QuarantinedOpEnvelope, StoredRecordRow,
};

/// Shared handle to a SQLite [`Connection`] compatible with `SqliteClefStore::shared_connection()`.
pub type SharedSqliteConnection = Arc<Mutex<Connection>>;

/// SQLite-backed implementation of [`CadenceStore`].
pub struct SqliteCadenceStore {
    conn: SharedSqliteConnection,
    /// Shredded ciphertext may still be in the database files. Starts true, in case an earlier run
    /// ended before it was cleared.
    checkpoint_due: AtomicBool,
}

impl SqliteCadenceStore {
    /// Opens or creates a persistent SQLite database at `path` and applies `cantus-cadence` migrations.
    ///
    /// A database file that does not exist yet is created with owner-only permissions.
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, CadenceError> {
        let path = path.as_ref();
        // An empty file is a valid new SQLite database. Creating it here keeps this file private
        // whatever the process umask or directory ACL.
        cantus_tonic::os_security::ensure_owner_only_file(path).map_err(|e| {
            CadenceError::Storage(format!("creating owner-only database file failed: {e}"))
        })?;
        let mut conn = Connection::open(path).map_err(|e| CadenceError::Storage(e.to_string()))?;
        enable_secure_delete(&conn)?;
        migrations::run_migrations(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            checkpoint_due: AtomicBool::new(true),
        })
    }

    /// Opens an isolated in-memory SQLite database and applies `cantus-cadence` migrations.
    pub fn open_in_memory() -> Result<Self, CadenceError> {
        let mut conn =
            Connection::open_in_memory().map_err(|e| CadenceError::Storage(e.to_string()))?;
        enable_secure_delete(&conn)?;
        migrations::run_migrations(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            checkpoint_due: AtomicBool::new(true),
        })
    }

    /// Attaches `SqliteCadenceStore` to an existing shared SQLite connection (such as one created
    /// by `SqliteClefStore`) and applies `cantus-cadence` migrations into `_cantus_migrations`.
    pub fn from_shared(conn: SharedSqliteConnection) -> Result<Self, CadenceError> {
        {
            let mut guard = conn
                .lock()
                .map_err(|_| CadenceError::Storage("sqlite mutex poisoned".to_owned()))?;
            enable_secure_delete(&guard)?;
            migrations::run_migrations(&mut guard)?;
        }
        Ok(Self {
            conn,
            checkpoint_due: AtomicBool::new(true),
        })
    }

    /// Returns a cloned handle to the underlying shared SQLite connection.
    pub fn shared_connection(&self) -> SharedSqliteConnection {
        Arc::clone(&self.conn)
    }

    /// Inspects `cantus-cadence`'s migration status strictly read-only.
    pub fn inspect_migrations(&self) -> Result<Vec<MigrationReport>, CadenceError> {
        let conn = self.lock_conn()?;
        migrations::inspect_component_migrations(&conn, MIGRATION_COMPONENT, MIGRATIONS)
    }

    /// Rolls back the latest `cantus-cadence` migration cleanly via its `down()` spec.
    pub fn rollback_last_migration(&self) -> Result<Option<u32>, CadenceError> {
        let mut conn = self.lock_conn()?;
        migrations::rollback_last_component_migration(&mut conn, MIGRATION_COMPONENT, MIGRATIONS)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CadenceError> {
        self.conn
            .lock()
            .map_err(|_| CadenceError::Storage("sqlite mutex poisoned".to_owned()))
    }
}

/// Enables `secure_delete` (freed pages are zero-overwritten so shredded ciphertext never lingers
/// in the database file) and fails closed when SQLite rejects or silently ignores the pragma.
fn enable_secure_delete(conn: &Connection) -> Result<(), CadenceError> {
    let mode: i64 = conn
        .query_row("PRAGMA secure_delete = ON;", [], |row| row.get(0))
        .map_err(|e| CadenceError::Storage(format!("enabling secure_delete failed: {e}")))?;
    if mode == 1 {
        Ok(())
    } else {
        Err(CadenceError::Storage(format!(
            "secure_delete not enabled (sqlite reported mode {mode})"
        )))
    }
}

#[allow(clippy::needless_pass_by_value)]
fn map_sql_err(err: rusqlite::Error) -> CadenceError {
    CadenceError::Storage(err.to_string())
}

fn to_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CadenceError> {
    bytes
        .try_into()
        .map_err(|_| CadenceError::Storage(format!("expected {N} bytes, got {}", bytes.len())))
}

fn decode_op_row(row: &rusqlite::Row<'_>) -> Result<EncryptedOpEnvelope, CadenceError> {
    let op_id_b: Vec<u8> = row.get(0).map_err(map_sql_err)?;
    let opus_b: Vec<u8> = row.get(1).map_err(map_sql_err)?;
    let octave_b: Vec<u8> = row.get(2).map_err(map_sql_err)?;
    let rec_b: Vec<u8> = row.get(3).map_err(map_sql_err)?;
    let dev_b: Vec<u8> = row.get(4).map_err(map_sql_err)?;
    let hlc_b: Vec<u8> = row.get(5).map_err(map_sql_err)?;
    let fermata_envelope: Vec<u8> = row.get(6).map_err(map_sql_err)?;
    let server_seq: Option<i64> = row.get(7).map_err(map_sql_err)?;
    let is_shred: i64 = row.get(8).map_err(map_sql_err)?;

    Ok(EncryptedOpEnvelope {
        op_id: OpId::from_bytes(to_arr::<16>(&op_id_b)?),
        opus_id: OpusId::from_bytes(to_arr::<16>(&opus_b)?),
        octave_id: OctaveId::from_bytes(to_arr::<16>(&octave_b)?),
        record_id: RecordId::from_bytes(to_arr::<16>(&rec_b)?),
        device_id: DeviceId::from_bytes(to_arr::<16>(&dev_b)?),
        hlc: Hlc::from_bytes(&to_arr::<HLC_ENCODED_LEN>(&hlc_b)?),
        fermata_envelope,
        server_seq: server_seq.map(i64::cast_unsigned),
        is_shred: is_shred != 0,
    })
}

fn decode_record_row(row: &rusqlite::Row<'_>) -> Result<StoredRecordRow, CadenceError> {
    let rec_b: Vec<u8> = row.get(0).map_err(map_sql_err)?;
    let opus_b: Vec<u8> = row.get(1).map_err(map_sql_err)?;
    let octave_b: Vec<u8> = row.get(2).map_err(map_sql_err)?;
    let collection: String = row.get(3).map_err(map_sql_err)?;
    let trashed_opt: Option<Vec<u8>> = row.get(4).map_err(map_sql_err)?;
    let shredded: i64 = row.get(5).map_err(map_sql_err)?;
    let updated_b: Vec<u8> = row.get(6).map_err(map_sql_err)?;
    let fermata_snapshot: Vec<u8> = row.get(7).map_err(map_sql_err)?;

    let trashed_at_hlc = match trashed_opt {
        Some(b) => Some(to_arr::<HLC_ENCODED_LEN>(&b)?),
        None => None,
    };

    Ok(StoredRecordRow {
        record_id: RecordId::from_bytes(to_arr::<16>(&rec_b)?),
        opus_id: OpusId::from_bytes(to_arr::<16>(&opus_b)?),
        octave_id: OctaveId::from_bytes(to_arr::<16>(&octave_b)?),
        collection,
        trashed_at_hlc,
        shredded: shredded != 0,
        updated_at_hlc: to_arr::<HLC_ENCODED_LEN>(&updated_b)?,
        fermata_snapshot,
    })
}

fn exec_save_op(conn: &Connection, op: &EncryptedOpEnvelope) -> Result<bool, CadenceError> {
    let hlc_bytes = op.hlc.to_bytes();
    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO cadence_ops (
                op_id, opus_id, octave_id, record_id, device_id, hlc_bytes, fermata_envelope, server_seq, is_shred
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                op.op_id.as_bytes().as_slice(),
                op.opus_id.as_bytes().as_slice(),
                op.octave_id.as_bytes().as_slice(),
                op.record_id.as_bytes().as_slice(),
                op.device_id.as_bytes().as_slice(),
                hlc_bytes.as_slice(),
                op.fermata_envelope.as_slice(),
                op.server_seq.map(u64::cast_signed),
                i64::from(op.is_shred),
            ],
        )
        .map_err(map_sql_err)?;
    Ok(inserted > 0)
}

fn exec_save_snapshot(conn: &Connection, row: &StoredRecordRow) -> Result<(), CadenceError> {
    let trashed_ref = row.trashed_at_hlc.as_ref().map(<[u8; 28]>::as_slice);
    conn.execute(
        "INSERT INTO cadence_records (
            record_id, opus_id, octave_id, collection, trashed_at_hlc, shredded, updated_at_hlc, fermata_snapshot
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(record_id) DO UPDATE SET
            collection = excluded.collection,
            trashed_at_hlc = excluded.trashed_at_hlc,
            shredded = excluded.shredded,
            updated_at_hlc = excluded.updated_at_hlc,
            fermata_snapshot = excluded.fermata_snapshot",
        params![
            row.record_id.as_bytes().as_slice(),
            row.opus_id.as_bytes().as_slice(),
            row.octave_id.as_bytes().as_slice(),
            row.collection.as_str(),
            trashed_ref,
            i64::from(row.shredded),
            row.updated_at_hlc.as_slice(),
            row.fermata_snapshot.as_slice(),
        ],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

impl CadenceStore for SqliteCadenceStore {
    fn save_op(&self, op: &EncryptedOpEnvelope) -> Result<bool, CadenceError> {
        let conn = self.lock_conn()?;
        exec_save_op(&conn, op)
    }

    fn has_op(&self, _record_id: RecordId, op_id: OpId) -> Result<bool, CadenceError> {
        let conn = self.lock_conn()?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM cadence_ops WHERE op_id = ?1 LIMIT 1",
                params![op_id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sql_err)?;
        Ok(found.is_some())
    }

    fn list_unsynced_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT op_id, opus_id, octave_id, record_id, device_id, hlc_bytes, fermata_envelope, server_seq, is_shred
                 FROM cadence_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND server_seq IS NULL
                 ORDER BY hlc_bytes ASC",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![
                opus_id.as_bytes().as_slice(),
                octave_id.as_bytes().as_slice()
            ])
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_sql_err)? {
            out.push(decode_op_row(row)?);
        }
        Ok(out)
    }

    fn mark_op_synced(&self, op_id: OpId, server_seq: u64) -> Result<(), CadenceError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE cadence_ops SET server_seq = ?2 WHERE op_id = ?1",
            params![op_id.as_bytes().as_slice(), server_seq.cast_signed()],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    fn list_record_ops(
        &self,
        record_id: RecordId,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT op_id, opus_id, octave_id, record_id, device_id, hlc_bytes, fermata_envelope, server_seq, is_shred
                 FROM cadence_ops
                 WHERE record_id = ?1
                 ORDER BY hlc_bytes ASC",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![record_id.as_bytes().as_slice()])
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_sql_err)? {
            out.push(decode_op_row(row)?);
        }
        Ok(out)
    }

    fn purge_record_ops(&self, record_id: RecordId) -> Result<(), CadenceError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM cadence_ops WHERE record_id = ?1",
            params![record_id.as_bytes().as_slice()],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    fn count_ops(&self, opus_id: OpusId, octave_id: OctaveId) -> Result<usize, CadenceError> {
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cadence_ops WHERE opus_id = ?1 AND octave_id = ?2",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice()
                ],
                |row| row.get(0),
            )
            .map_err(map_sql_err)?;
        usize::try_from(count).map_err(|_| CadenceError::Storage("negative count".to_owned()))
    }

    fn save_record_snapshot(&self, row: &StoredRecordRow) -> Result<(), CadenceError> {
        let conn = self.lock_conn()?;
        exec_save_snapshot(&conn, row)
    }

    fn get_record_snapshot(
        &self,
        record_id: RecordId,
    ) -> Result<Option<StoredRecordRow>, CadenceError> {
        let conn = self.lock_conn()?;
        snapshot(&conn, record_id)
    }

    fn list_record_snapshots(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        collection: Option<&str>,
        filter: RecordFilter,
    ) -> Result<Vec<StoredRecordRow>, CadenceError> {
        let conn = self.lock_conn()?;
        let filter_pred = filter.sql_predicate("trashed_at_hlc")?;

        let mut out = Vec::new();
        if let Some(col) = collection {
            let sql = format!(
                "SELECT record_id, opus_id, octave_id, collection, trashed_at_hlc, shredded, updated_at_hlc, fermata_snapshot
                 FROM cadence_records
                 WHERE opus_id = ?1 AND octave_id = ?2 AND collection = ?3 AND shredded = 0 AND {filter_pred}
                 ORDER BY updated_at_hlc DESC"
            );
            let mut stmt = conn.prepare(&sql).map_err(map_sql_err)?;
            let mut rows = stmt
                .query(params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    col
                ])
                .map_err(map_sql_err)?;
            while let Some(row) = rows.next().map_err(map_sql_err)? {
                out.push(decode_record_row(row)?);
            }
        } else {
            let sql = format!(
                "SELECT record_id, opus_id, octave_id, collection, trashed_at_hlc, shredded, updated_at_hlc, fermata_snapshot
                 FROM cadence_records
                 WHERE opus_id = ?1 AND octave_id = ?2 AND shredded = 0 AND {filter_pred}
                 ORDER BY updated_at_hlc DESC"
            );
            let mut stmt = conn.prepare(&sql).map_err(map_sql_err)?;
            let mut rows = stmt
                .query(params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice()
                ])
                .map_err(map_sql_err)?;
            while let Some(row) = rows.next().map_err(map_sql_err)? {
                out.push(decode_record_row(row)?);
            }
        }
        Ok(out)
    }

    fn list_all_record_snapshots(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<StoredRecordRow>, CadenceError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT record_id, opus_id, octave_id, collection, trashed_at_hlc, shredded, updated_at_hlc, fermata_snapshot
                 FROM cadence_records
                 WHERE opus_id = ?1 AND octave_id = ?2
                 ORDER BY record_id ASC",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![
                opus_id.as_bytes().as_slice(),
                octave_id.as_bytes().as_slice()
            ])
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_sql_err)? {
            out.push(decode_record_row(row)?);
        }
        Ok(out)
    }

    fn list_all_blobs(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<EncryptedBlobChunk>, CadenceError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT chunk_hash, opus_id, octave_id, fermata_envelope
                 FROM cadence_blobs
                 WHERE opus_id = ?1 AND octave_id = ?2
                 ORDER BY chunk_hash ASC",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![
                opus_id.as_bytes().as_slice(),
                octave_id.as_bytes().as_slice()
            ])
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_sql_err)? {
            let h: Vec<u8> = row.get(0).map_err(map_sql_err)?;
            let oid: Vec<u8> = row.get(1).map_err(map_sql_err)?;
            let oct: Vec<u8> = row.get(2).map_err(map_sql_err)?;
            let env: Vec<u8> = row.get(3).map_err(map_sql_err)?;
            out.push(EncryptedBlobChunk {
                chunk_hash: to_arr::<32>(&h)?,
                opus_id: OpusId::from_bytes(to_arr::<16>(&oid)?),
                octave_id: OctaveId::from_bytes(to_arr::<16>(&oct)?),
                fermata_envelope: env,
            });
        }
        Ok(out)
    }

    fn get_sync_cursor(&self, cursor_key: &str) -> Result<u64, CadenceError> {
        let conn = self.lock_conn()?;
        let seq: Option<i64> = conn
            .query_row(
                "SELECT last_server_seq FROM cadence_sync_cursors WHERE cursor_key = ?1",
                params![cursor_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sql_err)?;
        Ok(seq.map_or(0, i64::cast_unsigned))
    }

    fn set_sync_cursor(
        &self,
        cursor_key: &str,
        opus_id: OpusId,
        octave_id: OctaveId,
        last_server_seq: u64,
    ) -> Result<(), CadenceError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO cadence_sync_cursors (cursor_key, opus_id, octave_id, last_server_seq)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(cursor_key) DO UPDATE SET last_server_seq = excluded.last_server_seq",
            params![
                cursor_key,
                opus_id.as_bytes().as_slice(),
                octave_id.as_bytes().as_slice(),
                last_server_seq.cast_signed(),
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    fn save_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR IGNORE INTO cadence_blobs (chunk_hash, opus_id, octave_id, fermata_envelope)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                chunk.chunk_hash.as_slice(),
                chunk.opus_id.as_bytes().as_slice(),
                chunk.octave_id.as_bytes().as_slice(),
                chunk.fermata_envelope.as_slice(),
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    fn get_blob_chunk(
        &self,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        let conn = self.lock_conn()?;
        let row_opt = conn
            .query_row(
                "SELECT chunk_hash, opus_id, octave_id, fermata_envelope
                 FROM cadence_blobs WHERE chunk_hash = ?1",
                params![chunk_hash.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((h, oid, oct, env)) = row_opt else {
            return Ok(None);
        };
        Ok(Some(EncryptedBlobChunk {
            chunk_hash: to_arr::<32>(&h)?,
            opus_id: OpusId::from_bytes(to_arr::<16>(&oid)?),
            octave_id: OctaveId::from_bytes(to_arr::<16>(&oct)?),
            fermata_envelope: env,
        }))
    }

    fn commit_batch(
        &self,
        purges: &[RecordId],
        ops: &[EncryptedOpEnvelope],
        snapshots: &[StoredRecordRow],
        expected: &Revisions,
    ) -> Result<(), CadenceError> {
        let batch = Batch {
            purges,
            operations: ops,
            snapshots,
        };
        self.commit_with_intents(batch, expected, &[], 0)
    }

    fn save_quarantined_op(&self, item: &QuarantinedOpEnvelope) -> Result<bool, CadenceError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        if !item.evictable {
            // Junk that copied this op's ID never keeps the genuine op out.
            tx.execute(
                "DELETE FROM cadence_quarantined_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND op_id = ?3 AND evictable = 1
                   AND fermata_envelope <> ?4",
                params![
                    item.envelope.opus_id.as_bytes().as_slice(),
                    item.envelope.octave_id.as_bytes().as_slice(),
                    item.envelope.op_id.as_bytes().as_slice(),
                    item.envelope.fermata_envelope.as_slice(),
                ],
            )
            .map_err(map_sql_err)?;
        }
        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM cadence_quarantined_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND op_id = ?3",
                params![
                    item.envelope.opus_id.as_bytes().as_slice(),
                    item.envelope.octave_id.as_bytes().as_slice(),
                    item.envelope.op_id.as_bytes().as_slice(),
                ],
                |r| r.get(0),
            )
            .map_err(map_sql_err)?;
        if exists == 0 {
            let scope = params![
                item.envelope.opus_id.as_bytes().as_slice(),
                item.envelope.octave_id.as_bytes().as_slice(),
            ];
            let (total, evictable): (i64, i64) = tx
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(evictable), 0) FROM cadence_quarantined_ops
                     WHERE opus_id = ?1 AND octave_id = ?2",
                    scope,
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(map_sql_err)?;
            let total = usize::try_from(total).unwrap_or(usize::MAX);
            let evictable = usize::try_from(evictable).unwrap_or(usize::MAX);
            if total >= MAX_PERSISTED_QUARANTINE
                || (item.evictable && evictable >= MAX_UNAUTHENTICATED_QUARANTINE)
            {
                // Only envelopes nobody could authenticate are ever evicted (oldest first).
                let evicted = tx
                    .execute(
                        "DELETE FROM cadence_quarantined_ops
                         WHERE opus_id = ?1 AND octave_id = ?2 AND op_id = (
                             SELECT op_id FROM cadence_quarantined_ops
                             WHERE opus_id = ?1 AND octave_id = ?2 AND evictable = 1
                             ORDER BY quarantined_at_ms ASC, op_id ASC LIMIT 1)",
                        scope,
                    )
                    .map_err(map_sql_err)?;
                if evicted == 0 {
                    return Ok(false);
                }
            }
        }
        // A replay keeps the first-seen `quarantined_at_ms` so it cannot postpone expiry forever.
        tx.execute(
            "INSERT INTO cadence_quarantined_ops
             (opus_id, octave_id, op_id, record_id, device_id, hlc, server_seq, fermata_envelope, is_shred, reason, quarantined_at_ms, evictable)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(opus_id, octave_id, op_id) DO UPDATE SET
               reason = excluded.reason,
               evictable = excluded.evictable
             WHERE fermata_envelope = excluded.fermata_envelope",
            params![
                item.envelope.opus_id.as_bytes().as_slice(),
                item.envelope.octave_id.as_bytes().as_slice(),
                item.envelope.op_id.as_bytes().as_slice(),
                item.envelope.record_id.as_bytes().as_slice(),
                item.envelope.device_id.as_bytes().as_slice(),
                item.envelope.hlc.to_bytes().as_slice(),
                item.envelope.server_seq.map(u64::cast_signed),
                item.envelope.fermata_envelope.as_slice(),
                i64::from(item.envelope.is_shred),
                item.reason.as_str(),
                item.quarantined_at_ms.cast_signed(),
                i64::from(item.evictable),
            ],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(true)
    }

    fn list_quarantined_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<QuarantinedOpEnvelope>, CadenceError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT op_id, record_id, device_id, hlc, server_seq, fermata_envelope, is_shred, reason, quarantined_at_ms, evictable
                 FROM cadence_quarantined_ops
                 WHERE opus_id = ?1 AND octave_id = ?2
                 ORDER BY hlc ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice()
                ],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                    ))
                },
            )
            .map_err(map_sql_err)?;

        let mut out = Vec::new();
        for item in rows {
            let (op_id_b, rec_b, dev_b, hlc_b, seq_opt, env, is_shred, reason, q_ms, evictable) =
                item.map_err(map_sql_err)?;
            out.push(QuarantinedOpEnvelope {
                envelope: EncryptedOpEnvelope {
                    op_id: OpId::from_bytes(to_arr::<16>(&op_id_b)?),
                    opus_id,
                    octave_id,
                    record_id: RecordId::from_bytes(to_arr::<16>(&rec_b)?),
                    device_id: DeviceId::from_bytes(to_arr::<16>(&dev_b)?),
                    hlc: Hlc::from_bytes(&to_arr::<HLC_ENCODED_LEN>(&hlc_b)?),
                    fermata_envelope: env,
                    server_seq: seq_opt.map(i64::cast_unsigned),
                    is_shred: is_shred != 0,
                },
                reason,
                quarantined_at_ms: q_ms.cast_unsigned(),
                evictable: evictable != 0,
            });
        }
        Ok(out)
    }

    fn delete_quarantined_op(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        op_id: OpId,
    ) -> Result<bool, CadenceError> {
        let conn = self.lock_conn()?;
        let n = conn
            .execute(
                "DELETE FROM cadence_quarantined_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND op_id = ?3",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    op_id.as_bytes().as_slice(),
                ],
            )
            .map_err(map_sql_err)?;
        Ok(n > 0)
    }

    fn purge_quarantined_for_record(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
    ) -> Result<usize, CadenceError> {
        let conn = self.lock_conn()?;
        let n = conn
            .execute(
                "DELETE FROM cadence_quarantined_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND record_id = ?3",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    record_id.as_bytes().as_slice(),
                ],
            )
            .map_err(map_sql_err)?;
        Ok(n)
    }

    fn queue_pending_purge(&self, purge: &PendingRecordPurge) -> Result<(), CadenceError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO cadence_pending_purges (opus_id, octave_id, record_id, keep_op_id)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(opus_id, octave_id, record_id) DO UPDATE SET
               keep_op_id = excluded.keep_op_id",
            params![
                purge.opus_id.as_bytes().as_slice(),
                purge.octave_id.as_bytes().as_slice(),
                purge.record_id.as_bytes().as_slice(),
                purge.keep_op_id.as_bytes().as_slice(),
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    fn list_pending_purges(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<PendingRecordPurge>, CadenceError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT record_id, keep_op_id FROM cadence_pending_purges
                 WHERE opus_id = ?1 AND octave_id = ?2",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice()
                ],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for item in rows {
            let (rec_b, keep_b) = item.map_err(map_sql_err)?;
            out.push(PendingRecordPurge {
                opus_id,
                octave_id,
                record_id: RecordId::from_bytes(to_arr::<16>(&rec_b)?),
                keep_op_id: OpId::from_bytes(to_arr::<16>(&keep_b)?),
            });
        }
        Ok(out)
    }

    fn clear_pending_purge(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
    ) -> Result<bool, CadenceError> {
        let conn = self.lock_conn()?;
        let n = conn
            .execute(
                "DELETE FROM cadence_pending_purges
                 WHERE opus_id = ?1 AND octave_id = ?2 AND record_id = ?3",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    record_id.as_bytes().as_slice(),
                ],
            )
            .map_err(map_sql_err)?;
        Ok(n > 0)
    }
}

use crate::outbox::{AtomicOutboxStore, Batch, Intent, Revisions};
use cantus_tonic::migration::{MigrationBuilder, MigrationSpec};

fn snapshot(
    conn: &Connection,
    record_id: RecordId,
) -> Result<Option<StoredRecordRow>, CadenceError> {
    let mut stmt = conn
            .prepare(
                "SELECT record_id, opus_id, octave_id, collection, trashed_at_hlc, shredded, updated_at_hlc, fermata_snapshot
                 FROM cadence_records WHERE record_id = ?1",
            )
            .map_err(map_sql_err)?;
    let mut rows = stmt
        .query(params![record_id.as_bytes().as_slice()])
        .map_err(map_sql_err)?;
    match rows.next().map_err(map_sql_err)? {
        Some(row) => Ok(Some(decode_record_row(row)?)),
        None => Ok(None),
    }
}

/// Returns whether a purge removed any ciphertext.
fn apply_batch(
    tx: &Connection,
    Batch {
        purges,
        operations: ops,
        snapshots,
    }: Batch<'_>,
) -> Result<bool, CadenceError> {
    let mut removed = false;
    for rec_id in purges {
        removed |= tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM cadence_records WHERE record_id = ?1 AND shredded = 0)",
                params![rec_id.as_bytes().as_slice()],
                |row| row.get::<_, bool>(0),
            )
            .map_err(map_sql_err)?;
        removed |= tx
            .execute(
                "DELETE FROM cadence_ops WHERE record_id = ?1",
                params![rec_id.as_bytes().as_slice()],
            )
            .map_err(map_sql_err)?
            > 0;
        removed |= tx
            .execute(
                "DELETE FROM cadence_quarantined_ops WHERE record_id = ?1",
                params![rec_id.as_bytes().as_slice()],
            )
            .map_err(map_sql_err)?
            > 0;
    }
    for op in ops {
        let _ = exec_save_op(tx, op)?;
    }
    for row in snapshots {
        exec_save_snapshot(tx, row)?;
    }

    Ok(removed)
}

/// Clears superseded pages from the write-ahead log and the main file. Returns `false`, without
/// waiting, when another connection is in the way.
fn checkpoint(conn: &Connection) -> rusqlite::Result<bool> {
    let wait: u32 = conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
    conn.busy_timeout(Duration::ZERO)?;
    let blocked = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, bool>(0)
    });
    conn.busy_timeout(Duration::from_millis(wait.into()))?;
    Ok(!blocked?)
}

fn create_outbox(m: &mut MigrationBuilder) {
    m.create_table("cadence_outbox", |t| {
        t.int64("sequence").primary_key();
        t.blob("event_id").not_null();
        t.int64("destination").not_null();
        t.int64("created_ms").not_null();
        t.blob("sealed").not_null();
    });
}

impl AtomicOutboxStore for SqliteCadenceStore {
    fn prepare_outbox(&self) -> Result<(), CadenceError> {
        let mut conn = self.lock_conn()?;
        migrations::apply_component_migrations(
            &mut conn,
            "cantus-cadence-outbox",
            &[MigrationSpec {
                version: 1,
                name: "m0001_outbox",
                up: create_outbox,
                down: None,
            }],
        )
    }
    fn commit_with_intents(
        &self,
        batch: Batch<'_>,
        expected: &Revisions,
        intents: &[Intent],
        capacity: usize,
    ) -> Result<(), CadenceError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        for (id, row) in expected {
            if snapshot(&tx, *id)? != *row {
                return Err(CadenceError::StaleRevision);
            }
        }
        if !intents.is_empty() {
            let count: u32 = tx
                .query_row("SELECT COUNT(*) FROM cadence_outbox", [], |r| r.get(0))
                .map_err(map_sql_err)?;
            if (count as usize).saturating_add(intents.len()) > capacity {
                return Err(CadenceError::OutboxFull);
            }
        }
        let removed = apply_batch(&tx, batch)?;
        for intent in intents {
            let inserted = tx
                .execute(
                    "INSERT INTO cadence_outbox(sequence,event_id,destination,created_ms,sealed)
            SELECT (SELECT COALESCE(MAX(sequence),0)+1 FROM cadence_outbox),?1,?2,?3,?4
            WHERE NOT EXISTS (SELECT 1 FROM cadence_outbox WHERE event_id=?1 AND destination=?2)",
                    params![
                        intent.id,
                        intent.destination,
                        i64::try_from(intent.created_ms)
                            .map_err(|_| CadenceError::InvalidOperation)?,
                        intent.sealed
                    ],
                )
                .map_err(map_sql_err)?;
            if inserted != 1 {
                return Err(CadenceError::InvalidOperation);
            }
        }
        tx.commit().map_err(map_sql_err)?;
        if removed || self.checkpoint_due.load(Ordering::Relaxed) {
            // The write is already stored, so a checkpoint that can't run now is not an error. The
            // next commit tries again.
            let done = checkpoint(&conn).unwrap_or(false);
            self.checkpoint_due.store(!done, Ordering::Relaxed);
        }
        Ok(())
    }
    fn pending_summary(&self) -> Result<(usize, Option<u64>), CadenceError> {
        self.lock_conn()?
            .query_row(
                "SELECT COUNT(*), MIN(created_ms) FROM cadence_outbox",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .map_err(map_sql_err)
            .and_then(|(count, oldest)| {
                Ok((
                    usize::try_from(count).map_err(|_| CadenceError::InvalidOperation)?,
                    oldest.map(i64::cast_unsigned),
                ))
            })
    }
    fn pending_end(&self, id: Option<[u8; 16]>) -> Result<u64, CadenceError> {
        self.lock_conn()?
            .query_row(
                "SELECT COALESCE(MAX(sequence),0) FROM cadence_outbox
             WHERE ?1 IS NULL OR event_id=?1",
                params![id],
                |r| r.get::<_, i64>(0),
            )
            .map(i64::cast_unsigned)
            .map_err(map_sql_err)
    }
    fn pending_page(
        &self,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Intent)>, CadenceError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT sequence,event_id,destination,created_ms,sealed FROM cadence_outbox
             WHERE sequence > ?1 AND sequence <= ?2 ORDER BY sequence LIMIT ?3",
            )
            .map_err(map_sql_err)?;
        let after = i64::try_from(after).map_err(|_| CadenceError::InvalidOperation)?;
        let through = i64::try_from(through).map_err(|_| CadenceError::InvalidOperation)?;
        let limit = i64::try_from(limit).map_err(|_| CadenceError::InvalidOperation)?;
        stmt.query_map(params![after, through, limit], |r| {
            Ok((
                r.get::<_, i64>(0)?.cast_unsigned(),
                Intent {
                    id: r.get(1)?,
                    destination: r.get(2)?,
                    created_ms: r.get::<_, i64>(3)?.cast_unsigned(),
                    sealed: r.get(4)?,
                },
            ))
        })
        .map_err(map_sql_err)?
        .collect::<Result<_, _>>()
        .map_err(map_sql_err)
    }
    fn acknowledge(&self, id: [u8; 16], destination: u32) -> Result<(), CadenceError> {
        self.lock_conn()?
            .execute(
                "DELETE FROM cadence_outbox WHERE event_id=?1 AND destination=?2",
                params![id, destination],
            )
            .map_err(map_sql_err)?;
        Ok(())
    }
}
