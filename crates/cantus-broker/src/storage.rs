//! Persistent SQLite blind relay storage + strictly in-memory ephemeral presence routing.
//!
//! Uses pure-Rust `cantus-core::migration::MigrationSpec` with component `"cantus-broker"`
//! sharing one [`SharedSqliteConnection`] alongside `"cantus-clef"`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use cantus_cadence::{
    CadenceError, EncryptedBlobChunk, EncryptedOpEnvelope, EncryptedPresenceFrame, OpId,
    SyncTransport,
};
use cantus_clef::{SharedSqliteConnection, SqliteClefStore};
use cantus_core::migration::{ColumnType, MigrationBuilder, MigrationReport, MigrationSpec};
use cantus_core::{DeviceId, Hlc, OctaveId, OpusId, RecordId};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::BrokerError;

/// Migration component namespace for `cantus-broker` blind relay tables.
pub const BROKER_MIGRATION_COMPONENT: &str = "cantus-broker";

/// Ordered pure-Rust migration specifications owned by `cantus-broker`.
pub const BROKER_MIGRATIONS: &[MigrationSpec] = &[
    MigrationSpec {
        version: 1,
        name: "m0001_broker_relay_init",
        up: up_m0001,
        down: Some(down_m0001),
    },
    MigrationSpec {
        version: 2,
        name: "m0002_op_is_shred",
        up: up_m0002,
        down: Some(down_m0002),
    },
];

fn up_m0002(m: &mut MigrationBuilder) {
    m.add_column("broker_durable_ops", "is_shred", ColumnType::Bool, |c| {
        c.not_null().default_bool(false);
    });
}

fn down_m0002(m: &mut MigrationBuilder) {
    m.drop_column("broker_durable_ops", "is_shred");
}

fn up_m0001(m: &mut MigrationBuilder) {
    m.create_table("broker_scope_seq", |t| {
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.int64("next_seq").not_null().default_int(0);
        t.primary_key(&["opus_id", "octave_id"]);
    });

    m.create_table("broker_durable_ops", |t| {
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.int64("server_seq").not_null();
        t.blob("op_id").not_null();
        t.blob("record_id").not_null();
        t.blob("device_id").not_null();
        t.blob("hlc").not_null();
        t.blob("fermata_envelope").not_null();
        t.primary_key(&["opus_id", "octave_id", "server_seq"]);
    });
    m.create_unique_index(
        "idx_broker_ops_dedup",
        "broker_durable_ops",
        &["opus_id", "octave_id", "op_id"],
    );

    m.create_table("broker_blobs", |t| {
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("chunk_hash").not_null();
        t.blob("fermata_envelope").not_null();
        t.primary_key(&["opus_id", "octave_id", "chunk_hash"]);
    });
}

fn down_m0001(m: &mut MigrationBuilder) {
    m.drop_table("broker_blobs");
    m.drop_index("idx_broker_ops_dedup");
    m.drop_table("broker_durable_ops");
    m.drop_table("broker_scope_seq");
}

const MAX_PRESENCE_ROOMS: usize = 1_024;
const MAX_PRESENCE_DEVICES_PER_ROOM: usize = 128;
const MAX_PRESENCE_FRAMES_PER_DEVICE: usize = 64;

#[derive(Default)]
struct EphemeralPresenceRoom {
    subscribed_devices: BTreeSet<DeviceId>,
    queued_frames: BTreeMap<DeviceId, Vec<EncryptedPresenceFrame>>,
}

/// Blind SQLite-backed relay store + strictly in-memory ephemeral live presence hub.
pub struct BrokerRelayStore {
    conn: SharedSqliteConnection,
    presence: RwLock<BTreeMap<(OpusId, OctaveId), EphemeralPresenceRoom>>,
}

impl BrokerRelayStore {
    /// Initializes broker relay tables on `clef_store`'s shared SQLite connection using
    /// component-namespaced pure-Rust migrations.
    pub fn attach(clef_store: &SqliteClefStore) -> Result<Self, BrokerError> {
        clef_store.apply_component_migrations(BROKER_MIGRATION_COMPONENT, BROKER_MIGRATIONS)?;
        let shared = clef_store.shared_connection();
        {
            let conn = shared
                .lock()
                .map_err(|_| BrokerError::Storage("SQLite lock poisoned".to_owned()))?;
            let mode: i64 = conn
                .query_row("PRAGMA secure_delete = ON;", [], |row| row.get(0))
                .map_err(|e| BrokerError::Storage(format!("enabling secure_delete failed: {e}")))?;
            if mode != 1 {
                return Err(BrokerError::Storage(format!(
                    "secure_delete not enabled (sqlite reported mode {mode})"
                )));
            }
        }
        Ok(Self {
            conn: shared,
            presence: RwLock::new(BTreeMap::new()),
        })
    }

    /// Inspects `cantus-broker` migration status without mutating the database.
    pub fn inspect_migrations(
        clef_store: &SqliteClefStore,
    ) -> Result<Vec<MigrationReport>, BrokerError> {
        Ok(clef_store
            .inspect_component_migrations(BROKER_MIGRATION_COMPONENT, BROKER_MIGRATIONS)?)
    }

    /// Subscribes `device_id` to in-memory ephemeral cursor broadcasts for `(opus_id, octave_id)`.
    pub fn register_presence_peer(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        device_id: DeviceId,
    ) -> Result<(), CadenceError> {
        let mut rooms = self
            .presence
            .write()
            .map_err(|_| CadenceError::Transport("presence lock poisoned".to_owned()))?;
        let key = (opus_id, octave_id);
        if !rooms.contains_key(&key) && rooms.len() >= MAX_PRESENCE_ROOMS {
            return Err(CadenceError::Transport(
                "broker presence room limit reached".to_owned(),
            ));
        }
        let room = rooms.entry(key).or_default();
        if !room.subscribed_devices.contains(&device_id)
            && room.subscribed_devices.len() >= MAX_PRESENCE_DEVICES_PER_ROOM
        {
            return Err(CadenceError::Transport(
                "broker presence room device limit reached".to_owned(),
            ));
        }
        room.subscribed_devices.insert(device_id);
        Ok(())
    }

    /// Returns a cloned handle to the underlying shared SQLite connection.
    pub fn shared_connection(&self) -> SharedSqliteConnection {
        Arc::clone(&self.conn)
    }

    /// Opens an in-memory SQLite connection tuned for WAL/FK semantics.
    pub fn open_in_memory_connection() -> Result<SharedSqliteConnection, BrokerError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| BrokerError::Storage(format!("open in-memory sqlite failed: {e}")))?;
        Ok(Arc::new(Mutex::new(conn)))
    }

    /// Opens a persistent file-backed SQLite connection.
    pub fn open_file_connection(path: &Path) -> Result<SharedSqliteConnection, BrokerError> {
        let conn = Connection::open(path)
            .map_err(|e| BrokerError::Storage(format!("open sqlite file failed: {e}")))?;
        Ok(Arc::new(Mutex::new(conn)))
    }
}

fn to_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CadenceError> {
    bytes
        .try_into()
        .map_err(|_| CadenceError::Storage(format!("invalid {N}-byte column length")))
}

impl SyncTransport for BrokerRelayStore {
    fn push_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Storage("SQLite lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CadenceError::Storage(format!("begin tx failed: {e}")))?;

        let mut acks = Vec::with_capacity(ops.len());
        for op in ops {
            if op.opus_id != opus_id || op.octave_id != octave_id {
                return Err(CadenceError::InvalidOperation);
            }

            let existing_seq: Option<i64> = tx
                .query_row(
                    "SELECT server_seq FROM broker_durable_ops
                     WHERE opus_id = ?1 AND octave_id = ?2 AND op_id = ?3",
                    params![
                        opus_id.as_bytes().as_slice(),
                        octave_id.as_bytes().as_slice(),
                        op.op_id.as_bytes().as_slice(),
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| CadenceError::Storage(format!("dedup lookup failed: {e}")))?;

            if let Some(seq_i64) = existing_seq {
                acks.push((op.op_id, seq_i64.cast_unsigned()));
                continue;
            }

            let current_seq: i64 = tx
                .query_row(
                    "SELECT next_seq FROM broker_scope_seq WHERE opus_id = ?1 AND octave_id = ?2",
                    params![
                        opus_id.as_bytes().as_slice(),
                        octave_id.as_bytes().as_slice(),
                    ],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| CadenceError::Storage(format!("seq lookup failed: {e}")))?
                .unwrap_or(0);

            let assigned = current_seq.cast_unsigned().saturating_add(1);
            tx.execute(
                "INSERT INTO broker_scope_seq (opus_id, octave_id, next_seq)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(opus_id, octave_id) DO UPDATE SET next_seq = excluded.next_seq",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    assigned.cast_signed(),
                ],
            )
            .map_err(|e| CadenceError::Storage(format!("seq update failed: {e}")))?;

            tx.execute(
                "INSERT INTO broker_durable_ops
                 (opus_id, octave_id, server_seq, op_id, record_id, device_id, hlc, fermata_envelope, is_shred)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    assigned.cast_signed(),
                    op.op_id.as_bytes().as_slice(),
                    op.record_id.as_bytes().as_slice(),
                    op.device_id.as_bytes().as_slice(),
                    op.hlc.to_bytes().as_slice(),
                    op.fermata_envelope.as_slice(),
                    i64::from(op.is_shred),
                ],
            )
            .map_err(|e| CadenceError::Storage(format!("insert op failed: {e}")))?;

            acks.push((op.op_id, assigned));
        }

        tx.commit()
            .map_err(|e| CadenceError::Storage(format!("commit push_ops failed: {e}")))?;
        Ok(acks)
    }

    fn pull_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Storage("SQLite lock poisoned".to_owned()))?;
        let mut stmt = conn
            .prepare(
                "SELECT server_seq, op_id, record_id, device_id, hlc, fermata_envelope, is_shred
                 FROM broker_durable_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND server_seq > ?3
                 ORDER BY server_seq ASC
                 LIMIT ?4",
            )
            .map_err(|e| CadenceError::Storage(format!("prepare pull_ops failed: {e}")))?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    since_seq.cast_signed(),
                    limit_i64,
                ],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                },
            )
            .map_err(|e| CadenceError::Storage(format!("query pull_ops failed: {e}")))?;

        let mut ops = Vec::new();
        for row in rows {
            let (seq_i64, op_id_b, rec_b, dev_b, hlc_b, env, is_shred) =
                row.map_err(|e| CadenceError::Storage(format!("decode op row failed: {e}")))?;
            ops.push(EncryptedOpEnvelope {
                op_id: OpId::from_bytes(to_arr::<16>(&op_id_b)?),
                opus_id,
                octave_id,
                record_id: RecordId::from_bytes(to_arr::<16>(&rec_b)?),
                device_id: DeviceId::from_bytes(to_arr::<16>(&dev_b)?),
                hlc: Hlc::from_bytes(&to_arr::<28>(&hlc_b)?),
                fermata_envelope: env,
                server_seq: Some(seq_i64.cast_unsigned()),
                is_shred: is_shred != 0,
            });
        }
        Ok(ops)
    }

    fn broadcast_presence(&self, frame: &EncryptedPresenceFrame) -> Result<(), CadenceError> {
        let mut rooms = self
            .presence
            .write()
            .map_err(|_| CadenceError::Transport("presence lock poisoned".to_owned()))?;
        let key = (frame.opus_id, frame.octave_id);
        if !rooms.contains_key(&key) && rooms.len() >= MAX_PRESENCE_ROOMS {
            return Ok(());
        }
        let room = rooms.entry(key).or_default();
        if room.subscribed_devices.len() < MAX_PRESENCE_DEVICES_PER_ROOM {
            room.subscribed_devices.insert(frame.sender_device_id);
        }
        let targets: Vec<DeviceId> = room
            .subscribed_devices
            .iter()
            .copied()
            .filter(|&d| d != frame.sender_device_id)
            .collect();
        for target in targets {
            let queue = room.queued_frames.entry(target).or_default();
            if queue.len() >= MAX_PRESENCE_FRAMES_PER_DEVICE {
                queue.remove(0);
            }
            queue.push(frame.clone());
        }
        Ok(())
    }

    fn poll_presence(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        receiver_device_id: DeviceId,
    ) -> Result<Vec<EncryptedPresenceFrame>, CadenceError> {
        let mut rooms = self
            .presence
            .write()
            .map_err(|_| CadenceError::Transport("presence lock poisoned".to_owned()))?;
        let Some(room) = rooms.get_mut(&(opus_id, octave_id)) else {
            return Ok(Vec::new());
        };
        Ok(room
            .queued_frames
            .remove(&receiver_device_id)
            .unwrap_or_default())
    }

    fn put_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Storage("SQLite lock poisoned".to_owned()))?;
        // Content-addressed blob chunks are write-once so an existing hash cannot be overwritten.
        conn.execute(
            "INSERT OR IGNORE INTO broker_blobs (opus_id, octave_id, chunk_hash, fermata_envelope)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                chunk.opus_id.as_bytes().as_slice(),
                chunk.octave_id.as_bytes().as_slice(),
                chunk.chunk_hash.as_slice(),
                chunk.fermata_envelope.as_slice(),
            ],
        )
        .map_err(|e| CadenceError::Storage(format!("put_blob_chunk failed: {e}")))?;
        Ok(())
    }

    fn fetch_blob_chunk(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Storage("SQLite lock poisoned".to_owned()))?;
        let env: Option<Vec<u8>> = conn
            .query_row(
                "SELECT fermata_envelope FROM broker_blobs
                 WHERE opus_id = ?1 AND octave_id = ?2 AND chunk_hash = ?3",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    chunk_hash.as_slice(),
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CadenceError::Storage(format!("fetch_blob_chunk failed: {e}")))?;
        Ok(env.map(|fermata_envelope| EncryptedBlobChunk {
            chunk_hash: *chunk_hash,
            opus_id,
            octave_id,
            fermata_envelope,
        }))
    }

    fn purge_record_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
        keep_op_id: OpId,
    ) -> Result<usize, CadenceError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Storage("SQLite lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CadenceError::Storage(format!("begin purge tx failed: {e}")))?;
        let anchor: Option<(i64, i64)> = tx
            .query_row(
                "SELECT server_seq, is_shred FROM broker_durable_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND record_id = ?3 AND op_id = ?4",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    record_id.as_bytes().as_slice(),
                    keep_op_id.as_bytes().as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| CadenceError::Storage(format!("verify keep_op_id failed: {e}")))?;
        let Some((keep_seq, is_shred)) = anchor else {
            return Err(CadenceError::NotFound);
        };
        if is_shred == 0 {
            return Err(CadenceError::InvalidOperation);
        }
        let deleted = tx
            .execute(
                "DELETE FROM broker_durable_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND record_id = ?3 AND server_seq < ?4",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    record_id.as_bytes().as_slice(),
                    keep_seq,
                ],
            )
            .map_err(|e| CadenceError::Storage(format!("purge_record_ops failed: {e}")))?;
        tx.commit()
            .map_err(|e| CadenceError::Storage(format!("commit purge tx failed: {e}")))?;
        Ok(deleted)
    }
}
