//! Persistent SQLite blind relay storage + strictly in-memory ephemeral presence routing.
//!
//! Uses pure-Rust `cantus-tonic::migration::MigrationSpec` with component `"cantus-echo"`
//! sharing one [`SharedSqliteConnection`] alongside `"cantus-clef"`.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use cantus_cadence::{
    CadenceError, EncryptedBlobChunk, EncryptedOpEnvelope, EncryptedPresenceFrame, OpId,
    SyncTransport,
};
use cantus_clef::{ClefError, SharedSqliteConnection, SqliteClefStore};
use cantus_fermata::{blake3_hash, kdf_derive_key, random_array};
use cantus_tonic::migration::{ColumnType, MigrationBuilder, MigrationReport, MigrationSpec};
use cantus_tonic::{DeviceId, Hlc, OctaveId, OpusId, RecordId, UserId};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::EchoError;

/// Migration component namespace for `cantus-echo` blind relay tables.
pub const ECHO_MIGRATION_COMPONENT: &str = "cantus-echo";

/// Ordered pure-Rust migration specifications owned by `cantus-echo`.
pub const ECHO_MIGRATIONS: &[MigrationSpec] = &[
    MigrationSpec {
        version: 1,
        name: "m0001_echo_relay_init",
        up: up_m0001,
        down: Some(down_m0001),
    },
    MigrationSpec {
        version: 2,
        name: "m0002_op_is_shred",
        up: up_m0002,
        down: Some(down_m0002),
    },
    MigrationSpec {
        version: 3,
        name: "m0003_registration_invites",
        up: up_m0003,
        down: Some(down_m0003),
    },
    MigrationSpec {
        version: 4,
        name: "m0004_op_pusher_user",
        up: up_m0004,
        down: Some(down_m0004),
    },
    MigrationSpec {
        version: 5,
        name: "m0005_user_storage_quota",
        up: up_m0005,
        down: Some(down_m0005),
    },
];

fn up_m0005(m: &mut MigrationBuilder) {
    m.add_column("echo_blobs", "pusher_user_id", ColumnType::Blob, |c| {
        c.nullable();
    });
    m.create_table("echo_user_storage", |t| {
        t.blob("user_id").not_null();
        t.int64("stored_bytes").not_null().default_int(0);
        t.primary_key(&["user_id"]);
    });
}

fn down_m0005(m: &mut MigrationBuilder) {
    m.drop_table("echo_user_storage");
    m.drop_column("echo_blobs", "pusher_user_id");
}

fn up_m0003(m: &mut MigrationBuilder) {
    m.create_table("echo_registration_invites", |t| {
        t.blob("token_hash").not_null();
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.int64("expires_at_ms").not_null();
        t.int64("failed_attempts").not_null().default_int(0);
        t.primary_key(&["token_hash"]);
    });
}

fn down_m0003(m: &mut MigrationBuilder) {
    m.drop_table("echo_registration_invites");
}

fn up_m0004(m: &mut MigrationBuilder) {
    m.add_column(
        "echo_durable_ops",
        "pusher_user_id",
        ColumnType::Blob,
        |c| {
            c.nullable();
        },
    );
}

fn down_m0004(m: &mut MigrationBuilder) {
    m.drop_column("echo_durable_ops", "pusher_user_id");
}

fn up_m0002(m: &mut MigrationBuilder) {
    m.add_column("echo_durable_ops", "is_shred", ColumnType::Bool, |c| {
        c.not_null().default_bool(false);
    });
}

fn down_m0002(m: &mut MigrationBuilder) {
    m.drop_column("echo_durable_ops", "is_shred");
}

fn up_m0001(m: &mut MigrationBuilder) {
    m.create_table("echo_scope_seq", |t| {
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.int64("next_seq").not_null().default_int(0);
        t.primary_key(&["opus_id", "octave_id"]);
    });

    m.create_table("echo_durable_ops", |t| {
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
        "idx_echo_ops_dedup",
        "echo_durable_ops",
        &["opus_id", "octave_id", "op_id"],
    );

    m.create_table("echo_blobs", |t| {
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("chunk_hash").not_null();
        t.blob("fermata_envelope").not_null();
        t.primary_key(&["opus_id", "octave_id", "chunk_hash"]);
    });
}

fn down_m0001(m: &mut MigrationBuilder) {
    m.drop_table("echo_blobs");
    m.drop_index("idx_echo_ops_dedup");
    m.drop_table("echo_durable_ops");
    m.drop_table("echo_scope_seq");
}

const MAX_PRESENCE_ROOMS: usize = 1_024;
const MAX_PRESENCE_DEVICES_PER_ROOM: usize = 128;
const MAX_PRESENCE_FRAMES_PER_DEVICE: usize = 64;
const MAX_PRESENCE_FRAMES_PER_ROOM: usize = 256;
/// Largest presence envelope the relay accepts: presence is ephemeral signalling, not payload.
pub const MAX_PRESENCE_FRAME_LEN: usize = 64 * 1024;
const MAX_PRESENCE_ROOM_BYTES: usize = 256 * 1024;
/// A subscribed device holding unread frames that neither polls, broadcasts nor re-registers
/// for this long is dropped, releasing the frames kept for it.
const PRESENCE_IDLE_TTL: Duration = Duration::from_secs(120);
/// A subscribed device with nothing unread is dropped after this much silence.
const PRESENCE_SUBSCRIPTION_TTL: Duration = Duration::from_mins(30);

const MAX_ACTIVE_INVITES: i64 = 4_096;
/// Failed registration commits one invite survives before it is revoked.
const MAX_INVITE_FAILED_ATTEMPTS: i64 = 5;
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
/// Default most bytes of ops and blob chunks one user may have stored on the relay (1 GiB).
pub const DEFAULT_USER_STORAGE_QUOTA_BYTES: u64 = 1 << 30;
/// Bytes charged for every stored op or blob chunk on top of its envelope (ids, sequence
/// numbers and index entries), so a flood of empty envelopes is not free.
const STORED_ROW_OVERHEAD_BYTES: i64 = 128;
const STORAGE_QUOTA_EXCEEDED_MSG: &str = "storage quota exceeded";

struct PresenceDevice {
    last_seen: Instant,
    /// Sequence number of the first room frame this device has not been handed yet.
    cursor: u64,
}

/// One room keeps each queued frame once; every device reads from its own cursor.
struct EphemeralPresenceRoom {
    devices: BTreeMap<DeviceId, PresenceDevice>,
    frames: VecDeque<(u64, EncryptedPresenceFrame)>,
    next_seq: u64,
    queued_bytes: usize,
    last_active: Instant,
}

impl EphemeralPresenceRoom {
    fn new(now: Instant) -> Self {
        Self {
            devices: BTreeMap::new(),
            frames: VecDeque::new(),
            next_seq: 0,
            queued_bytes: 0,
            last_active: now,
        }
    }

    fn pop_oldest_frame(&mut self) {
        if let Some((_, frame)) = self.frames.pop_front() {
            self.queued_bytes = self
                .queued_bytes
                .saturating_sub(frame.fermata_envelope.len());
        }
    }

    /// Drops idle devices and every frame no remaining device still has to read.
    fn sweep(&mut self, now: Instant) {
        let next_seq = self.next_seq;
        self.devices.retain(|_, d| {
            let idle = now.saturating_duration_since(d.last_seen);
            idle < PRESENCE_IDLE_TTL || (d.cursor >= next_seq && idle < PRESENCE_SUBSCRIPTION_TTL)
        });
        let unread_from = self
            .devices
            .values()
            .map(|d| d.cursor)
            .min()
            .unwrap_or(self.next_seq);
        while self
            .frames
            .front()
            .is_some_and(|(seq, _)| *seq < unread_from)
        {
            self.pop_oldest_frame();
        }
    }

    /// Marks `device_id` as seen, subscribing it (evicting the least recently seen device when
    /// the room is full) if it is not subscribed yet.
    fn touch_device(&mut self, device_id: DeviceId, now: Instant) {
        self.last_active = now;
        if let Some(device) = self.devices.get_mut(&device_id) {
            device.last_seen = now;
            return;
        }
        if self.devices.len() >= MAX_PRESENCE_DEVICES_PER_ROOM
            && let Some(stalest) = self
                .devices
                .iter()
                .min_by_key(|(_, d)| d.last_seen)
                .map(|(id, _)| *id)
        {
            self.devices.remove(&stalest);
        }
        self.devices.insert(
            device_id,
            PresenceDevice {
                last_seen: now,
                cursor: self.next_seq,
            },
        );
    }
}

type PresenceRooms = BTreeMap<(OpusId, OctaveId), EphemeralPresenceRoom>;

/// Returns the room for `key`, creating it if needed. When the hub is full, idle devices and
/// empty rooms are dropped first, then the least recently active room.
fn presence_room_mut(
    rooms: &mut PresenceRooms,
    key: (OpusId, OctaveId),
    now: Instant,
) -> &mut EphemeralPresenceRoom {
    if !rooms.contains_key(&key) && rooms.len() >= MAX_PRESENCE_ROOMS {
        rooms.retain(|_, room| {
            room.sweep(now);
            !room.devices.is_empty()
        });
        if rooms.len() >= MAX_PRESENCE_ROOMS
            && let Some(stalest) = rooms
                .iter()
                .min_by_key(|(_, room)| room.last_active)
                .map(|(k, _)| *k)
        {
            rooms.remove(&stalest);
        }
    }
    let room = rooms
        .entry(key)
        .or_insert_with(|| EphemeralPresenceRoom::new(now));
    room.sweep(now);
    room
}

/// Blind SQLite-backed relay store + strictly in-memory ephemeral live presence hub.
pub struct EchoRelayStore {
    conn: SharedSqliteConnection,
    presence: RwLock<PresenceRooms>,
    user_quota_bytes: u64,
}

impl EchoRelayStore {
    /// Initializes echo relay tables on `clef_store`'s shared SQLite connection using
    /// component-namespaced pure-Rust migrations.
    pub fn attach(clef_store: &SqliteClefStore) -> Result<Self, EchoError> {
        clef_store.apply_component_migrations(ECHO_MIGRATION_COMPONENT, ECHO_MIGRATIONS)?;
        let shared = clef_store.shared_connection();
        {
            let conn = shared
                .lock()
                .map_err(|_| EchoError::Storage("SQLite lock poisoned".to_owned()))?;
            let mode: i64 = conn
                .query_row("PRAGMA secure_delete = ON;", [], |row| row.get(0))
                .map_err(|e| EchoError::Storage(format!("enabling secure_delete failed: {e}")))?;
            if mode != 1 {
                return Err(EchoError::Storage(format!(
                    "secure_delete not enabled (sqlite reported mode {mode})"
                )));
            }
        }
        Ok(Self {
            conn: shared,
            presence: RwLock::new(BTreeMap::new()),
            user_quota_bytes: DEFAULT_USER_STORAGE_QUOTA_BYTES,
        })
    }

    /// Sets the most bytes of ops and blob chunks one user may have stored (defaults to
    /// [`DEFAULT_USER_STORAGE_QUOTA_BYTES`]).
    ///
    /// Only pushes made by an authenticated user ([`Self::push_ops_as`] and
    /// [`Self::put_blob_chunk_as`] with a user) are charged: each stored op or chunk counts its
    /// envelope plus a fixed per-row overhead, and a purge credits the bytes back to whoever
    /// pushed the purged ops. A request that would exceed the quota fails and stores nothing.
    #[must_use]
    pub fn with_user_storage_quota(mut self, max_bytes: u64) -> Self {
        self.user_quota_bytes = max_bytes;
        self
    }

    /// Inspects `cantus-echo` migration status without mutating the database.
    pub fn inspect_migrations(
        clef_store: &SqliteClefStore,
    ) -> Result<Vec<MigrationReport>, EchoError> {
        Ok(clef_store.inspect_component_migrations(ECHO_MIGRATION_COMPONENT, ECHO_MIGRATIONS)?)
    }

    /// Subscribes `device_id` to in-memory ephemeral cursor broadcasts for `(opus_id, octave_id)`.
    ///
    /// A device that leaves frames unread for two minutes without polling, broadcasting or
    /// re-registering is dropped (and rejoins on its next poll); a full room or hub makes space
    /// by dropping its least recently active entry.
    pub fn register_presence_peer(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        device_id: DeviceId,
    ) -> Result<(), CadenceError> {
        self.register_presence_peer_at(opus_id, octave_id, device_id, Instant::now())
    }

    fn register_presence_peer_at(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        device_id: DeviceId,
        now: Instant,
    ) -> Result<(), CadenceError> {
        let mut rooms = self
            .presence
            .write()
            .map_err(|_| CadenceError::Transport("presence lock poisoned".to_owned()))?;
        presence_room_mut(&mut rooms, (opus_id, octave_id), now).touch_device(device_id, now);
        Ok(())
    }

    fn broadcast_presence_at(
        &self,
        frame: &EncryptedPresenceFrame,
        now: Instant,
    ) -> Result<(), CadenceError> {
        if frame.fermata_envelope.len() > MAX_PRESENCE_FRAME_LEN {
            return Err(CadenceError::Transport(format!(
                "presence frame exceeds {MAX_PRESENCE_FRAME_LEN} bytes"
            )));
        }
        let mut rooms = self
            .presence
            .write()
            .map_err(|_| CadenceError::Transport("presence lock poisoned".to_owned()))?;
        let room = presence_room_mut(&mut rooms, (frame.opus_id, frame.octave_id), now);
        room.touch_device(frame.sender_device_id, now);
        if room.devices.len() < 2 {
            return Ok(());
        }
        room.queued_bytes = room
            .queued_bytes
            .saturating_add(frame.fermata_envelope.len());
        room.frames.push_back((room.next_seq, frame.clone()));
        room.next_seq = room.next_seq.saturating_add(1);
        while room.frames.len() > MAX_PRESENCE_FRAMES_PER_ROOM
            || room.queued_bytes > MAX_PRESENCE_ROOM_BYTES
        {
            room.pop_oldest_frame();
        }
        Ok(())
    }

    fn poll_presence_at(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        receiver_device_id: DeviceId,
        now: Instant,
    ) -> Result<Vec<EncryptedPresenceFrame>, CadenceError> {
        let mut rooms = self
            .presence
            .write()
            .map_err(|_| CadenceError::Transport("presence lock poisoned".to_owned()))?;
        let Some(room) = rooms.get_mut(&(opus_id, octave_id)) else {
            return Ok(Vec::new());
        };
        room.sweep(now);
        let next_seq = room.next_seq;
        let Some(device) = room.devices.get_mut(&receiver_device_id) else {
            // A device dropped for idleness (or never registered) rejoins here and receives
            // frames broadcast from now on.
            room.touch_device(receiver_device_id, now);
            return Ok(Vec::new());
        };
        device.last_seen = now;
        let cursor = device.cursor;
        device.cursor = next_seq;
        room.last_active = now;
        let mut unread: Vec<EncryptedPresenceFrame> = room
            .frames
            .iter()
            .filter(|(seq, frame)| *seq >= cursor && frame.sender_device_id != receiver_device_id)
            .map(|(_, frame)| frame.clone())
            .collect();
        if unread.len() > MAX_PRESENCE_FRAMES_PER_DEVICE {
            unread.drain(..unread.len() - MAX_PRESENCE_FRAMES_PER_DEVICE);
        }
        room.sweep(now);
        Ok(unread)
    }

    pub(crate) fn hash_invite(token: &[u8; 32]) -> [u8; 32] {
        kdf_derive_key("cantus.echo.v1.registration-invite", token)
    }

    /// Mints a single-use 256-bit registration invite for `(opus_id, octave_id)` that expires
    /// `ttl_ms` after `now_ms`, storing only its hash. The returned token is shown once; any
    /// server sharing this database accepts it.
    pub fn mint_registration_invite(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<[u8; 32], EchoError> {
        let raw = random_array::<32>()?;
        self.insert_invite(
            &Self::hash_invite(&raw),
            opus_id,
            octave_id,
            now_ms.saturating_add(ttl_ms),
            now_ms,
        )?;
        Ok(raw)
    }

    /// Stores a registration invite (by hash) valid until `expires_at_ms`, pruning expired ones.
    fn insert_invite(
        &self,
        token_hash: &[u8; 32],
        opus_id: OpusId,
        octave_id: OctaveId,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), EchoError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EchoError::Storage("SQLite lock poisoned".to_owned()))?;
        conn.execute(
            "DELETE FROM echo_registration_invites WHERE expires_at_ms <= ?1",
            params![now_ms.cast_signed()],
        )
        .map_err(|e| EchoError::Storage(format!("prune invites failed: {e}")))?;
        let live: i64 = conn
            .query_row("SELECT COUNT(*) FROM echo_registration_invites", [], |r| {
                r.get(0)
            })
            .map_err(|e| EchoError::Storage(format!("count invites failed: {e}")))?;
        if live >= MAX_ACTIVE_INVITES {
            return Err(EchoError::Protocol(
                "registration invite capacity reached".to_owned(),
            ));
        }
        conn.execute(
            "INSERT INTO echo_registration_invites (token_hash, opus_id, octave_id, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                token_hash.as_slice(),
                opus_id.as_bytes().as_slice(),
                octave_id.as_bytes().as_slice(),
                expires_at_ms.cast_signed(),
            ],
        )
        .map_err(|e| EchoError::Storage(format!("insert invite failed: {e}")))?;
        Ok(())
    }

    /// Returns whether an unexpired invite with this hash exists for exactly this scope.
    pub(crate) fn invite_is_live(
        &self,
        token_hash: &[u8; 32],
        opus_id: OpusId,
        octave_id: OctaveId,
        now_ms: u64,
    ) -> Result<bool, EchoError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EchoError::Storage("SQLite lock poisoned".to_owned()))?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM echo_registration_invites
                           WHERE token_hash = ?1 AND opus_id = ?2 AND octave_id = ?3
                             AND expires_at_ms > ?4)",
            params![
                token_hash.as_slice(),
                opus_id.as_bytes().as_slice(),
                octave_id.as_bytes().as_slice(),
                now_ms.cast_signed(),
            ],
            |r| r.get(0),
        )
        .map_err(|e| EchoError::Storage(format!("invite lookup failed: {e}")))
    }

    /// Deletes the invite inside `tx`, failing (so the surrounding transaction rolls back) unless
    /// exactly one unexpired invite for this scope was consumed.
    pub(crate) fn consume_invite_in_tx(
        tx: &rusqlite::Transaction<'_>,
        token_hash: &[u8; 32],
        opus_id: OpusId,
        octave_id: OctaveId,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        let consumed = tx
            .execute(
                "DELETE FROM echo_registration_invites
                 WHERE token_hash = ?1 AND opus_id = ?2 AND octave_id = ?3 AND expires_at_ms > ?4",
                params![
                    token_hash.as_slice(),
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    now_ms.cast_signed(),
                ],
            )
            .map_err(|e| ClefError::Storage(format!("consume invite failed: {e}")))?;
        if consumed == 1 {
            Ok(())
        } else {
            Err(ClefError::Unauthorized)
        }
    }

    /// Charges one failed registration commit to the invite, revoking it once it has absorbed
    /// [`MAX_INVITE_FAILED_ATTEMPTS`] of them.
    pub(crate) fn charge_invite_failure(&self, token_hash: &[u8; 32]) -> Result<(), EchoError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EchoError::Storage("SQLite lock poisoned".to_owned()))?;
        conn.execute(
            "UPDATE echo_registration_invites SET failed_attempts = failed_attempts + 1
             WHERE token_hash = ?1",
            params![token_hash.as_slice()],
        )
        .map_err(|e| EchoError::Storage(format!("charge invite failed: {e}")))?;
        conn.execute(
            "DELETE FROM echo_registration_invites
             WHERE token_hash = ?1 AND failed_attempts >= ?2",
            params![token_hash.as_slice(), MAX_INVITE_FAILED_ATTEMPTS],
        )
        .map_err(|e| EchoError::Storage(format!("revoke invite failed: {e}")))?;
        Ok(())
    }

    /// Returns a cloned handle to the underlying shared SQLite connection.
    pub fn shared_connection(&self) -> SharedSqliteConnection {
        Arc::clone(&self.conn)
    }

    /// Opens an in-memory SQLite connection tuned for WAL/FK semantics.
    pub fn open_in_memory_connection() -> Result<SharedSqliteConnection, EchoError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| EchoError::Storage(format!("open in-memory sqlite failed: {e}")))?;
        Ok(Arc::new(Mutex::new(conn)))
    }

    /// Opens a persistent file-backed SQLite connection, creating a missing database file with
    /// owner-only OS permissions.
    pub fn open_file_connection(path: &Path) -> Result<SharedSqliteConnection, EchoError> {
        if !path.exists() {
            cantus_tonic::os_security::write_owner_only_file(path, &[])
                .map_err(|e| EchoError::Io(format!("create sqlite file failed: {e}")))?;
        }
        let conn = Connection::open(path)
            .map_err(|e| EchoError::Storage(format!("open sqlite file failed: {e}")))?;
        conn.busy_timeout(SQLITE_BUSY_TIMEOUT)
            .map_err(|e| EchoError::Storage(format!("set sqlite busy timeout failed: {e}")))?;
        Ok(Arc::new(Mutex::new(conn)))
    }
}

fn to_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], CadenceError> {
    bytes
        .try_into()
        .map_err(|_| CadenceError::Storage(format!("invalid {N}-byte column length")))
}

/// Bytes charged against a user's quota for storing one envelope of `envelope_len` bytes.
fn stored_row_charge(envelope_len: usize) -> i64 {
    i64::try_from(envelope_len)
        .unwrap_or(i64::MAX)
        .saturating_add(STORED_ROW_OVERHEAD_BYTES)
}

/// Returns the bytes charged to `user_id`. A user without a running total yet (data stored
/// before quotas existed) has it computed once from the rows recorded as theirs.
fn user_stored_bytes(conn: &Connection, user_id: &[u8]) -> Result<i64, CadenceError> {
    let err =
        |e: rusqlite::Error| CadenceError::Storage(format!("storage usage lookup failed: {e}"));
    let total: Option<i64> = conn
        .query_row(
            "SELECT stored_bytes FROM echo_user_storage WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(err)?;
    if let Some(total) = total {
        return Ok(total);
    }
    let mut total = 0i64;
    for table in ["echo_durable_ops", "echo_blobs"] {
        let bytes: i64 = conn
            .query_row(
                &format!(
                    "SELECT COALESCE(SUM(length(fermata_envelope) + ?2), 0) FROM {table}
                     WHERE pusher_user_id = ?1"
                ),
                params![user_id, STORED_ROW_OVERHEAD_BYTES],
                |r| r.get(0),
            )
            .map_err(err)?;
        total = total.saturating_add(bytes);
    }
    Ok(total)
}

fn set_user_stored_bytes(
    conn: &Connection,
    user_id: &[u8],
    total: i64,
) -> Result<(), CadenceError> {
    conn.execute(
        "INSERT INTO echo_user_storage (user_id, stored_bytes) VALUES (?1, ?2)
         ON CONFLICT(user_id) DO UPDATE SET stored_bytes = excluded.stored_bytes",
        params![user_id, total.max(0)],
    )
    .map_err(|e| CadenceError::Storage(format!("storage usage update failed: {e}")))?;
    Ok(())
}

impl EchoRelayStore {
    /// Stores `ops` like [`SyncTransport::push_ops`], recording `pusher` (the authenticated
    /// session user, when there is one) on every newly stored op and charging the new ops to
    /// `pusher`'s storage quota (see [`Self::with_user_storage_quota`]). If the quota would be
    /// exceeded nothing from this request is stored.
    pub fn push_ops_as(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ops: &[EncryptedOpEnvelope],
        pusher: Option<UserId>,
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Storage("SQLite lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CadenceError::Storage(format!("begin tx failed: {e}")))?;
        let mut usage = match pusher {
            Some(user_id) => Some((user_id, user_stored_bytes(&tx, user_id.as_bytes())?)),
            None => None,
        };

        let mut acks = Vec::with_capacity(ops.len());
        for op in ops {
            if op.opus_id != opus_id || op.octave_id != octave_id {
                return Err(CadenceError::InvalidOperation);
            }

            let existing_seq: Option<i64> = tx
                .query_row(
                    "SELECT server_seq FROM echo_durable_ops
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
            if let Some((_, stored)) = usage.as_mut() {
                *stored = stored.saturating_add(stored_row_charge(op.fermata_envelope.len()));
                if stored.cast_unsigned() > self.user_quota_bytes {
                    // Dropping the transaction rolls back every op of this request.
                    return Err(CadenceError::Storage(STORAGE_QUOTA_EXCEEDED_MSG.to_owned()));
                }
            }

            let current_seq: i64 = tx
                .query_row(
                    "SELECT next_seq FROM echo_scope_seq WHERE opus_id = ?1 AND octave_id = ?2",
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
                "INSERT INTO echo_scope_seq (opus_id, octave_id, next_seq)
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
                "INSERT INTO echo_durable_ops
                 (opus_id, octave_id, server_seq, op_id, record_id, device_id, hlc, fermata_envelope, is_shred, pusher_user_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
                    pusher.as_ref().map(|u| u.as_bytes().as_slice()),
                ],
            )
            .map_err(|e| CadenceError::Storage(format!("insert op failed: {e}")))?;

            acks.push((op.op_id, assigned));
        }
        if let Some((user_id, stored)) = usage {
            set_user_stored_bytes(&tx, user_id.as_bytes(), stored)?;
        }

        tx.commit()
            .map_err(|e| CadenceError::Storage(format!("commit push_ops failed: {e}")))?;
        Ok(acks)
    }

    /// Deletes every op of `record_id` stored before the shred op `keep_op_id`.
    ///
    /// The relay is blind: it cannot check that `keep_op_id` really is a shred, only that its
    /// pusher flagged it as one. So when `requester` is given (an authenticated session user),
    /// the purge is allowed only to the user who pushed that flagged op; ops stored without a
    /// recorded pusher cannot anchor such a purge. This narrows who can purge a record to the
    /// members who pushed a shred for it, but any member of the `Octave` can still push one.
    /// Full protection needs ops signed by their author so the relay (and every reader) can
    /// verify who shredded what.
    pub fn purge_record_ops_as(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
        keep_op_id: OpId,
        requester: Option<UserId>,
    ) -> Result<usize, CadenceError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Storage("SQLite lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CadenceError::Storage(format!("begin purge tx failed: {e}")))?;
        let anchor: Option<(i64, i64, Option<Vec<u8>>)> = tx
            .query_row(
                "SELECT server_seq, is_shred, pusher_user_id FROM echo_durable_ops
                 WHERE opus_id = ?1 AND octave_id = ?2 AND record_id = ?3 AND op_id = ?4",
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    record_id.as_bytes().as_slice(),
                    keep_op_id.as_bytes().as_slice(),
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| CadenceError::Storage(format!("verify keep_op_id failed: {e}")))?;
        let Some((keep_seq, is_shred, pusher)) = anchor else {
            return Err(CadenceError::NotFound);
        };
        if is_shred == 0 {
            return Err(CadenceError::InvalidOperation);
        }
        if let Some(user_id) = requester
            && pusher.as_deref() != Some(user_id.as_bytes().as_slice())
        {
            return Err(CadenceError::InvalidOperation);
        }
        // Credit the purged bytes back to whoever pushed them.
        let freed: Vec<(Vec<u8>, i64)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT pusher_user_id, SUM(length(fermata_envelope) + ?5)
                     FROM echo_durable_ops
                     WHERE opus_id = ?1 AND octave_id = ?2 AND record_id = ?3 AND server_seq < ?4
                       AND pusher_user_id IS NOT NULL
                     GROUP BY pusher_user_id",
                )
                .map_err(|e| CadenceError::Storage(format!("prepare purge usage failed: {e}")))?;
            stmt.query_map(
                params![
                    opus_id.as_bytes().as_slice(),
                    octave_id.as_bytes().as_slice(),
                    record_id.as_bytes().as_slice(),
                    keep_seq,
                    STORED_ROW_OVERHEAD_BYTES,
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .and_then(Iterator::collect)
            .map_err(|e| CadenceError::Storage(format!("purge usage lookup failed: {e}")))?
        };
        for (user_id, bytes) in freed {
            let stored = user_stored_bytes(&tx, &user_id)?;
            set_user_stored_bytes(&tx, &user_id, stored.saturating_sub(bytes))?;
        }
        let deleted = tx
            .execute(
                "DELETE FROM echo_durable_ops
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

impl EchoRelayStore {
    /// Stores `chunk` like [`SyncTransport::put_blob_chunk`], recording `pusher` (the
    /// authenticated session user, when there is one) and charging a newly stored chunk to
    /// `pusher`'s storage quota (see [`Self::with_user_storage_quota`]).
    pub fn put_blob_chunk_as(
        &self,
        chunk: &EncryptedBlobChunk,
        pusher: Option<UserId>,
    ) -> Result<(), CadenceError> {
        // Chunks are content-addressed: the claimed hash must be the hash of the envelope.
        if !cantus_tonic::ct_eq(&blake3_hash(&chunk.fermata_envelope), &chunk.chunk_hash) {
            return Err(CadenceError::InvalidOperation);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CadenceError::Storage("SQLite lock poisoned".to_owned()))?;
        let tx = conn
            .transaction()
            .map_err(|e| CadenceError::Storage(format!("begin blob tx failed: {e}")))?;
        let stored = match pusher {
            Some(user_id) => Some(user_stored_bytes(&tx, user_id.as_bytes())?),
            None => None,
        };
        // Content-addressed blob chunks are write-once so an existing hash cannot be overwritten.
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO echo_blobs
                 (opus_id, octave_id, chunk_hash, fermata_envelope, pusher_user_id)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    chunk.opus_id.as_bytes().as_slice(),
                    chunk.octave_id.as_bytes().as_slice(),
                    chunk.chunk_hash.as_slice(),
                    chunk.fermata_envelope.as_slice(),
                    pusher.as_ref().map(|u| u.as_bytes().as_slice()),
                ],
            )
            .map_err(|e| CadenceError::Storage(format!("put_blob_chunk failed: {e}")))?;
        if let (Some(user_id), Some(stored)) = (pusher, stored)
            && inserted == 1
        {
            let total = stored.saturating_add(stored_row_charge(chunk.fermata_envelope.len()));
            if total.cast_unsigned() > self.user_quota_bytes {
                // Dropping the transaction rolls the chunk back.
                return Err(CadenceError::Storage(STORAGE_QUOTA_EXCEEDED_MSG.to_owned()));
            }
            set_user_stored_bytes(&tx, user_id.as_bytes(), total)?;
        }
        tx.commit()
            .map_err(|e| CadenceError::Storage(format!("commit put_blob_chunk failed: {e}")))?;
        Ok(())
    }
}

impl SyncTransport for EchoRelayStore {
    fn push_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        self.push_ops_as(opus_id, octave_id, ops, None)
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
                 FROM echo_durable_ops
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
        let mut envelope_bytes = 0usize;
        for row in rows {
            let (seq_i64, op_id_b, rec_b, dev_b, hlc_b, env, is_shred) =
                row.map_err(|e| CadenceError::Storage(format!("decode op row failed: {e}")))?;
            // Stop reading rows once the response budget is spent (always return at least one).
            envelope_bytes = envelope_bytes.saturating_add(env.len());
            if !ops.is_empty() && envelope_bytes > cantus_cadence::MAX_PULL_RESPONSE_BYTES {
                break;
            }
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
        ops.truncate(cantus_cadence::pull_budget_prefix_len(&ops));
        Ok(ops)
    }

    fn broadcast_presence(&self, frame: &EncryptedPresenceFrame) -> Result<(), CadenceError> {
        self.broadcast_presence_at(frame, Instant::now())
    }

    fn poll_presence(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        receiver_device_id: DeviceId,
    ) -> Result<Vec<EncryptedPresenceFrame>, CadenceError> {
        self.poll_presence_at(opus_id, octave_id, receiver_device_id, Instant::now())
    }

    fn put_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        self.put_blob_chunk_as(chunk, None)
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
                "SELECT fermata_envelope FROM echo_blobs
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
        self.purge_record_ops_as(opus_id, octave_id, record_id, keep_op_id, None)
    }
}

#[cfg(test)]
mod presence_tests {
    use super::*;

    fn relay() -> Result<EchoRelayStore, EchoError> {
        EchoRelayStore::attach(&SqliteClefStore::open_in_memory()?)
    }

    fn device(n: u16) -> DeviceId {
        let mut b = [0u8; 16];
        b[..2].copy_from_slice(&n.to_be_bytes());
        DeviceId::from_bytes(b)
    }

    fn frame(octave: OctaveId, sender: DeviceId, len: usize) -> EncryptedPresenceFrame {
        EncryptedPresenceFrame {
            opus_id: OpusId::DEFAULT,
            octave_id: octave,
            record_id: RecordId::from_bytes([7; 16]),
            sender_device_id: sender,
            fermata_envelope: vec![0xA5; len],
        }
    }

    fn room_bytes(relay: &EchoRelayStore, octave: OctaveId) -> usize {
        relay.presence.read().map_or(usize::MAX, |rooms| {
            rooms
                .get(&(OpusId::DEFAULT, octave))
                .map_or(0, |room| room.queued_bytes)
        })
    }

    #[test]
    fn presence_memory_is_bounded_by_bytes_and_idle_subscribers_expire() -> Result<(), EchoError> {
        let relay = relay()?;
        let octave = OctaveId::DEFAULT;
        let t0 = Instant::now();
        let (sender, listener) = (device(1), device(2));
        relay.register_presence_peer_at(OpusId::DEFAULT, octave, listener, t0)?;

        // Oversized frames are refused outright.
        assert!(
            relay
                .broadcast_presence_at(&frame(octave, sender, MAX_PRESENCE_FRAME_LEN + 1), t0)
                .is_err()
        );

        // A listener that never polls cannot make the room hold more than its byte budget,
        // however many maximum-size frames are broadcast, and each frame is held once no
        // matter how many devices are subscribed.
        for n in 3..40u16 {
            relay.register_presence_peer_at(OpusId::DEFAULT, octave, device(n), t0)?;
        }
        for _ in 0..64 {
            relay.broadcast_presence_at(&frame(octave, sender, MAX_PRESENCE_FRAME_LEN), t0)?;
        }
        assert!(room_bytes(&relay, octave) <= MAX_PRESENCE_ROOM_BYTES);
        let got = relay.poll_presence_at(OpusId::DEFAULT, octave, listener, t0)?;
        assert_eq!(got.len(), MAX_PRESENCE_ROOM_BYTES / MAX_PRESENCE_FRAME_LEN);
        assert_eq!(
            relay
                .poll_presence_at(OpusId::DEFAULT, octave, listener, t0)?
                .len(),
            0
        );

        // Once every subscriber has been idle for the TTL, the room keeps nothing for them.
        relay.broadcast_presence_at(&frame(octave, sender, 1_024), t0)?;
        assert!(room_bytes(&relay, octave) > 0);
        let later = t0 + PRESENCE_IDLE_TTL + Duration::from_secs(1);
        relay.broadcast_presence_at(&frame(octave, sender, 1_024), later)?;
        assert_eq!(room_bytes(&relay, octave), 0);
        assert_eq!(
            relay
                .poll_presence_at(OpusId::DEFAULT, octave, listener, later)?
                .len(),
            0
        );
        Ok(())
    }

    #[test]
    fn full_presence_room_and_hub_evict_the_stalest_entry_instead_of_refusing()
    -> Result<(), EchoError> {
        let relay = relay()?;
        let t0 = Instant::now();
        let octave = OctaveId::DEFAULT;
        for n in 0..MAX_PRESENCE_DEVICES_PER_ROOM {
            let n = u16::try_from(n).unwrap_or(u16::MAX);
            relay.register_presence_peer_at(
                OpusId::DEFAULT,
                octave,
                device(n),
                t0 + Duration::from_millis(u64::from(n)),
            )?;
        }
        // The room is full of live devices: a new device still gets in, displacing device 0.
        let newcomer = device(9_000);
        let t1 = t0 + Duration::from_secs(1);
        relay.register_presence_peer_at(OpusId::DEFAULT, octave, newcomer, t1)?;
        relay.broadcast_presence_at(&frame(octave, device(1), 16), t1)?;
        assert_eq!(
            relay
                .poll_presence_at(OpusId::DEFAULT, octave, newcomer, t1)?
                .len(),
            1
        );
        assert_eq!(
            relay
                .poll_presence_at(OpusId::DEFAULT, octave, device(0), t1)?
                .len(),
            0
        );

        // The hub is full of rooms: a new room is still created.
        for n in 0..MAX_PRESENCE_ROOMS {
            let mut id = [0xEEu8; 16];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            relay.register_presence_peer_at(
                OpusId::DEFAULT,
                OctaveId::from_bytes(id),
                device(1),
                t1,
            )?;
        }
        let fresh_room = OctaveId::from_bytes([0xDD; 16]);
        relay.register_presence_peer_at(OpusId::DEFAULT, fresh_room, device(1), t1)?;
        relay.register_presence_peer_at(OpusId::DEFAULT, fresh_room, device(2), t1)?;
        relay.broadcast_presence_at(&frame(fresh_room, device(1), 16), t1)?;
        assert_eq!(
            relay
                .poll_presence_at(OpusId::DEFAULT, fresh_room, device(2), t1)?
                .len(),
            1
        );
        let rooms = relay.presence.read().map_or(usize::MAX, |r| r.len());
        assert!(rooms <= MAX_PRESENCE_ROOMS);
        Ok(())
    }
}
