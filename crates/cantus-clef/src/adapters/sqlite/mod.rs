//! Verified SQLite implementation of [`ClefStore`] with WAL mode and embedded SQL migrations.

pub mod migrations;

use std::path::Path;
use std::sync::{Arc, Mutex};

use cantus_fermata::{Argon2Params, HybridPublicKey, OpaqueRegistrationRecord, VerifyingKey};
use cantus_tonic::{GroupId, MigrationReport, MigrationSpec, OctaveId, OpusId, UserId};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::adapters::migrations::{MIGRATION_COMPONENT, MIGRATIONS};
use crate::domain::auth::{
    LoginChallenge, MAX_PASSKEYS_PER_USER, PasskeyCredentialRecord, PasswordCredentialRecord,
    StoredOpaqueChallenge, TotpCredentialRecord,
};
use crate::domain::entities::{GroupRecord, OctaveRecord, OpusRecord, UserRecord};
use crate::domain::recovery::{
    MAX_RECEIPTS_PER_USER, RECEIPT_RETENTION_MS, RecoveryAccount, RecoveryPurpose, RecoveryReceipt,
    RecoveryRecord, RecoveryTransition, SecurityEvent,
};
use crate::domain::recovery_policy::advance;
use crate::domain::roster::SignedRosterEvent;
use crate::error::ClefError;
use crate::ports::store::{
    ClefStore, MAX_CHALLENGES_PER_CLIENT, MAX_CHALLENGES_PER_CLIENT_UNDER_PRESSURE,
    MAX_CHALLENGES_PER_USER_CLIENT, MAX_CHALLENGES_TOTAL,
};

/// Shared handle to a SQLite [`Connection`] reusable across `cantus-clef`, `cantus-cadence`,
/// and downstream application repositories inside a single database file.
pub type SharedSqliteConnection = Arc<Mutex<Connection>>;

/// SQLite-backed implementation of [`ClefStore`] (Mode 1 Embedded & Mode 3 single-node server).
/// Clones share the same connection and do not rerun migrations.
#[derive(Clone)]
pub struct SqliteClefStore {
    conn: SharedSqliteConnection,
}

impl SqliteClefStore {
    /// Opens or creates a persistent SQLite database at `path` and runs embedded migrations.
    ///
    /// A database file that does not exist yet is created with owner-only OS permissions.
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, ClefError> {
        let path = path.as_ref();
        if !path.exists() {
            cantus_tonic::os_security::write_owner_only_file(path, &[])
                .map_err(|e| ClefError::Storage(format!("create database file failed: {e}")))?;
        }
        let mut conn = Connection::open(path).map_err(|e| ClefError::Storage(e.to_string()))?;
        enable_secure_delete(&conn)?;
        migrations::run_migrations(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Opens an isolated in-memory SQLite database and runs embedded migrations (ideal for tests).
    pub fn open_in_memory() -> Result<Self, ClefError> {
        let mut conn =
            Connection::open_in_memory().map_err(|e| ClefError::Storage(e.to_string()))?;
        enable_secure_delete(&conn)?;
        migrations::run_migrations(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Attaches `SqliteClefStore` to an existing shared SQLite connection (e.g., shared with
    /// `cantus-cadence` and application tables) and ensures `cantus-clef` migrations are applied.
    pub fn from_shared(conn: SharedSqliteConnection) -> Result<Self, ClefError> {
        {
            let mut guard = conn
                .lock()
                .map_err(|_| ClefError::Storage("sqlite mutex poisoned".to_owned()))?;
            enable_secure_delete(&guard)?;
            migrations::run_migrations(&mut guard)?;
        }
        Ok(Self { conn })
    }

    /// Returns a cloned handle to the underlying [`SharedSqliteConnection`] so sibling libraries
    /// or application stores can share the same database connection cleanly.
    pub fn shared_connection(&self) -> SharedSqliteConnection {
        Arc::clone(&self.conn)
    }

    /// Inspects `cantus-clef`'s own migration status without mutating the database.
    pub fn inspect_migrations(&self) -> Result<Vec<MigrationReport>, ClefError> {
        let conn = self.lock_conn()?;
        migrations::inspect_component_migrations(&conn, MIGRATION_COMPONENT, MIGRATIONS)
    }

    /// Inspects migration status (`Pending`, `Applied`, `ChecksumMismatch`) for any component
    /// without mutating the database.
    pub fn inspect_component_migrations(
        &self,
        component: &str,
        specs: &[MigrationSpec],
    ) -> Result<Vec<MigrationReport>, ClefError> {
        let conn = self.lock_conn()?;
        migrations::inspect_component_migrations(&conn, component, specs)
    }

    /// Runs migrations for an additional component (e.g., `"cantus-cadence"` or `"app-todo"`)
    /// inside this same SQLite database without colliding with `cantus-clef` tables or versions.
    pub fn apply_component_migrations(
        &self,
        component: &str,
        specs: &[MigrationSpec],
    ) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        migrations::apply_component_migrations(&mut conn, component, specs)
    }

    /// Rolls back the latest migration for `component` using its `down()` specification.
    pub fn rollback_last_component_migration(
        &self,
        component: &str,
        specs: &[MigrationSpec],
    ) -> Result<Option<u32>, ClefError> {
        let mut conn = self.lock_conn()?;
        migrations::rollback_last_component_migration(&mut conn, component, specs)
    }

    /// Purges expired one-time Passkey and `OPAQUE` login challenges older than or equal to `now_ms`.
    pub fn purge_expired_challenges(&self, now_ms: u64) -> Result<usize, ClefError> {
        let conn = self.lock_conn()?;
        let c1 = conn
            .execute(
                "DELETE FROM clef_login_challenges WHERE expires_at_ms <= ?1",
                params![u64_to_i64(now_ms)],
            )
            .map_err(map_sql_err)?;
        let c2 = conn
            .execute(
                "DELETE FROM clef_opaque_challenges WHERE expires_at_ms <= ?1",
                params![u64_to_i64(now_ms)],
            )
            .map_err(map_sql_err)?;
        Ok(c1 + c2)
    }

    /// Same as [`ClefStore::create_registration`], additionally running `also` inside the same
    /// SQLite transaction after the inserts. If `also` fails nothing is persisted, so a caller
    /// sharing this connection can consume its own single-use rows (e.g. an invite) exactly when
    /// the registration commits.
    pub fn create_registration_with<F>(
        &self,
        new_opus: Option<&OpusRecord>,
        new_octave: Option<&OctaveRecord>,
        user: &UserRecord,
        cred: &PasswordCredentialRecord,
        recovery: Option<(&RecoveryRecord, &RecoveryReceipt)>,
        also: F,
    ) -> Result<(), ClefError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<(), ClefError>,
    {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        if let Some(opus) = new_opus {
            insert_opus(&tx, opus)?;
        }
        if let Some(octave) = new_octave {
            insert_octave(&tx, octave)?;
        }
        insert_user_with_password(&tx, user, cred)?;
        if let Some((record, receipt)) = recovery {
            put_recovery(&tx, record, receipt)?;
        }
        also(&tx)?;
        tx.commit().map_err(map_sql_err)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, ClefError> {
        self.conn
            .lock()
            .map_err(|_| ClefError::Storage("sqlite mutex poisoned".to_owned()))
    }
}

/// Enables `secure_delete` so deleted one-time OPAQUE challenges, TOTP secrets, and credentials
/// are zero-overwritten on freed SQLite pages; fails closed if SQLite rejects the pragma.
fn enable_secure_delete(conn: &Connection) -> Result<(), ClefError> {
    let mode: i64 = conn
        .query_row("PRAGMA secure_delete = ON;", [], |row| row.get(0))
        .map_err(|e| ClefError::Storage(format!("enabling secure_delete failed: {e}")))?;
    if mode == 1 {
        Ok(())
    } else {
        Err(ClefError::Storage(format!(
            "secure_delete not enabled (sqlite reported mode {mode})"
        )))
    }
}

#[allow(clippy::needless_pass_by_value)]
fn map_sql_err(err: rusqlite::Error) -> ClefError {
    if let rusqlite::Error::SqliteFailure(code, _) = err
        && code.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return ClefError::AlreadyExists;
    }
    ClefError::Storage(err.to_string())
}

fn to_arr<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ClefError> {
    bytes
        .try_into()
        .map_err(|_| ClefError::Storage(format!("expected {N} bytes, got {}", bytes.len())))
}

fn i64_to_u64(v: i64) -> u64 {
    v.cast_unsigned()
}

fn u64_to_i64(v: u64) -> i64 {
    v.cast_signed()
}

fn u32_from_i64(v: i64) -> Result<u32, ClefError> {
    u32::try_from(v).map_err(|_| ClefError::Storage(format!("integer out of u32 range: {v}")))
}

/// Applies the [`ClefStore::save_opaque_challenge`] bounds to challenge `table` (a fixed
/// internal table name, never caller input) inside `tx` before an insert: purges expired rows,
/// evicts only `(user_id, client_tag_hash)`'s own oldest rows at the per-pair cap, refuses a
/// client tag holding too many rows once the table is over half full, and at the global cap
/// evicts the oldest row of the client tag holding the most rows.
fn make_challenge_room(
    tx: &rusqlite::Transaction<'_>,
    table: &'static str,
    user_id: UserId,
    client_tag_hash: Option<&[u8; 32]>,
    now_ms: u64,
) -> Result<(), ClefError> {
    let client = client_tag_hash.map(<[u8; 32]>::as_slice);
    let max_per_pair = i64::try_from(MAX_CHALLENGES_PER_USER_CLIENT).unwrap_or(i64::MAX);
    let max_total = i64::try_from(MAX_CHALLENGES_TOTAL).unwrap_or(i64::MAX);

    tx.execute(
        &format!("DELETE FROM {table} WHERE expires_at_ms <= ?1"),
        params![u64_to_i64(now_ms)],
    )
    .map_err(map_sql_err)?;

    // `IS` (not `=`) so the untagged scope (`NULL`) matches itself.
    let pair_count: i64 = tx
        .query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE user_id = ?1 AND client_tag_hash IS ?2"),
            params![user_id.as_bytes().as_slice(), client],
            |row| row.get(0),
        )
        .map_err(map_sql_err)?;
    if pair_count >= max_per_pair {
        let excess = pair_count - max_per_pair + 1;
        tx.execute(
            &format!(
                "DELETE FROM {table}
                 WHERE rowid IN (
                     SELECT rowid FROM {table}
                     WHERE user_id = ?1 AND client_tag_hash IS ?2
                     ORDER BY expires_at_ms ASC LIMIT ?3
                 )"
            ),
            params![user_id.as_bytes().as_slice(), client, excess],
        )
        .map_err(map_sql_err)?;
    }

    if let Some(tag_slice) = client {
        let max_per_client = i64::try_from(MAX_CHALLENGES_PER_CLIENT).unwrap_or(i64::MAX);
        let client_count: i64 = tx
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE client_tag_hash = ?1"),
                params![tag_slice],
                |row| row.get(0),
            )
            .map_err(map_sql_err)?;
        if client_count >= max_per_client {
            let excess = client_count - max_per_client + 1;
            tx.execute(
                &format!(
                    "DELETE FROM {table}
                     WHERE rowid IN (
                         SELECT rowid FROM {table}
                         WHERE client_tag_hash = ?1
                         ORDER BY expires_at_ms ASC LIMIT ?2
                     )"
                ),
                params![tag_slice, excess],
            )
            .map_err(map_sql_err)?;
        }
    }

    let total_count: i64 = tx
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .map_err(map_sql_err)?;
    if total_count > max_total / 2 {
        let max_under_pressure =
            i64::try_from(MAX_CHALLENGES_PER_CLIENT_UNDER_PRESSURE).unwrap_or(i64::MAX);
        let own_count: i64 = tx
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE client_tag_hash IS ?1"),
                params![client],
                |row| row.get(0),
            )
            .map_err(map_sql_err)?;
        if own_count > max_under_pressure {
            return Err(ClefError::RateLimited);
        }
    }
    if total_count >= max_total {
        // Make room by evicting the oldest row of the client tag holding the most rows.
        let evicted = tx
            .execute(
                &format!(
                    "DELETE FROM {table}
                     WHERE rowid IN (
                         SELECT rowid FROM {table}
                         WHERE client_tag_hash IS (
                             SELECT client_tag_hash FROM {table}
                             GROUP BY client_tag_hash
                             ORDER BY COUNT(*) DESC, client_tag_hash LIMIT 1
                         )
                         ORDER BY expires_at_ms ASC LIMIT 1
                     )"
                ),
                [],
            )
            .map_err(map_sql_err)?;
        if evicted == 0 {
            return Err(ClefError::RateLimited);
        }
    }
    Ok(())
}

fn insert_opus(conn: &Connection, opus: &OpusRecord) -> Result<(), ClefError> {
    conn.execute(
        "INSERT INTO clef_opuses (opus_id, authority_verifying_key, encrypted_metadata, created_at_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            opus.opus_id.as_bytes().as_slice(),
            opus.authority_verifying_key.as_bytes().as_slice(),
            opus.encrypted_metadata.as_slice(),
            u64_to_i64(opus.created_at_ms),
        ],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

fn insert_octave(conn: &Connection, octave: &OctaveRecord) -> Result<(), ClefError> {
    let escrow_x = octave
        .escrow_public_key
        .as_ref()
        .map(|pk| pk.x25519_bytes().as_slice());
    let escrow_m = octave
        .escrow_public_key
        .as_ref()
        .map(HybridPublicKey::mlkem_bytes);
    conn.execute(
        "INSERT INTO clef_octaves (octave_id, opus_id, escrow_x25519_pk, escrow_mlkem_ek, encrypted_metadata, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            octave.octave_id.as_bytes().as_slice(),
            octave.opus_id.as_bytes().as_slice(),
            escrow_x,
            escrow_m,
            octave.encrypted_metadata.as_slice(),
            u64_to_i64(octave.created_at_ms),
        ],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

fn insert_user_with_password(
    tx: &rusqlite::Transaction<'_>,
    user: &UserRecord,
    cred: &PasswordCredentialRecord,
) -> Result<(), ClefError> {
    tx.execute(
        "INSERT INTO clef_users (
            user_id, opus_id, octave_id, username_lookup_hash,
            enc_x25519_pk, enc_mlkem_ek, signing_verifying_key,
            encrypted_profile, recovery_wrapped_umk, disabled, min_token_issued_at_ms, created_at_ms,
            revision, session_generation
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            user.user_id.as_bytes().as_slice(),
            user.opus_id.as_bytes().as_slice(),
            user.octave_id.as_bytes().as_slice(),
            user.username_lookup_hash.as_slice(),
            user.encryption_public_key.x25519_bytes().as_slice(),
            user.encryption_public_key.mlkem_bytes(),
            user.signing_verifying_key.as_bytes().as_slice(),
            user.encrypted_profile.as_slice(),
            user.recovery_wrapped_umk.as_slice(),
            i64::from(user.disabled),
            u64_to_i64(user.min_token_issued_at_ms),
            u64_to_i64(user.created_at_ms),
            u64_to_i64(user.revision),
            u64_to_i64(user.session_generation),
        ],
    )
    .map_err(map_sql_err)?;

    let opaque_bytes = cred.opaque_record.to_bytes();
    tx.execute(
        "INSERT INTO clef_password_credentials (
            user_id, argon2_memory_kib, argon2_iterations, argon2_lanes,
            encrypted_umk, credential_version, opaque_record
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            cred.user_id.as_bytes().as_slice(),
            i64::from(cred.argon2_params.memory_kib),
            i64::from(cred.argon2_params.iterations),
            i64::from(cred.argon2_params.lanes),
            cred.encrypted_umk.as_slice(),
            u64_to_i64(cred.credential_version),
            opaque_bytes.as_slice(),
        ],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

/// Advance an account's revision if `expected` is still current.
///
/// It writes first. A transaction that reads first fails at once, instead of waiting, when another
/// process commits in between.
fn advance_revision(conn: &Connection, user_id: UserId, expected: u64) -> Result<(), ClefError> {
    if let Some(next) = advance(expected) {
        let changed = conn
            .execute(
                "UPDATE clef_users SET revision = ?2 WHERE user_id = ?1 AND revision = ?3",
                params![
                    user_id.as_bytes().as_slice(),
                    u64_to_i64(next),
                    u64_to_i64(expected)
                ],
            )
            .map_err(map_sql_err)?;
        if changed == 1 {
            return Ok(());
        }
    }
    let current: i64 = conn
        .query_row(
            "SELECT revision FROM clef_users WHERE user_id = ?1",
            params![user_id.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sql_err)?
        .ok_or(ClefError::NotFound)?;
    if i64_to_u64(current) != expected {
        return Err(ClefError::StaleRevision);
    }
    Err(ClefError::CounterExhausted)
}

fn update_password(conn: &Connection, cred: &PasswordCredentialRecord) -> Result<(), ClefError> {
    let changed = conn
        .execute(
            "UPDATE clef_password_credentials SET
                argon2_memory_kib = ?2,
                argon2_iterations = ?3,
                argon2_lanes = ?4,
                opaque_record = ?5,
                encrypted_umk = ?6,
                credential_version = ?7
             WHERE user_id = ?1",
            params![
                cred.user_id.as_bytes().as_slice(),
                i64::from(cred.argon2_params.memory_kib),
                i64::from(cred.argon2_params.iterations),
                i64::from(cred.argon2_params.lanes),
                cred.opaque_record.to_bytes().as_slice(),
                cred.encrypted_umk.as_slice(),
                u64_to_i64(cred.credential_version),
            ],
        )
        .map_err(map_sql_err)?;
    if changed == 0 {
        return Err(ClefError::NotFound);
    }
    Ok(())
}

/// Install a recovery key with its receipt and event. A reused locator or operation fails.
fn put_recovery(
    conn: &Connection,
    record: &RecoveryRecord,
    receipt: &RecoveryReceipt,
) -> Result<(), ClefError> {
    let user = record.user_id.as_bytes().as_slice();
    let now = receipt.committed_at_ms;
    conn.execute(
        "INSERT INTO clef_recovery (
            user_id, locator, generation, verifying_key, envelope, operation_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(user_id) DO UPDATE SET
           locator = excluded.locator,
           generation = excluded.generation,
           verifying_key = excluded.verifying_key,
           envelope = excluded.envelope,
           operation_id = excluded.operation_id",
        params![
            user,
            record.locator.as_slice(),
            u64_to_i64(record.generation),
            record.verifying_key.as_bytes().as_slice(),
            record.envelope.as_slice(),
            record.operation_id.as_slice(),
        ],
    )
    .map_err(map_sql_err)?;
    conn.execute(
        "INSERT INTO clef_recovery_receipts (
            operation_id, purpose, user_id, fingerprint, verifying_key, generation, committed_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            receipt.operation_id.as_slice(),
            i64::from(receipt.purpose.to_u8()),
            user,
            receipt.fingerprint.as_slice(),
            receipt.verifying_key.as_bytes().as_slice(),
            u64_to_i64(receipt.generation),
            u64_to_i64(now),
        ],
    )
    .map_err(map_sql_err)?;
    let keep = i64::try_from(MAX_RECEIPTS_PER_USER).unwrap_or(i64::MAX);
    // The receipt just written belongs to the active key, so it always stays.
    conn.execute(
        "DELETE FROM clef_recovery_receipts
         WHERE user_id = ?1 AND operation_id <> ?2 AND (
             committed_at_ms <= ?3 OR operation_id NOT IN (
                 SELECT operation_id FROM clef_recovery_receipts
                 WHERE user_id = ?1 AND operation_id <> ?2
                 ORDER BY committed_at_ms DESC, generation DESC LIMIT ?4
             )
         )",
        params![
            user,
            receipt.operation_id.as_slice(),
            now.checked_sub(RECEIPT_RETENTION_MS).map_or(-1, u64_to_i64),
            keep - 1,
        ],
    )
    .map_err(map_sql_err)?;
    conn.execute(
        "INSERT INTO clef_security_events (user_id, generation, purpose, at_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            user,
            u64_to_i64(receipt.generation),
            i64::from(receipt.purpose.to_u8()),
            u64_to_i64(now),
        ],
    )
    .map_err(map_sql_err)?;
    conn.execute(
        "DELETE FROM clef_security_events WHERE user_id = ?1 AND generation NOT IN (
             SELECT generation FROM clef_security_events
             WHERE user_id = ?1 ORDER BY generation DESC LIMIT ?2
         )",
        params![user, keep],
    )
    .map_err(map_sql_err)?;
    Ok(())
}

/// Load the account that owns the recovery key whose `column` (a fixed name) equals `value`.
fn load_recovery_account(
    conn: &Connection,
    column: &'static str,
    value: &[u8],
) -> Result<Option<RecoveryAccount>, ClefError> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT u.user_id, u.opus_id, u.octave_id, u.username_lookup_hash,
                    u.enc_x25519_pk, u.enc_mlkem_ek, u.signing_verifying_key,
                    u.encrypted_profile, u.recovery_wrapped_umk, u.disabled,
                    u.min_token_issued_at_ms, u.created_at_ms, u.revision, u.session_generation,
                    r.locator, r.generation, r.verifying_key, r.envelope, r.operation_id,
                    p.credential_version,
                    EXISTS(SELECT 1 FROM clef_totp_credentials t
                           WHERE t.user_id = u.user_id AND t.enabled <> 0)
             FROM clef_recovery r
             JOIN clef_users u ON u.user_id = r.user_id
             JOIN clef_password_credentials p ON p.user_id = r.user_id
             WHERE r.{column} = ?1"
        ))
        .map_err(map_sql_err)?;
    let mut rows = stmt.query(params![value]).map_err(map_sql_err)?;
    let Some(row) = rows.next().map_err(map_sql_err)? else {
        return Ok(None);
    };
    let user = decode_user_row(row)?;
    let bytes = |i: usize| row.get::<_, Vec<u8>>(i).map_err(map_sql_err);
    Ok(Some(RecoveryAccount {
        recovery: RecoveryRecord {
            user_id: user.user_id,
            locator: to_arr(&bytes(14)?)?,
            generation: i64_to_u64(row.get(15).map_err(map_sql_err)?),
            verifying_key: VerifyingKey::from_bytes(to_arr(&bytes(16)?)?),
            envelope: bytes(17)?,
            operation_id: to_arr(&bytes(18)?)?,
        },
        user,
        credential_version: i64_to_u64(row.get(19).map_err(map_sql_err)?),
        second_factor: row.get(20).map_err(map_sql_err)?,
    }))
}

fn purpose_from_i64(value: i64) -> Result<RecoveryPurpose, ClefError> {
    u8::try_from(value)
        .ok()
        .and_then(RecoveryPurpose::from_u8)
        .ok_or_else(|| ClefError::Storage("unknown recovery purpose".to_owned()))
}

fn decode_user_row(row: &rusqlite::Row<'_>) -> Result<UserRecord, ClefError> {
    let user_id_b: Vec<u8> = row.get(0).map_err(map_sql_err)?;
    let opus_id_b: Vec<u8> = row.get(1).map_err(map_sql_err)?;
    let octave_id_b: Vec<u8> = row.get(2).map_err(map_sql_err)?;
    let lookup_b: Vec<u8> = row.get(3).map_err(map_sql_err)?;
    let x_pk_b: Vec<u8> = row.get(4).map_err(map_sql_err)?;
    let mlkem_ek_b: Vec<u8> = row.get(5).map_err(map_sql_err)?;
    let sign_vk_b: Vec<u8> = row.get(6).map_err(map_sql_err)?;
    let encrypted_profile: Vec<u8> = row.get(7).map_err(map_sql_err)?;
    let recovery_wrapped_umk: Vec<u8> = row.get(8).map_err(map_sql_err)?;
    let disabled: i64 = row.get(9).map_err(map_sql_err)?;
    let min_token_issued_at_ms: i64 = row.get(10).map_err(map_sql_err)?;
    let created_at_ms: i64 = row.get(11).map_err(map_sql_err)?;

    Ok(UserRecord {
        user_id: UserId::from_bytes(to_arr::<16>(&user_id_b)?),
        opus_id: OpusId::from_bytes(to_arr::<16>(&opus_id_b)?),
        octave_id: OctaveId::from_bytes(to_arr::<16>(&octave_id_b)?),
        username_lookup_hash: to_arr::<32>(&lookup_b)?,
        encryption_public_key: HybridPublicKey::from_parts(to_arr::<32>(&x_pk_b)?, mlkem_ek_b)?,
        signing_verifying_key: VerifyingKey::from_bytes(to_arr::<32>(&sign_vk_b)?),
        encrypted_profile,
        recovery_wrapped_umk,
        disabled: disabled != 0,
        min_token_issued_at_ms: i64_to_u64(min_token_issued_at_ms),
        revision: i64_to_u64(row.get(12).map_err(map_sql_err)?),
        session_generation: i64_to_u64(row.get(13).map_err(map_sql_err)?),
        created_at_ms: i64_to_u64(created_at_ms),
    })
}

fn decode_octave_row(row: &rusqlite::Row<'_>) -> Result<OctaveRecord, ClefError> {
    let octave_id_b: Vec<u8> = row.get(0).map_err(map_sql_err)?;
    let opus_id_b: Vec<u8> = row.get(1).map_err(map_sql_err)?;
    let escrow_x25519: Option<Vec<u8>> = row.get(2).map_err(map_sql_err)?;
    let escrow_mlkem: Option<Vec<u8>> = row.get(3).map_err(map_sql_err)?;
    let encrypted_metadata: Vec<u8> = row.get(4).map_err(map_sql_err)?;
    let created_at_ms: i64 = row.get(5).map_err(map_sql_err)?;

    let escrow_public_key = match (escrow_x25519, escrow_mlkem) {
        (Some(x), Some(m)) => Some(HybridPublicKey::from_parts(to_arr::<32>(&x)?, m)?),
        _ => None,
    };

    Ok(OctaveRecord {
        octave_id: OctaveId::from_bytes(to_arr::<16>(&octave_id_b)?),
        opus_id: OpusId::from_bytes(to_arr::<16>(&opus_id_b)?),
        escrow_public_key,
        encrypted_metadata,
        created_at_ms: i64_to_u64(created_at_ms),
    })
}

impl ClefStore for SqliteClefStore {
    fn save_opus(&self, opus: &OpusRecord) -> Result<(), ClefError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO clef_opuses (opus_id, authority_verifying_key, encrypted_metadata, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(opus_id) DO UPDATE SET
               authority_verifying_key = excluded.authority_verifying_key,
               encrypted_metadata = excluded.encrypted_metadata",
            params![
                opus.opus_id.as_bytes().as_slice(),
                opus.authority_verifying_key.as_bytes().as_slice(),
                opus.encrypted_metadata.as_slice(),
                u64_to_i64(opus.created_at_ms),
            ],
        )
        .map_err(map_sql_err)?;
        Ok(())
    }

    fn create_opus(&self, opus: &OpusRecord) -> Result<(), ClefError> {
        insert_opus(&*self.lock_conn()?, opus)
    }

    fn get_opus(&self, opus_id: OpusId) -> Result<Option<OpusRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let row_opt = conn
            .query_row(
                "SELECT opus_id, authority_verifying_key, encrypted_metadata, created_at_ms
                 FROM clef_opuses WHERE opus_id = ?1",
                params![opus_id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((id_b, vk_b, meta, created)) = row_opt else {
            return Ok(None);
        };
        Ok(Some(OpusRecord {
            opus_id: OpusId::from_bytes(to_arr::<16>(&id_b)?),
            authority_verifying_key: VerifyingKey::from_bytes(to_arr::<32>(&vk_b)?),
            encrypted_metadata: meta,
            created_at_ms: i64_to_u64(created),
        }))
    }

    fn list_opuses(&self) -> Result<Vec<OpusRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT opus_id, authority_verifying_key, encrypted_metadata, created_at_ms
                 FROM clef_opuses ORDER BY created_at_ms ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(map_sql_err)?;

        let mut out = Vec::new();
        for item in rows {
            let (id_b, vk_b, meta, created) = item.map_err(map_sql_err)?;
            out.push(OpusRecord {
                opus_id: OpusId::from_bytes(to_arr::<16>(&id_b)?),
                authority_verifying_key: VerifyingKey::from_bytes(to_arr::<32>(&vk_b)?),
                encrypted_metadata: meta,
                created_at_ms: i64_to_u64(created),
            });
        }
        Ok(out)
    }

    fn save_octave(&self, octave: &OctaveRecord) -> Result<(), ClefError> {
        let conn = self.lock_conn()?;
        let escrow_x = octave
            .escrow_public_key
            .as_ref()
            .map(|pk| pk.x25519_bytes().as_slice());
        let escrow_m = octave
            .escrow_public_key
            .as_ref()
            .map(HybridPublicKey::mlkem_bytes);
        let changed = conn.execute(
            "INSERT INTO clef_octaves (octave_id, opus_id, escrow_x25519_pk, escrow_mlkem_ek, encrypted_metadata, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(octave_id) DO UPDATE SET
               escrow_x25519_pk = excluded.escrow_x25519_pk,
               escrow_mlkem_ek = excluded.escrow_mlkem_ek,
               encrypted_metadata = excluded.encrypted_metadata
             WHERE clef_octaves.opus_id = excluded.opus_id",
            params![
                octave.octave_id.as_bytes().as_slice(),
                octave.opus_id.as_bytes().as_slice(),
                escrow_x,
                escrow_m,
                octave.encrypted_metadata.as_slice(),
                u64_to_i64(octave.created_at_ms),
            ],
        )
        .map_err(map_sql_err)?;
        if changed == 0 {
            return Err(ClefError::AlreadyExists);
        }
        Ok(())
    }

    fn create_octave(&self, octave: &OctaveRecord) -> Result<(), ClefError> {
        insert_octave(&*self.lock_conn()?, octave)
    }

    fn get_octave(&self, octave_id: OctaveId) -> Result<Option<OctaveRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT octave_id, opus_id, escrow_x25519_pk, escrow_mlkem_ek, encrypted_metadata, created_at_ms
                 FROM clef_octaves WHERE octave_id = ?1",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![octave_id.as_bytes().as_slice()])
            .map_err(map_sql_err)?;
        match rows.next().map_err(map_sql_err)? {
            Some(row) => Ok(Some(decode_octave_row(row)?)),
            None => Ok(None),
        }
    }

    fn list_octaves(&self, opus_id: OpusId) -> Result<Vec<OctaveRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT octave_id, opus_id, escrow_x25519_pk, escrow_mlkem_ek, encrypted_metadata, created_at_ms
                 FROM clef_octaves WHERE opus_id = ?1 ORDER BY created_at_ms ASC",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![opus_id.as_bytes().as_slice()])
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_sql_err)? {
            out.push(decode_octave_row(row)?);
        }
        Ok(out)
    }

    fn create_user_with_password(
        &self,
        user: &UserRecord,
        cred: &PasswordCredentialRecord,
    ) -> Result<(), ClefError> {
        self.create_registration(None, None, user, cred, None)
    }

    fn create_registration(
        &self,
        new_opus: Option<&OpusRecord>,
        new_octave: Option<&OctaveRecord>,
        user: &UserRecord,
        cred: &PasswordCredentialRecord,
        recovery: Option<(&RecoveryRecord, &RecoveryReceipt)>,
    ) -> Result<(), ClefError> {
        self.create_registration_with(new_opus, new_octave, user, cred, recovery, |_| Ok(()))
    }

    fn update_user(&self, user: &UserRecord) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        // Account writes use savepoints, so a caller may group them in its own transaction.
        let tx = conn.savepoint().map_err(map_sql_err)?;
        advance_revision(&tx, user.user_id, user.revision)?;
        tx.execute(
            "UPDATE clef_users SET
                    encrypted_profile = ?2,
                    recovery_wrapped_umk = ?3,
                    disabled = ?4,
                    min_token_issued_at_ms = ?5
                 WHERE user_id = ?1",
            params![
                user.user_id.as_bytes().as_slice(),
                user.encrypted_profile.as_slice(),
                user.recovery_wrapped_umk.as_slice(),
                i64::from(user.disabled),
                u64_to_i64(user.min_token_issued_at_ms),
            ],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)
    }

    fn get_user(&self, user_id: UserId) -> Result<Option<UserRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT user_id, opus_id, octave_id, username_lookup_hash,
                        enc_x25519_pk, enc_mlkem_ek, signing_verifying_key,
                        encrypted_profile, recovery_wrapped_umk, disabled, min_token_issued_at_ms, created_at_ms,
                        revision, session_generation
                 FROM clef_users WHERE user_id = ?1",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![user_id.as_bytes().as_slice()])
            .map_err(map_sql_err)?;
        match rows.next().map_err(map_sql_err)? {
            Some(row) => Ok(Some(decode_user_row(row)?)),
            None => Ok(None),
        }
    }

    fn find_user_by_lookup_hash(
        &self,
        opus_id: OpusId,
        lookup_hash: &[u8; 32],
    ) -> Result<Option<UserRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT user_id, opus_id, octave_id, username_lookup_hash,
                        enc_x25519_pk, enc_mlkem_ek, signing_verifying_key,
                        encrypted_profile, recovery_wrapped_umk, disabled, min_token_issued_at_ms, created_at_ms,
                        revision, session_generation
                 FROM clef_users WHERE opus_id = ?1 AND username_lookup_hash = ?2",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![
                opus_id.as_bytes().as_slice(),
                lookup_hash.as_slice()
            ])
            .map_err(map_sql_err)?;
        match rows.next().map_err(map_sql_err)? {
            Some(row) => Ok(Some(decode_user_row(row)?)),
            None => Ok(None),
        }
    }

    fn get_password_credential(
        &self,
        user_id: UserId,
    ) -> Result<Option<PasswordCredentialRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let row_opt = conn
            .query_row(
                "SELECT user_id, argon2_memory_kib, argon2_iterations, argon2_lanes,
                        opaque_record, encrypted_umk, credential_version
                 FROM clef_password_credentials WHERE user_id = ?1",
                params![user_id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((uid_b, mem, iter, lanes, opaque_raw, enc_umk, ver)) = row_opt else {
            return Ok(None);
        };
        let opaque_record = OpaqueRegistrationRecord::from_bytes(&opaque_raw)?;
        Ok(Some(PasswordCredentialRecord {
            user_id: UserId::from_bytes(to_arr::<16>(&uid_b)?),
            argon2_params: Argon2Params {
                memory_kib: u32_from_i64(mem)?,
                iterations: u32_from_i64(iter)?,
                lanes: u32_from_i64(lanes)?,
            },
            opaque_record,
            encrypted_umk: enc_umk,
            credential_version: i64_to_u64(ver),
        }))
    }

    fn update_password_credential(
        &self,
        cred: &PasswordCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.savepoint().map_err(map_sql_err)?;
        advance_revision(&tx, cred.user_id, revision)?;
        update_password(&tx, cred)?;
        tx.commit().map_err(map_sql_err)
    }

    fn count_password_argon2_params(&self) -> Result<Vec<(Argon2Params, u64)>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT argon2_memory_kib, argon2_iterations, argon2_lanes, COUNT(*)
                 FROM clef_password_credentials
                 GROUP BY argon2_memory_kib, argon2_iterations, argon2_lanes
                 ORDER BY argon2_memory_kib, argon2_iterations, argon2_lanes",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(map_sql_err)?;
        let mut out = Vec::new();
        for item in rows {
            let (mem, iter, lanes, count) = item.map_err(map_sql_err)?;
            out.push((
                Argon2Params {
                    memory_kib: u32_from_i64(mem)?,
                    iterations: u32_from_i64(iter)?,
                    lanes: u32_from_i64(lanes)?,
                },
                i64_to_u64(count),
            ));
        }
        Ok(out)
    }

    fn enroll_totp_credential(
        &self,
        totp: &TotpCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.savepoint().map_err(map_sql_err)?;
        let changed = tx
            .execute(
                "INSERT INTO clef_totp_credentials (user_id, encrypted_secret, last_used_step, enabled)
                 VALUES (?1, ?2, ?3, 0)
                 ON CONFLICT(user_id) DO UPDATE SET
                   encrypted_secret = excluded.encrypted_secret,
                   last_used_step = excluded.last_used_step,
                   enabled = 0
                 WHERE clef_totp_credentials.enabled = 0",
                params![
                    totp.user_id.as_bytes().as_slice(),
                    totp.encrypted_secret.as_slice(),
                    totp.last_used_step.map(u64_to_i64),
                ],
            )
            .map_err(map_sql_err)?;
        if changed == 0 {
            return Err(ClefError::AlreadyExists);
        }
        advance_revision(&tx, totp.user_id, revision)?;
        tx.commit().map_err(map_sql_err)
    }

    fn save_totp_credential(
        &self,
        totp: &TotpCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.savepoint().map_err(map_sql_err)?;
        advance_revision(&tx, totp.user_id, revision)?;
        tx.execute(
            "INSERT INTO clef_totp_credentials (user_id, encrypted_secret, last_used_step, enabled)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_id) DO UPDATE SET
               encrypted_secret = excluded.encrypted_secret,
               last_used_step = excluded.last_used_step,
               enabled = excluded.enabled",
            params![
                totp.user_id.as_bytes().as_slice(),
                totp.encrypted_secret.as_slice(),
                totp.last_used_step.map(u64_to_i64),
                i64::from(totp.enabled),
            ],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)
    }

    fn get_totp_credential(
        &self,
        user_id: UserId,
    ) -> Result<Option<TotpCredentialRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let row_opt = conn
            .query_row(
                "SELECT user_id, encrypted_secret, last_used_step, enabled
                 FROM clef_totp_credentials WHERE user_id = ?1",
                params![user_id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((uid_b, enc_secret, last_step, enabled)) = row_opt else {
            return Ok(None);
        };
        Ok(Some(TotpCredentialRecord {
            user_id: UserId::from_bytes(to_arr::<16>(&uid_b)?),
            encrypted_secret: enc_secret,
            last_used_step: last_step.map(i64_to_u64),
            enabled: enabled != 0,
        }))
    }

    fn update_totp_last_step(&self, user_id: UserId, step: u64) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.savepoint().map_err(map_sql_err)?;
        let changed = tx
            .execute(
                "UPDATE clef_totp_credentials SET last_used_step = ?2
                 WHERE user_id = ?1 AND (last_used_step IS NULL OR last_used_step < ?2)",
                params![user_id.as_bytes().as_slice(), u64_to_i64(step)],
            )
            .map_err(map_sql_err)?;
        if changed == 0 {
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM clef_totp_credentials WHERE user_id = ?1)",
                    params![user_id.as_bytes().as_slice()],
                    |row| row.get(0),
                )
                .map_err(map_sql_err)?;
            return Err(if exists {
                ClefError::TotpReplayDetected
            } else {
                ClefError::NotFound
            });
        }
        tx.commit().map_err(map_sql_err)
    }

    fn delete_totp_credential(&self, user_id: UserId, revision: u64) -> Result<bool, ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.savepoint().map_err(map_sql_err)?;
        let c1 = tx
            .execute(
                "DELETE FROM clef_totp_credentials WHERE user_id = ?1",
                params![user_id.as_bytes().as_slice()],
            )
            .map_err(map_sql_err)?;
        let c2 = tx
            .execute(
                "DELETE FROM clef_totp_recovery_codes WHERE user_id = ?1",
                params![user_id.as_bytes().as_slice()],
            )
            .map_err(map_sql_err)?;
        if c1 == 0 && c2 == 0 {
            return Ok(false);
        }
        advance_revision(&tx, user_id, revision)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(true)
    }

    fn replace_totp_recovery_codes(
        &self,
        user_id: UserId,
        code_hashes: &[[u8; 32]],
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        advance_revision(&tx, user_id, revision)?;
        tx.execute(
            "DELETE FROM clef_totp_recovery_codes WHERE user_id = ?1",
            params![user_id.as_bytes().as_slice()],
        )
        .map_err(map_sql_err)?;
        for hash in code_hashes {
            tx.execute(
                "INSERT INTO clef_totp_recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
                params![user_id.as_bytes().as_slice(), hash.as_slice()],
            )
            .map_err(map_sql_err)?;
        }
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn count_totp_recovery_codes(&self, user_id: UserId) -> Result<usize, ClefError> {
        let conn = self.lock_conn()?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM clef_totp_recovery_codes WHERE user_id = ?1",
                params![user_id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .map_err(map_sql_err)?;
        usize::try_from(count).map_err(|_| ClefError::Storage("negative count".to_owned()))
    }

    fn consume_totp_recovery_code(
        &self,
        user_id: UserId,
        code_hash: &[u8; 32],
    ) -> Result<bool, ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        let stored: Vec<Vec<u8>> = {
            let mut stmt = tx
                .prepare("SELECT code_hash FROM clef_totp_recovery_codes WHERE user_id = ?1")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map(params![user_id.as_bytes().as_slice()], |row| {
                    row.get::<_, Vec<u8>>(0)
                })
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(map_sql_err)?);
            }
            out
        };
        let mut matched: Option<Vec<u8>> = None;
        for item in stored {
            if item.len() == 32 && cantus_tonic::ct_eq(&item, code_hash) {
                matched = Some(item);
            }
        }
        let Some(hit) = matched else {
            tx.commit().map_err(map_sql_err)?;
            return Ok(false);
        };
        let deleted = tx
            .execute(
                "DELETE FROM clef_totp_recovery_codes WHERE user_id = ?1 AND code_hash = ?2",
                params![user_id.as_bytes().as_slice(), hit.as_slice()],
            )
            .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(deleted > 0)
    }

    fn save_passkey(
        &self,
        passkey: &PasskeyCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.savepoint().map_err(map_sql_err)?;
        tx.execute(
            "INSERT INTO clef_passkey_credentials (
                credential_id, user_id, rp_id, public_key, sign_count, prf_wrapped_umk, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                passkey.credential_id.as_slice(),
                passkey.user_id.as_bytes().as_slice(),
                passkey.rp_id.as_str(),
                passkey.public_key.as_bytes().as_slice(),
                i64::from(passkey.sign_count),
                passkey.prf_wrapped_umk.as_deref(),
                u64_to_i64(passkey.created_at_ms),
            ],
        )
        .map_err(map_sql_err)?;
        let owned: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM clef_passkey_credentials WHERE user_id = ?1",
                params![passkey.user_id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .map_err(map_sql_err)?;
        if i64_to_u64(owned) > MAX_PASSKEYS_PER_USER as u64 {
            return Err(ClefError::TooManyPasskeys);
        }
        advance_revision(&tx, passkey.user_id, revision)?;
        tx.commit().map_err(map_sql_err)
    }

    fn get_passkey(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyCredentialRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let row_opt = conn
            .query_row(
                "SELECT credential_id, user_id, rp_id, public_key, sign_count, prf_wrapped_umk, created_at_ms
                 FROM clef_passkey_credentials WHERE credential_id = ?1",
                params![credential_id],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<Vec<u8>>>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((cid, uid_b, rp_id, pk_b, count, prf_umk, created)) = row_opt else {
            return Ok(None);
        };
        Ok(Some(PasskeyCredentialRecord {
            credential_id: cid,
            user_id: UserId::from_bytes(to_arr::<16>(&uid_b)?),
            rp_id,
            public_key: VerifyingKey::from_bytes(to_arr::<32>(&pk_b)?),
            sign_count: u32_from_i64(count)?,
            prf_wrapped_umk: prf_umk,
            created_at_ms: i64_to_u64(created),
        }))
    }

    fn list_user_passkeys(
        &self,
        user_id: UserId,
    ) -> Result<Vec<PasskeyCredentialRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT credential_id, user_id, rp_id, public_key, sign_count, prf_wrapped_umk, created_at_ms
                 FROM clef_passkey_credentials WHERE user_id = ?1 ORDER BY created_at_ms ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![user_id.as_bytes().as_slice()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(map_sql_err)?;

        let mut out = Vec::new();
        for item in rows {
            let (cid, uid_b, rp_id, pk_b, count, prf_umk, created) = item.map_err(map_sql_err)?;
            out.push(PasskeyCredentialRecord {
                credential_id: cid,
                user_id: UserId::from_bytes(to_arr::<16>(&uid_b)?),
                rp_id,
                public_key: VerifyingKey::from_bytes(to_arr::<32>(&pk_b)?),
                sign_count: u32_from_i64(count)?,
                prf_wrapped_umk: prf_umk,
                created_at_ms: i64_to_u64(created),
            });
        }
        Ok(out)
    }

    fn update_passkey_sign_count(
        &self,
        credential_id: &[u8],
        new_count: u32,
    ) -> Result<bool, ClefError> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE clef_passkey_credentials SET sign_count = ?2
                 WHERE credential_id = ?1 AND sign_count < ?2",
                params![credential_id, i64::from(new_count)],
            )
            .map_err(map_sql_err)?;
        if changed > 0 {
            return Ok(true);
        }
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM clef_passkey_credentials WHERE credential_id = ?1)",
                params![credential_id],
                |row| row.get(0),
            )
            .map_err(map_sql_err)?;
        if exists {
            Ok(false)
        } else {
            Err(ClefError::NotFound)
        }
    }

    fn delete_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
        revision: u64,
    ) -> Result<bool, ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.savepoint().map_err(map_sql_err)?;
        let deleted = tx
            .execute(
                "DELETE FROM clef_passkey_credentials WHERE user_id = ?1 AND credential_id = ?2",
                params![user_id.as_bytes().as_slice(), credential_id],
            )
            .map_err(map_sql_err)?;
        if deleted == 0 {
            return Ok(false);
        }
        advance_revision(&tx, user_id, revision)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(true)
    }

    fn find_recovery_account(
        &self,
        locator: &[u8; 32],
    ) -> Result<Option<RecoveryAccount>, ClefError> {
        load_recovery_account(&*self.lock_conn()?, "locator", locator)
    }

    fn commit_recovery(
        &self,
        transition: &RecoveryTransition,
        now_ms: u64,
    ) -> Result<RecoveryReceipt, ClefError> {
        let id = transition.recovery.user_id.as_bytes().as_slice();
        let mut conn = self.lock_conn()?;
        // Take the write lock before reading, so another process can't get in between.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let current = load_recovery_account(&tx, "user_id", id)?.ok_or(ClefError::Unauthorized)?;
        let (user, receipt) = transition.plan(&current, now_ms)?;
        tx.execute(
            "UPDATE clef_users SET revision = ?2, session_generation = ?3 WHERE user_id = ?1",
            params![
                id,
                u64_to_i64(user.revision),
                u64_to_i64(user.session_generation)
            ],
        )
        .map_err(map_sql_err)?;
        update_password(&tx, &transition.credential)?;
        for table in [
            "clef_totp_credentials",
            "clef_totp_recovery_codes",
            "clef_passkey_credentials",
            "clef_login_challenges",
            "clef_opaque_challenges",
        ] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE user_id = ?1"),
                params![id],
            )
            .map_err(map_sql_err)?;
        }
        put_recovery(&tx, &transition.recovery, &receipt)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(receipt)
    }

    fn get_recovery_receipt(
        &self,
        operation_id: &[u8; 16],
    ) -> Result<Option<RecoveryReceipt>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT purpose, user_id, fingerprint, verifying_key, generation, committed_at_ms
                 FROM clef_recovery_receipts WHERE operation_id = ?1",
            )
            .map_err(map_sql_err)?;
        let mut rows = stmt
            .query(params![operation_id.as_slice()])
            .map_err(map_sql_err)?;
        let Some(row) = rows.next().map_err(map_sql_err)? else {
            return Ok(None);
        };
        let bytes = |i: usize| row.get::<_, Vec<u8>>(i).map_err(map_sql_err);
        Ok(Some(RecoveryReceipt {
            operation_id: *operation_id,
            purpose: purpose_from_i64(row.get(0).map_err(map_sql_err)?)?,
            user_id: UserId::from_bytes(to_arr(&bytes(1)?)?),
            fingerprint: to_arr(&bytes(2)?)?,
            verifying_key: VerifyingKey::from_bytes(to_arr(&bytes(3)?)?),
            generation: i64_to_u64(row.get(4).map_err(map_sql_err)?),
            committed_at_ms: i64_to_u64(row.get(5).map_err(map_sql_err)?),
        }))
    }

    fn list_security_events(&self, user_id: UserId) -> Result<Vec<SecurityEvent>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT purpose, at_ms FROM clef_security_events
                 WHERE user_id = ?1 ORDER BY generation",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![user_id.as_bytes().as_slice()], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })
            .map_err(map_sql_err)?;
        rows.map(|row| {
            let (purpose, at) = row.map_err(map_sql_err)?;
            Ok(SecurityEvent {
                purpose: purpose_from_i64(purpose)?,
                at_ms: i64_to_u64(at),
            })
        })
        .collect()
    }

    fn save_challenge(
        &self,
        challenge: &LoginChallenge,
        client_tag_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        make_challenge_room(
            &tx,
            "clef_login_challenges",
            challenge.user_id,
            client_tag_hash,
            now_ms,
        )?;
        tx.execute(
            "INSERT INTO clef_login_challenges (
                challenge_id, user_id, opus_id, octave_id, pw_salt,
                argon2_memory_kib, argon2_iterations, argon2_lanes, server_nonce, expires_at_ms,
                client_tag_hash, session_generation
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                challenge.challenge_id.as_slice(),
                challenge.user_id.as_bytes().as_slice(),
                challenge.opus_id.as_bytes().as_slice(),
                challenge.octave_id.as_bytes().as_slice(),
                challenge.pw_salt.as_slice(),
                i64::from(challenge.argon2_params.memory_kib),
                i64::from(challenge.argon2_params.iterations),
                i64::from(challenge.argon2_params.lanes),
                challenge.server_nonce.as_slice(),
                u64_to_i64(challenge.expires_at_ms),
                client_tag_hash.map(<[u8; 32]>::as_slice),
                u64_to_i64(challenge.session_generation),
            ],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn take_challenge(&self, challenge_id: &[u8; 16]) -> Result<Option<LoginChallenge>, ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        let row_opt = tx
            .query_row(
                "SELECT challenge_id, user_id, opus_id, octave_id, pw_salt,
                        argon2_memory_kib, argon2_iterations, argon2_lanes, server_nonce, expires_at_ms,
                        session_generation
                 FROM clef_login_challenges WHERE challenge_id = ?1",
                params![challenge_id.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, Vec<u8>>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, i64>(10)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((cid, uid, oid, oct, salt, mem, iter, lanes, nonce, exp, generation)) = row_opt
        else {
            return Ok(None);
        };
        tx.execute(
            "DELETE FROM clef_login_challenges WHERE challenge_id = ?1",
            params![challenge_id.as_slice()],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;

        Ok(Some(LoginChallenge {
            challenge_id: to_arr::<16>(&cid)?,
            user_id: UserId::from_bytes(to_arr::<16>(&uid)?),
            opus_id: OpusId::from_bytes(to_arr::<16>(&oid)?),
            octave_id: OctaveId::from_bytes(to_arr::<16>(&oct)?),
            pw_salt: to_arr::<16>(&salt)?,
            argon2_params: Argon2Params {
                memory_kib: u32_from_i64(mem)?,
                iterations: u32_from_i64(iter)?,
                lanes: u32_from_i64(lanes)?,
            },
            server_nonce: to_arr::<32>(&nonce)?,
            session_generation: i64_to_u64(generation),
            expires_at_ms: i64_to_u64(exp),
        }))
    }

    fn save_opaque_challenge(
        &self,
        challenge: &StoredOpaqueChallenge,
        client_tag_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        make_challenge_room(
            &tx,
            "clef_opaque_challenges",
            challenge.user_id,
            client_tag_hash,
            now_ms,
        )?;

        tx.execute(
            "INSERT INTO clef_opaque_challenges (
                challenge_id, user_id, opus_id, octave_id, opaque_state, expires_at_ms,
                client_tag_hash, session_generation
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                challenge.challenge_id.as_slice(),
                challenge.user_id.as_bytes().as_slice(),
                challenge.opus_id.as_bytes().as_slice(),
                challenge.octave_id.as_bytes().as_slice(),
                challenge.sealed_state.as_slice(),
                u64_to_i64(challenge.expires_at_ms),
                client_tag_hash.map(<[u8; 32]>::as_slice),
                u64_to_i64(challenge.session_generation),
            ],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn take_opaque_challenge(
        &self,
        challenge_id: &[u8; 16],
    ) -> Result<Option<StoredOpaqueChallenge>, ClefError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;
        let row_opt = tx
            .query_row(
                "SELECT challenge_id, user_id, opus_id, octave_id, opaque_state, expires_at_ms,
                        session_generation
                 FROM clef_opaque_challenges WHERE challenge_id = ?1",
                params![challenge_id.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((cid, uid, oid, oct, state_b, exp, generation)) = row_opt else {
            return Ok(None);
        };
        tx.execute(
            "DELETE FROM clef_opaque_challenges WHERE challenge_id = ?1",
            params![challenge_id.as_slice()],
        )
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;

        Ok(Some(StoredOpaqueChallenge {
            challenge_id: to_arr::<16>(&cid)?,
            user_id: UserId::from_bytes(to_arr::<16>(&uid)?),
            opus_id: OpusId::from_bytes(to_arr::<16>(&oid)?),
            octave_id: OctaveId::from_bytes(to_arr::<16>(&oct)?),
            sealed_state: state_b,
            session_generation: i64_to_u64(generation),
            expires_at_ms: i64_to_u64(exp),
        }))
    }

    fn save_group_with_event(
        &self,
        group: &GroupRecord,
        members: &[UserId],
        event: &SignedRosterEvent,
    ) -> Result<(), ClefError> {
        let event_bytes = event.to_bytes()?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;

        tx.execute(
            "INSERT INTO clef_groups (group_id, opus_id, octave_id, admin_verifying_key, current_epoch, encrypted_metadata, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                group.group_id.as_bytes().as_slice(),
                group.opus_id.as_bytes().as_slice(),
                group.octave_id.as_bytes().as_slice(),
                group.admin_verifying_key.as_bytes().as_slice(),
                i64::from(group.current_epoch),
                group.encrypted_metadata.as_slice(),
                u64_to_i64(group.created_at_ms),
            ],
        )
        .map_err(map_sql_err)?;

        for member in members {
            tx.execute(
                "INSERT INTO clef_group_members (group_id, user_id) VALUES (?1, ?2)",
                params![
                    group.group_id.as_bytes().as_slice(),
                    member.as_bytes().as_slice(),
                ],
            )
            .map_err(map_sql_err)?;
        }

        tx.execute(
            "INSERT INTO clef_roster_events (group_id, seq, event_bytes) VALUES (?1, ?2, ?3)",
            params![
                event.group_id.as_bytes().as_slice(),
                u64_to_i64(event.seq),
                event_bytes.as_slice(),
            ],
        )
        .map_err(map_sql_err)?;

        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn get_group(&self, group_id: GroupId) -> Result<Option<GroupRecord>, ClefError> {
        let conn = self.lock_conn()?;
        let row_opt = conn
            .query_row(
                "SELECT group_id, opus_id, octave_id, admin_verifying_key, current_epoch, encrypted_metadata, created_at_ms
                 FROM clef_groups WHERE group_id = ?1",
                params![group_id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sql_err)?;

        let Some((gid, oid, oct, vk, epoch, meta, created)) = row_opt else {
            return Ok(None);
        };
        Ok(Some(GroupRecord {
            group_id: GroupId::from_bytes(to_arr::<16>(&gid)?),
            opus_id: OpusId::from_bytes(to_arr::<16>(&oid)?),
            octave_id: OctaveId::from_bytes(to_arr::<16>(&oct)?),
            admin_verifying_key: VerifyingKey::from_bytes(to_arr::<32>(&vk)?),
            current_epoch: u32_from_i64(epoch)?,
            encrypted_metadata: meta,
            created_at_ms: i64_to_u64(created),
        }))
    }

    fn list_user_groups(&self, user_id: UserId) -> Result<Vec<GroupId>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT group_id FROM clef_group_members WHERE user_id = ?1 ORDER BY group_id ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![user_id.as_bytes().as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .map_err(map_sql_err)?;

        let mut out = Vec::new();
        for item in rows {
            let gid_b = item.map_err(map_sql_err)?;
            out.push(GroupId::from_bytes(to_arr::<16>(&gid_b)?));
        }
        Ok(out)
    }

    fn list_group_members(&self, group_id: GroupId) -> Result<Vec<UserId>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT user_id FROM clef_group_members WHERE group_id = ?1 ORDER BY user_id ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![group_id.as_bytes().as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .map_err(map_sql_err)?;

        let mut out = Vec::new();
        for item in rows {
            let uid_b = item.map_err(map_sql_err)?;
            out.push(UserId::from_bytes(to_arr::<16>(&uid_b)?));
        }
        Ok(out)
    }

    fn commit_roster_event(
        &self,
        group_id: GroupId,
        new_epoch: u32,
        members: &[UserId],
        event: &SignedRosterEvent,
    ) -> Result<(), ClefError> {
        let event_bytes = event.to_bytes()?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_sql_err)?;

        let updated = tx
            .execute(
                "UPDATE clef_groups SET current_epoch = ?2 WHERE group_id = ?1",
                params![group_id.as_bytes().as_slice(), i64::from(new_epoch)],
            )
            .map_err(map_sql_err)?;
        if updated == 0 {
            return Err(ClefError::NotFound);
        }

        tx.execute(
            "DELETE FROM clef_group_members WHERE group_id = ?1",
            params![group_id.as_bytes().as_slice()],
        )
        .map_err(map_sql_err)?;
        for member in members {
            tx.execute(
                "INSERT INTO clef_group_members (group_id, user_id) VALUES (?1, ?2)",
                params![group_id.as_bytes().as_slice(), member.as_bytes().as_slice()],
            )
            .map_err(map_sql_err)?;
        }

        tx.execute(
            "INSERT INTO clef_roster_events (group_id, seq, event_bytes) VALUES (?1, ?2, ?3)",
            params![
                event.group_id.as_bytes().as_slice(),
                u64_to_i64(event.seq),
                event_bytes.as_slice(),
            ],
        )
        .map_err(map_sql_err)?;

        tx.commit().map_err(map_sql_err)?;
        Ok(())
    }

    fn list_roster_events(&self, group_id: GroupId) -> Result<Vec<SignedRosterEvent>, ClefError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT event_bytes FROM clef_roster_events WHERE group_id = ?1 ORDER BY seq ASC",
            )
            .map_err(map_sql_err)?;
        let rows = stmt
            .query_map(params![group_id.as_bytes().as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .map_err(map_sql_err)?;

        let mut out = Vec::new();
        for item in rows {
            let raw = item.map_err(map_sql_err)?;
            out.push(SignedRosterEvent::from_bytes(&raw)?);
        }
        Ok(out)
    }
}
