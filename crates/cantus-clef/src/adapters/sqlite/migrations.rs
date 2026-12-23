//! Component-namespaced SQLite migration runner executing pure-Rust [`MigrationSpec`]s.
//!
//! Tracks applied migrations in `_cantus_migrations(component, version, name, checksum)` so
//! `cantus-clef`, `cantus-cadence`, and downstream app tables coexist cleanly in one database.

use cantus_fermata::blake3_hash;
use cantus_tonic::migration::{
    MigrationReport, MigrationSpec, MigrationStatus, SqlDialect, migration_history_table_sql,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::adapters::migrations::{MIGRATION_COMPONENT, MIGRATIONS};
use crate::error::ClefError;

/// Configures SQLite durability/concurrency PRAGMAs and creates `_cantus_migrations`.
pub fn ensure_migration_infrastructure(conn: &Connection) -> Result<(), ClefError> {
    // FULL, because an owner deletes the old recovery file once told that the new one works.
    // NORMAL could lose that commit in a power failure.
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;

    conn.execute_batch(migration_history_table_sql(SqlDialect::Sqlite))
        .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;
    Ok(())
}

/// Applies all pending `cantus-clef` migrations to `conn` and verifies `BLAKE3` checksums.
pub fn run_migrations(conn: &mut Connection) -> Result<(), ClefError> {
    apply_component_migrations(conn, MIGRATION_COMPONENT, MIGRATIONS)
}

/// Inspects migration status (`Pending`, `Applied`, or `ChecksumMismatch`) for `component`
/// without mutating the database.
pub fn inspect_component_migrations(
    conn: &Connection,
    component: &str,
    specs: &[MigrationSpec],
) -> Result<Vec<MigrationReport>, ClefError> {
    if component.is_empty() {
        return Err(ClefError::MigrationFailed(
            "migration component name cannot be empty".to_owned(),
        ));
    }

    let table_exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_cantus_migrations'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;

    let mut reports = Vec::with_capacity(specs.len());
    for spec in specs {
        let status = if table_exists.is_none() {
            MigrationStatus::Pending
        } else {
            let rendered_sql = spec
                .render_up(SqlDialect::Sqlite)
                .map_err(|e| ClefError::MigrationFailed(format!("{}: {e}", spec.name)))?;
            let checksum = blake3_hash(rendered_sql.as_bytes());
            let version = i64::from(spec.version);

            let existing: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT checksum FROM _cantus_migrations WHERE component = ?1 AND version = ?2",
                    params![component, version],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;

            match existing {
                None => MigrationStatus::Pending,
                Some(stored) if stored.as_slice() == checksum.as_slice() => {
                    MigrationStatus::Applied
                }
                Some(_) => MigrationStatus::ChecksumMismatch,
            }
        };

        reports.push(MigrationReport {
            component: component.to_owned(),
            version: spec.version,
            name: spec.name,
            status,
        });
    }

    Ok(reports)
}

/// Applies pending pure-Rust [`MigrationSpec`]s for any named `component` (reusable by apps
/// sharing the same SQLite database file).
pub fn apply_component_migrations(
    conn: &mut Connection,
    component: &str,
    specs: &[MigrationSpec],
) -> Result<(), ClefError> {
    if component.is_empty() {
        return Err(ClefError::MigrationFailed(
            "migration component name cannot be empty".to_owned(),
        ));
    }
    let mut prev_version: u32 = 0;
    for spec in specs {
        if spec.version == 0 || spec.version <= prev_version {
            return Err(ClefError::MigrationFailed(format!(
                "migration versions for {component} must be strictly increasing positive integers"
            )));
        }
        prev_version = spec.version;
    }

    ensure_migration_infrastructure(conn)?;

    for spec in specs {
        let rendered_sql = spec
            .render_up(SqlDialect::Sqlite)
            .map_err(|e| ClefError::MigrationFailed(format!("{}: {e}", spec.name)))?;
        let checksum = blake3_hash(rendered_sql.as_bytes());
        let version = i64::from(spec.version);

        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT checksum FROM _cantus_migrations WHERE component = ?1 AND version = ?2",
                params![component, version],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;

        if let Some(applied_checksum) = existing {
            if applied_checksum.as_slice() != checksum.as_slice() {
                return Err(ClefError::MigrationFailed(format!(
                    "checksum mismatch for {component} migration {} ({})",
                    spec.version, spec.name
                )));
            }
            continue;
        }

        let tx = conn
            .transaction()
            .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;
        tx.execute_batch(&rendered_sql)
            .map_err(|e| ClefError::MigrationFailed(format!("{component}/{}: {e}", spec.name)))?;
        tx.execute(
            "INSERT INTO _cantus_migrations (component, version, name, checksum)
             VALUES (?1, ?2, ?3, ?4)",
            params![component, version, spec.name, checksum.as_slice()],
        )
        .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;
        tx.commit()
            .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;
    }

    Ok(())
}

/// Rolls back the highest applied migration for `component` using its `down()` specification.
pub fn rollback_last_component_migration(
    conn: &mut Connection,
    component: &str,
    specs: &[MigrationSpec],
) -> Result<Option<u32>, ClefError> {
    ensure_migration_infrastructure(conn)?;

    let latest: Option<i64> = conn
        .query_row(
            "SELECT MAX(version) FROM _cantus_migrations WHERE component = ?1",
            params![component],
            |row| row.get(0),
        )
        .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;

    let Some(latest_ver) = latest else {
        return Ok(None);
    };
    let latest_u32 = u32::try_from(latest_ver)
        .map_err(|_| ClefError::MigrationFailed(format!("invalid stored version {latest_ver}")))?;

    let spec = specs
        .iter()
        .find(|s| s.version == latest_u32)
        .ok_or_else(|| {
            ClefError::MigrationFailed(format!(
                "no migration spec found to roll back {component} v{latest_u32}"
            ))
        })?;

    let down_sql = spec
        .render_down(SqlDialect::Sqlite)
        .map_err(|e| ClefError::MigrationFailed(format!("{}: {e}", spec.name)))?
        .ok_or_else(|| {
            ClefError::MigrationFailed(format!(
                "{component}/{} does not define a down() rollback",
                spec.name
            ))
        })?;

    let tx = conn
        .transaction()
        .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;
    tx.execute_batch(&down_sql)
        .map_err(|e| ClefError::MigrationFailed(format!("{component}/{}: {e}", spec.name)))?;
    tx.execute(
        "DELETE FROM _cantus_migrations WHERE component = ?1 AND version = ?2",
        params![component, latest_ver],
    )
    .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;
    tx.commit()
        .map_err(|e| ClefError::MigrationFailed(e.to_string()))?;

    Ok(Some(latest_u32))
}
