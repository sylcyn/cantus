//! Pure-Rust, dialect-agnostic schema migrations owned by `cantus-cadence`.
//!
//! All tables are strictly prefixed `cadence_*` and tracked under component `"cantus-cadence"` in
//! `_cantus_migrations(component, version)` so `cantus-cadence`, `cantus-clef`, and downstream app
//! tables share a single SQLite (or future PostgreSQL) database with zero collisions.

pub mod m0001_init;
pub mod m0002_quarantine_and_pending_purges;
pub mod m0003_shred_flag_and_quarantine_class;

use core::fmt::Write;

use cantus_tonic::TonicError;
use cantus_tonic::migration::{MigrationSpec, SchemaSnapshot, SqlDialect};

/// Component key recorded in `_cantus_migrations(component, version)`.
pub const MIGRATION_COMPONENT: &str = "cantus-cadence";

/// Ordered list of all `cantus-cadence` schema migrations.
pub const MIGRATIONS: &[MigrationSpec] = &[
    m0001_init::SPEC,
    m0002_quarantine_and_pending_purges::SPEC,
    m0003_shred_flag_and_quarantine_class::SPEC,
];

/// Computes the live [`SchemaSnapshot`] for `cantus-cadence` by replaying [`MIGRATIONS`].
pub fn schema_snapshot() -> Result<SchemaSnapshot, TonicError> {
    SchemaSnapshot::from_migrations(MIGRATIONS)
}

/// Renders the complete forward DDL script for `cantus-cadence` in `dialect`.
pub fn preview_full_sql(dialect: SqlDialect) -> Result<String, TonicError> {
    let mut out = String::new();
    for spec in MIGRATIONS {
        let _ = writeln!(out, "-- {}: {}", spec.version, spec.name);
        out.push_str(&spec.render_up(dialect)?);
        out.push('\n');
    }
    Ok(out)
}
