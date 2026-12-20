//! Pure-Rust, dialect-agnostic schema migrations owned by `cantus-clef`.
//!
//! All tables are strictly prefixed with `clef_` and tracked under component `"cantus-clef"` in
//! `_cantus_migrations(component, version)` so `cantus-clef` can safely share a database with
//! `cantus-cadence` and downstream application tables without naming collisions.

pub mod m0001_init;
pub mod m0002_lifecycle_and_recovery_codes;
pub mod m0003_opaque_credentials;
pub mod m0004_challenge_client_tag;

use core::fmt::Write;

use cantus_tonic::TonicError;
use cantus_tonic::migration::{MigrationSpec, SchemaSnapshot, SqlDialect};

/// Component key recorded in `_cantus_migrations(component, version)`.
pub const MIGRATION_COMPONENT: &str = "cantus-clef";

/// Ordered list of all `cantus-clef` schema migrations.
pub const MIGRATIONS: &[MigrationSpec] = &[
    m0001_init::SPEC,
    m0002_lifecycle_and_recovery_codes::SPEC,
    m0003_opaque_credentials::SPEC,
    m0004_challenge_client_tag::SPEC,
];

/// Computes the live [`SchemaSnapshot`] for `cantus-clef` by replaying [`MIGRATIONS`].
pub fn schema_snapshot() -> Result<SchemaSnapshot, TonicError> {
    SchemaSnapshot::from_migrations(MIGRATIONS)
}

/// Renders the complete forward DDL script for `cantus-clef` in `dialect` (dry-run / inspection).
pub fn preview_full_sql(dialect: SqlDialect) -> Result<String, TonicError> {
    let mut out = String::new();
    for spec in MIGRATIONS {
        let _ = writeln!(out, "-- {}: {}", spec.version, spec.name);
        out.push_str(&spec.render_up(dialect)?);
        out.push('\n');
    }
    Ok(out)
}
