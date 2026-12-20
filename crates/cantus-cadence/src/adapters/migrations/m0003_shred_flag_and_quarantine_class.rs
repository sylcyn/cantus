//! Migration v3 for `cantus-cadence`: the relay-visible `is_shred` flag on stored and quarantined
//! op envelopes, and the `evictable` class of quarantined envelopes.
//!
//! Existing rows default to `false` for every new column. An op stored before this migration
//! that is in fact a `ShredRecord` therefore keeps `is_shred = false`; it was sealed without the
//! flag in its AAD and still opens that way.

use cantus_tonic::migration::{ColumnType, MigrationBuilder, MigrationSpec};

/// Migration specification `v3` (`m0003_shred_flag_and_quarantine_class`).
pub const SPEC: MigrationSpec = MigrationSpec {
    version: 3,
    name: "m0003_shred_flag_and_quarantine_class",
    up,
    down: Some(down),
};

fn up(m: &mut MigrationBuilder) {
    m.add_column("cadence_ops", "is_shred", ColumnType::Bool, |c| {
        c.not_null().default_bool(false);
    });
    m.add_column(
        "cadence_quarantined_ops",
        "is_shred",
        ColumnType::Bool,
        |c| {
            c.not_null().default_bool(false);
        },
    );
    m.add_column(
        "cadence_quarantined_ops",
        "evictable",
        ColumnType::Bool,
        |c| {
            c.not_null().default_bool(false);
        },
    );
}

fn down(m: &mut MigrationBuilder) {
    m.drop_column("cadence_quarantined_ops", "evictable");
    m.drop_column("cadence_quarantined_ops", "is_shred");
    m.drop_column("cadence_ops", "is_shred");
}
