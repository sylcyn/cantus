//! Migration v2 for `cantus-cadence`: persistent quarantine for unopenable/clock-skewed remote
//! ops (allowing automatic retry once rotated keys or clock catch-up arrive) and a durable queue
//! for blind-relay `ShredRecord` op purges.

use cantus_tonic::migration::{ColumnType, MigrationBuilder, MigrationSpec};

/// Migration specification `v2` (`m0002_quarantine_and_pending_purges`).
pub const SPEC: MigrationSpec = MigrationSpec {
    version: 2,
    name: "m0002_quarantine_and_pending_purges",
    up,
    down: Some(down),
};

fn up(m: &mut MigrationBuilder) {
    m.add_column("cadence_ops", "is_shred", ColumnType::Bool, |c| {
        c.not_null().default_bool(false);
    });

    m.create_table("cadence_quarantined_ops", |t| {
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("op_id").not_null();
        t.blob("record_id").not_null();
        t.blob("device_id").not_null();
        t.blob("hlc").not_null();
        t.int64("server_seq").nullable();
        t.blob("fermata_envelope").not_null();
        t.bool("is_shred").not_null().default_bool(false);
        t.text("reason").not_null();
        t.int64("quarantined_at_ms").not_null();
        t.primary_key(&["opus_id", "octave_id", "op_id"]);
    });

    m.create_table("cadence_pending_purges", |t| {
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("record_id").not_null();
        t.blob("keep_op_id").not_null();
        t.primary_key(&["opus_id", "octave_id", "record_id"]);
    });
}

fn down(m: &mut MigrationBuilder) {
    m.drop_table("cadence_pending_purges");
    m.drop_table("cadence_quarantined_ops");
    m.drop_column("cadence_ops", "is_shred");
}
