//! Initial `cantus-cadence` schema (`cadence_*` prefixed tables).

use cantus_tonic::migration::{MigrationBuilder, MigrationSpec};

/// Migration specification `1`: initial `cantus-cadence` encrypted sync & blob schema.
pub const SPEC: MigrationSpec = MigrationSpec {
    version: 1,
    name: "m0001_init",
    up,
    down: Some(down),
};

/// Creates all `cadence_*` tables and secondary indexes.
pub fn up(m: &mut MigrationBuilder) {
    m.create_table("cadence_ops", |t| {
        t.blob("op_id").primary_key();
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("record_id").not_null();
        t.blob("device_id").not_null();
        t.blob("hlc_bytes").not_null();
        t.blob("fermata_envelope").not_null();
        t.int64("server_seq").nullable();
        t.bool("is_shred").not_null().default_bool(false);
    });
    m.create_index(
        "idx_cadence_ops_scope_hlc",
        "cadence_ops",
        &["opus_id", "octave_id", "hlc_bytes"],
    );
    m.create_index("idx_cadence_ops_record", "cadence_ops", &["record_id"]);

    m.create_table("cadence_records", |t| {
        t.blob("record_id").primary_key();
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.text("collection").not_null();
        t.blob("trashed_at_hlc").nullable();
        t.bool("shredded").not_null().default_bool(false);
        t.blob("updated_at_hlc").not_null();
        t.blob("fermata_snapshot").not_null();
    });
    m.create_index(
        "idx_cadence_records_scope_col",
        "cadence_records",
        &["opus_id", "octave_id", "collection"],
    );

    m.create_table("cadence_sync_cursors", |t| {
        t.text("cursor_key").primary_key();
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.int64("last_server_seq").not_null().default_int(0);
    });

    m.create_table("cadence_blobs", |t| {
        t.blob("chunk_hash").primary_key();
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("fermata_envelope").not_null();
    });

    m.create_table("cadence_quarantined_ops", |t| {
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("op_id").not_null();
        t.blob("record_id").not_null();
        t.blob("device_id").not_null();
        t.blob("hlc").not_null();
        t.int64("server_seq").nullable();
        t.bool("is_shred").not_null().default_bool(false);
        t.blob("fermata_envelope").not_null();
        t.bool("evictable").not_null().default_bool(false);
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

/// Drops all `cadence_*` tables and indexes cleanly.
pub fn down(m: &mut MigrationBuilder) {
    m.drop_table("cadence_pending_purges");
    m.drop_table("cadence_quarantined_ops");
    m.drop_table("cadence_blobs");
    m.drop_table("cadence_sync_cursors");
    m.drop_index("idx_cadence_records_scope_col");
    m.drop_table("cadence_records");
    m.drop_index("idx_cadence_ops_record");
    m.drop_index("idx_cadence_ops_scope_hlc");
    m.drop_table("cadence_ops");
}
