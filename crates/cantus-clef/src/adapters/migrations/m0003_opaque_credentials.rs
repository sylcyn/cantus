//! Migration `3`: RFC 9807 `OPAQUE` credential records (`opaque_record`) and short-lived
//! server login challenge state (`clef_opaque_challenges`).

use cantus_tonic::migration::{ColumnType, MigrationBuilder, MigrationSpec};

/// Migration specification `3`: `OPAQUE` credential record column and challenge table.
pub const SPEC: MigrationSpec = MigrationSpec {
    version: 3,
    name: "m0003_opaque_credentials",
    up,
    down: Some(down),
};

/// Adds `opaque_record` to `clef_password_credentials` and creates `clef_opaque_challenges`.
pub fn up(m: &mut MigrationBuilder) {
    m.add_column(
        "clef_password_credentials",
        "opaque_record",
        ColumnType::Blob,
        |c| {
            c.nullable();
        },
    );

    m.create_table("clef_opaque_challenges", |t| {
        t.blob("challenge_id").primary_key();
        t.blob("user_id").not_null();
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("opaque_state").not_null();
        t.int64("expires_at_ms").not_null();
    });
}

/// Drops `clef_opaque_challenges` and removes `opaque_record` from `clef_password_credentials`.
pub fn down(m: &mut MigrationBuilder) {
    m.drop_table("clef_opaque_challenges");
    m.drop_column("clef_password_credentials", "opaque_record");
}
