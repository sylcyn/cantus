//! Migration `2`: account lifecycle session revocation watermark and Apple-style single-use
//! TOTP recovery code hashes (`clef_totp_recovery_codes`).

use cantus_core::migration::{ColumnType, MigrationBuilder, MigrationSpec, OnDelete};

/// Migration specification `2`: session revocation watermark and TOTP recovery codes.
pub const SPEC: MigrationSpec = MigrationSpec {
    version: 2,
    name: "m0002_lifecycle_and_recovery_codes",
    up,
    down: Some(down),
};

/// Adds `min_token_issued_at_ms` to `clef_users` and creates `clef_totp_recovery_codes`.
pub fn up(m: &mut MigrationBuilder) {
    m.add_column(
        "clef_users",
        "min_token_issued_at_ms",
        ColumnType::Int64,
        |c| {
            c.not_null().default_int(0);
        },
    );

    m.create_table("clef_totp_recovery_codes", |t| {
        t.blob("user_id")
            .not_null()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.blob("code_hash").not_null();
        t.primary_key(&["user_id", "code_hash"]);
    });
}

/// Drops `clef_totp_recovery_codes` and removes `min_token_issued_at_ms` from `clef_users`.
pub fn down(m: &mut MigrationBuilder) {
    m.drop_table("clef_totp_recovery_codes");
    m.drop_column("clef_users", "min_token_issued_at_ms");
}
