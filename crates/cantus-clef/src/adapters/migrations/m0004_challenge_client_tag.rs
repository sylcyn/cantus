//! Migration `4`: records the (hashed) client tag that created each login challenge so bounded
//! challenge tables only ever evict a client's own challenges, never another client's.

use cantus_tonic::migration::{ColumnType, MigrationBuilder, MigrationSpec};

/// Migration specification `4`: nullable `client_tag_hash` on both login challenge tables.
pub const SPEC: MigrationSpec = MigrationSpec {
    version: 4,
    name: "m0004_challenge_client_tag",
    up,
    down: Some(down),
};

/// Adds `client_tag_hash` and lookup/expiry indexes to `clef_login_challenges` and
/// `clef_opaque_challenges` (`NULL` for challenges issued without a client tag, e.g. embedded Mode 1).
pub fn up(m: &mut MigrationBuilder) {
    m.add_column(
        "clef_login_challenges",
        "client_tag_hash",
        ColumnType::Blob,
        |c| {
            c.nullable();
        },
    );
    m.add_column(
        "clef_opaque_challenges",
        "client_tag_hash",
        ColumnType::Blob,
        |c| {
            c.nullable();
        },
    );
    m.create_index(
        "idx_clef_login_challenges_expires",
        "clef_login_challenges",
        &["expires_at_ms"],
    );
    m.create_index(
        "idx_clef_login_challenges_pair",
        "clef_login_challenges",
        &["user_id", "client_tag_hash", "expires_at_ms"],
    );
    m.create_index(
        "idx_clef_opaque_challenges_expires",
        "clef_opaque_challenges",
        &["expires_at_ms"],
    );
    m.create_index(
        "idx_clef_opaque_challenges_pair",
        "clef_opaque_challenges",
        &["user_id", "client_tag_hash", "expires_at_ms"],
    );
}

/// Drops the challenge indexes and removes `client_tag_hash` from both login challenge tables.
pub fn down(m: &mut MigrationBuilder) {
    m.drop_index("idx_clef_opaque_challenges_pair");
    m.drop_index("idx_clef_opaque_challenges_expires");
    m.drop_index("idx_clef_login_challenges_pair");
    m.drop_index("idx_clef_login_challenges_expires");
    m.drop_column("clef_opaque_challenges", "client_tag_hash");
    m.drop_column("clef_login_challenges", "client_tag_hash");
}
