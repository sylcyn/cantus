//! Initial `cantus-clef` schema (`clef_*` prefixed tables, zero plaintext credentials/attributes).

use cantus_tonic::migration::{MigrationBuilder, MigrationSpec, OnDelete};

/// Migration specification `1`: initial `cantus-clef` identity schema.
pub const SPEC: MigrationSpec = MigrationSpec {
    version: 1,
    name: "m0001_init",
    up,
    down: Some(down),
};

/// Creates all `clef_*` tables and secondary indexes.
pub fn up(m: &mut MigrationBuilder) {
    create_hierarchy_tables(m);
    create_credential_tables(m);
    create_recovery_tables(m);
    create_challenge_tables(m);
    create_group_tables(m);
}

fn create_hierarchy_tables(m: &mut MigrationBuilder) {
    m.create_table("clef_opuses", |t| {
        t.blob("opus_id").primary_key();
        t.blob("authority_verifying_key").not_null();
        t.blob("encrypted_metadata").not_null();
        t.int64("created_at_ms").not_null();
    });

    m.create_table("clef_octaves", |t| {
        t.blob("octave_id").primary_key();
        t.blob("opus_id")
            .not_null()
            .references("clef_opuses", "opus_id", OnDelete::Cascade);
        t.blob("escrow_x25519_pk").nullable();
        t.blob("escrow_mlkem_ek").nullable();
        t.blob("encrypted_metadata").not_null();
        t.int64("created_at_ms").not_null();
    });
    m.create_index("idx_clef_octaves_opus", "clef_octaves", &["opus_id"]);

    m.create_table("clef_users", |t| {
        t.blob("user_id").primary_key();
        t.blob("opus_id")
            .not_null()
            .references("clef_opuses", "opus_id", OnDelete::Cascade);
        t.blob("octave_id")
            .not_null()
            .references("clef_octaves", "octave_id", OnDelete::Restrict);
        t.blob("username_lookup_hash").not_null();
        t.blob("enc_x25519_pk").not_null();
        t.blob("enc_mlkem_ek").not_null();
        t.blob("signing_verifying_key").not_null();
        t.blob("encrypted_profile").not_null();
        t.blob("recovery_wrapped_umk").not_null();
        t.bool("disabled").not_null().default_bool(false);
        t.int64("created_at_ms").not_null();
        t.int64("min_token_issued_at_ms").not_null().default_int(0);
        t.int64("revision").not_null().default_int(0);
        t.int64("session_generation").not_null().default_int(0);
        t.unique(&["opus_id", "username_lookup_hash"]);
    });
}

fn create_credential_tables(m: &mut MigrationBuilder) {
    m.create_table("clef_password_credentials", |t| {
        t.blob("user_id")
            .primary_key()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.int64("argon2_memory_kib").not_null();
        t.int64("argon2_iterations").not_null();
        t.int64("argon2_lanes").not_null();
        t.blob("opaque_record").not_null();
        t.blob("encrypted_umk").not_null();
        t.int64("credential_version").not_null();
    });

    m.create_table("clef_totp_credentials", |t| {
        t.blob("user_id")
            .primary_key()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.blob("encrypted_secret").not_null();
        t.int64("last_used_step").nullable();
        t.bool("enabled").not_null().default_bool(false);
    });

    m.create_table("clef_passkey_credentials", |t| {
        t.blob("credential_id").primary_key();
        t.blob("user_id")
            .not_null()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.text("rp_id").not_null();
        t.blob("public_key").not_null();
        t.int64("sign_count").not_null().default_int(0);
        t.blob("prf_wrapped_umk").nullable();
        t.int64("created_at_ms").not_null();
    });
    m.create_index(
        "idx_clef_passkeys_user",
        "clef_passkey_credentials",
        &["user_id"],
    );

    m.create_table("clef_totp_recovery_codes", |t| {
        t.blob("user_id")
            .not_null()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.blob("code_hash").not_null();
        t.primary_key(&["user_id", "code_hash"]);
    });
}

fn create_recovery_tables(m: &mut MigrationBuilder) {
    m.create_table("clef_recovery", |t| {
        t.blob("user_id")
            .primary_key()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.blob("locator").not_null();
        t.int64("generation").not_null();
        t.blob("verifying_key").not_null();
        t.blob("envelope").not_null();
        t.blob("operation_id").not_null();
        t.unique(&["locator"]);
    });

    // The receipt outlives the recovery key it installed.
    m.create_table("clef_recovery_receipts", |t| {
        t.blob("operation_id").primary_key();
        t.int64("purpose").not_null();
        t.blob("user_id")
            .not_null()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.blob("fingerprint").not_null();
        t.blob("verifying_key").not_null();
        t.int64("generation").not_null();
        t.int64("committed_at_ms").not_null();
    });
    m.create_index(
        "idx_clef_recovery_receipts_user",
        "clef_recovery_receipts",
        &["user_id", "committed_at_ms"],
    );

    m.create_table("clef_security_events", |t| {
        t.blob("user_id")
            .not_null()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.int64("generation").not_null();
        t.int64("purpose").not_null();
        t.int64("at_ms").not_null();
        t.primary_key(&["user_id", "generation"]);
    });
}

fn create_challenge_tables(m: &mut MigrationBuilder) {
    m.create_table("clef_login_challenges", |t| {
        t.blob("challenge_id").primary_key();
        t.blob("user_id")
            .not_null()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("pw_salt").not_null();
        t.int64("argon2_memory_kib").not_null();
        t.int64("argon2_iterations").not_null();
        t.int64("argon2_lanes").not_null();
        t.blob("server_nonce").not_null();
        t.int64("session_generation").not_null();
        t.int64("expires_at_ms").not_null();
        t.blob("client_tag_hash").nullable();
    });

    m.create_table("clef_opaque_challenges", |t| {
        t.blob("challenge_id").primary_key();
        t.blob("user_id").not_null();
        t.blob("opus_id").not_null();
        t.blob("octave_id").not_null();
        t.blob("opaque_state").not_null();
        t.int64("session_generation").not_null();
        t.int64("expires_at_ms").not_null();
        t.blob("client_tag_hash").nullable();
    });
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

fn create_group_tables(m: &mut MigrationBuilder) {
    m.create_table("clef_groups", |t| {
        t.blob("group_id").primary_key();
        t.blob("opus_id")
            .not_null()
            .references("clef_opuses", "opus_id", OnDelete::Cascade);
        t.blob("octave_id")
            .not_null()
            .references("clef_octaves", "octave_id", OnDelete::Cascade);
        t.blob("admin_verifying_key").not_null();
        t.int64("current_epoch").not_null();
        t.blob("encrypted_metadata").not_null();
        t.int64("created_at_ms").not_null();
    });
    m.create_index("idx_clef_groups_octave", "clef_groups", &["octave_id"]);

    m.create_table("clef_group_members", |t| {
        t.blob("group_id")
            .not_null()
            .references("clef_groups", "group_id", OnDelete::Cascade);
        t.blob("user_id")
            .not_null()
            .references("clef_users", "user_id", OnDelete::Cascade);
        t.primary_key(&["group_id", "user_id"]);
    });
    m.create_index(
        "idx_clef_group_members_user",
        "clef_group_members",
        &["user_id"],
    );

    m.create_table("clef_roster_events", |t| {
        t.blob("group_id")
            .not_null()
            .references("clef_groups", "group_id", OnDelete::Cascade);
        t.int64("seq").not_null();
        t.blob("event_bytes").not_null();
        t.primary_key(&["group_id", "seq"]);
    });
}

/// Drops all `clef_*` tables in reverse foreign-key dependency order.
pub fn down(m: &mut MigrationBuilder) {
    m.drop_table("clef_roster_events");
    m.drop_index("idx_clef_group_members_user");
    m.drop_table("clef_group_members");
    m.drop_index("idx_clef_groups_octave");
    m.drop_table("clef_groups");
    m.drop_index("idx_clef_opaque_challenges_pair");
    m.drop_index("idx_clef_opaque_challenges_expires");
    m.drop_index("idx_clef_login_challenges_pair");
    m.drop_index("idx_clef_login_challenges_expires");
    m.drop_table("clef_opaque_challenges");
    m.drop_table("clef_login_challenges");
    m.drop_table("clef_security_events");
    m.drop_index("idx_clef_recovery_receipts_user");
    m.drop_table("clef_recovery_receipts");
    m.drop_table("clef_recovery");
    m.drop_table("clef_totp_recovery_codes");
    m.drop_index("idx_clef_passkeys_user");
    m.drop_table("clef_passkey_credentials");
    m.drop_table("clef_totp_credentials");
    m.drop_table("clef_password_credentials");
    m.drop_table("clef_users");
    m.drop_index("idx_clef_octaves_opus");
    m.drop_table("clef_octaves");
    m.drop_table("clef_opuses");
}
