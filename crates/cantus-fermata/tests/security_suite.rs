//! End-to-end cryptographic and adversarial tamper test suite for `cantus-fermata`.

use cantus_fermata::{
    Argon2Params, CipherSuite, ENVELOPE_VERSION, EnvelopeContext, EnvelopeMode, EpochKey,
    FermataError, HybridKeyPair, OctaveId, OpusId, PaddingProfile, RecipientSlotSummary, RecordId,
    RecoveryKit, SigningKeyPair, UserMasterKey, VaultEnvelope, VaultRecipient,
    unwrap_master_key_with_password, wrap_master_key_with_password,
};

fn sample_context(version: u64) -> EnvelopeContext {
    EnvelopeContext {
        opus_id: OpusId::DEFAULT,
        octave_id: OctaveId::DEFAULT,
        record_id: RecordId::from_bytes([0x11; 16]),
        version,
    }
}

#[test]
fn per_app_key_isolation_prevents_cross_app_and_cross_octave_decryption() -> Result<(), FermataError>
{
    let umk = UserMasterKey::generate()?;
    let opus = OpusId::DEFAULT;
    let octave_home = OctaveId::from_bytes([0x01; 16]);
    let octave_office = OctaveId::from_bytes([0x02; 16]);

    let todo_home = umk.derive_app_key(opus, octave_home, "todo")?;
    let contacts_home = umk.derive_app_key(opus, octave_home, "contacts")?;
    let todo_office = umk.derive_app_key(opus, octave_office, "todo")?;

    assert_ne!(todo_home.key_id(), contacts_home.key_id());
    assert_ne!(todo_home.key_id(), todo_office.key_id());

    let ctx = EnvelopeContext {
        opus_id: opus,
        octave_id: octave_home,
        record_id: RecordId::from_bytes([0xab; 16]),
        version: 1,
    };

    let sealed = VaultEnvelope::seal_for_app(
        &ctx,
        b"buy milk and bread",
        &todo_home,
        PaddingProfile::Bucket4K,
    )?;

    assert_eq!(
        VaultEnvelope::open_with_app(&ctx, &sealed, &todo_home)?,
        b"buy milk and bread"
    );
    assert_eq!(
        VaultEnvelope::open_with_app(&ctx, &sealed, &contacts_home),
        Err(FermataError::RecipientNotFound)
    );
    assert_eq!(
        VaultEnvelope::open_with_app(&ctx, &sealed, &todo_office),
        Err(FermataError::RecipientNotFound)
    );

    Ok(())
}

#[test]
fn multi_recipient_vault_supports_epoch_and_hybrid_pq_escrow() -> Result<(), FermataError> {
    let ctx = sample_context(1);
    let group_epoch = EpochKey::generate(1)?;
    let escrow_admin = HybridKeyPair::generate()?;
    let outsider = HybridKeyPair::generate()?;

    let secret_payload = b"quarterly financial forecast for Octave Seattle";
    let sealed = VaultEnvelope::seal(
        &ctx,
        secret_payload,
        &[
            VaultRecipient::Epoch(&group_epoch),
            VaultRecipient::HybridPq(escrow_admin.public_key()),
        ],
        PaddingProfile::Bucket4K,
    )?;

    let header = VaultEnvelope::inspect_header(&sealed)?;
    assert_eq!(header.version, ENVELOPE_VERSION);
    assert_eq!(header.mode, EnvelopeMode::Vault);
    assert_eq!(
        header.cipher_suite,
        CipherSuite::XChaCha20Poly1305X25519MlKem768Blake3
    );
    assert_eq!(
        header.recipients,
        vec![
            RecipientSlotSummary::SymmetricEpoch {
                key_id: group_epoch.key_id(),
                epoch: 1,
            },
            RecipientSlotSummary::HybridPq {
                key_id: escrow_admin.key_id(),
            },
        ]
    );

    assert_eq!(
        VaultEnvelope::open_with_epoch(&ctx, &sealed, &group_epoch)?,
        secret_payload
    );
    assert_eq!(
        VaultEnvelope::open_with_hybrid(&ctx, &sealed, &escrow_admin)?,
        secret_payload
    );
    assert_eq!(
        VaultEnvelope::open_with_hybrid(&ctx, &sealed, &outsider),
        Err(FermataError::RecipientNotFound)
    );

    Ok(())
}

#[test]
fn aad_binding_defeats_record_swap_octave_swap_opus_swap_and_rollback() -> Result<(), FermataError>
{
    let ctx = sample_context(5);
    let epoch = EpochKey::generate(1)?;
    let escrow = HybridKeyPair::generate()?;

    let sealed = VaultEnvelope::seal(
        &ctx,
        b"sensitive salary record",
        &[
            VaultRecipient::Epoch(&epoch),
            VaultRecipient::HybridPq(escrow.public_key()),
        ],
        PaddingProfile::Bucket256,
    )?;

    // Record swap attack
    let wrong_record = EnvelopeContext {
        record_id: RecordId::from_bytes([0x22; 16]),
        ..ctx
    };
    assert_eq!(
        VaultEnvelope::open_with_epoch(&wrong_record, &sealed, &epoch),
        Err(FermataError::DecryptionFailed)
    );
    assert_eq!(
        VaultEnvelope::open_with_hybrid(&wrong_record, &sealed, &escrow),
        Err(FermataError::DecryptionFailed)
    );

    // Octave swap attack
    let wrong_octave = EnvelopeContext {
        octave_id: OctaveId::from_bytes([0x99; 16]),
        ..ctx
    };
    assert_eq!(
        VaultEnvelope::open_with_epoch(&wrong_octave, &sealed, &epoch),
        Err(FermataError::DecryptionFailed)
    );

    // Opus swap attack
    let wrong_opus = EnvelopeContext {
        opus_id: OpusId::from_bytes([0x88; 16]),
        ..ctx
    };
    assert_eq!(
        VaultEnvelope::open_with_epoch(&wrong_opus, &sealed, &epoch),
        Err(FermataError::DecryptionFailed)
    );

    // Version rollback / replay attack
    let wrong_version = EnvelopeContext { version: 6, ..ctx };
    assert_eq!(
        VaultEnvelope::open_with_epoch(&wrong_version, &sealed, &epoch),
        Err(FermataError::DecryptionFailed)
    );

    // Payload ciphertext bit-flip
    let mut tampered = sealed.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x01;
    assert_eq!(
        VaultEnvelope::open_with_epoch(&ctx, &tampered, &epoch),
        Err(FermataError::DecryptionFailed)
    );

    Ok(())
}

#[test]
fn bucket_padding_hides_plaintext_sizes_on_the_wire() -> Result<(), FermataError> {
    let ctx = sample_context(1);
    let epoch = EpochKey::generate(1)?;

    let tiny = VaultEnvelope::seal(
        &ctx,
        b"hi",
        &[VaultRecipient::Epoch(&epoch)],
        PaddingProfile::Bucket4K,
    )?;
    let medium = VaultEnvelope::seal(
        &ctx,
        &vec![b'A'; 3_500],
        &[VaultRecipient::Epoch(&epoch)],
        PaddingProfile::Bucket4K,
    )?;

    assert_eq!(tiny.len(), medium.len());
    assert_ne!(tiny, medium);
    Ok(())
}

#[test]
fn epoch_rotation_blocks_revoked_member_from_future_writes() -> Result<(), FermataError> {
    let epoch_v1 = EpochKey::generate(1)?;
    let epoch_v2 = EpochKey::generate(2)?;

    let ctx_v1 = sample_context(1);
    let ctx_v2 = sample_context(2);

    let sealed_v1 = VaultEnvelope::seal(
        &ctx_v1,
        b"before revocation",
        &[VaultRecipient::Epoch(&epoch_v1)],
        PaddingProfile::Bucket256,
    )?;
    let sealed_v2 = VaultEnvelope::seal(
        &ctx_v2,
        b"after revocation",
        &[VaultRecipient::Epoch(&epoch_v2)],
        PaddingProfile::Bucket256,
    )?;

    assert_eq!(
        VaultEnvelope::open_with_epoch(&ctx_v1, &sealed_v1, &epoch_v1)?,
        b"before revocation"
    );
    assert_eq!(
        VaultEnvelope::open_with_epoch(&ctx_v2, &sealed_v2, &epoch_v1),
        Err(FermataError::RecipientNotFound)
    );
    assert_eq!(
        VaultEnvelope::open_with_epoch(&ctx_v2, &sealed_v2, &epoch_v2)?,
        b"after revocation"
    );

    Ok(())
}

#[test]
fn ed25519_signatures_verify_and_reject_tampering() -> Result<(), FermataError> {
    let admin = SigningKeyPair::generate()?;
    let vk = admin.verifying_key();

    let msg = b"canonical-group-roster-epoch-2";
    let sig = admin.sign(msg)?;
    vk.verify(msg, &sig)?;

    let mut bad_sig = sig;
    bad_sig[0] ^= 0x80;
    assert_eq!(
        vk.verify(msg, &bad_sig),
        Err(FermataError::SignatureInvalid)
    );
    assert_eq!(
        vk.verify(b"tampered-group-roster", &sig),
        Err(FermataError::SignatureInvalid)
    );

    Ok(())
}

#[test]
fn recovery_kit_and_password_wrap_restore_identical_master_keys() -> Result<(), FermataError> {
    let umk = UserMasterKey::generate()?;
    let original_app_key = umk.derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "contacts")?;

    // 1. Personal Recovery Kit printable roundtrip with checksum & typo normalization
    let kit = RecoveryKit::generate()?;
    let printable = kit.to_printable();
    let wrapped_by_kit = kit.wrap_master_key(&umk)?;

    // Lowercase + whitespace + visual typo substitutions (0->O, 1->l) should parse cleanly
    let messy = printable
        .to_lowercase()
        .replace('0', "O")
        .replace('1', "l")
        .replace('-', "  ");
    let restored_kit = RecoveryKit::from_printable(&messy)?;
    let restored_umk = restored_kit.unwrap_master_key(&wrapped_by_kit)?;
    let restored_app_key =
        restored_umk.derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "contacts")?;
    assert_eq!(original_app_key.key_id(), restored_app_key.key_id());

    // Single character corruption must be rejected by the BLAKE3 checksum
    let mut corrupted = printable.into_bytes();
    corrupted[0] = if corrupted[0] == b'2' { b'3' } else { b'2' };
    let corrupted_str = String::from_utf8(corrupted).map_err(|_| FermataError::InvalidEnvelope)?;
    assert!(matches!(
        RecoveryKit::from_printable(&corrupted_str),
        Err(FermataError::InvalidRecoveryKit)
    ));

    // 2. Argon2id password wrap / unwrap (using lightweight test parameters)
    let fast_params = Argon2Params {
        memory_kib: 1_024,
        iterations: 1,
        lanes: 1,
    };
    // Default wrap_master_key_with_password enforces Argon2Params::MIN_PRODUCTION.
    assert!(
        wrap_master_key_with_password(&umk, b"correct horse battery staple", fast_params).is_err()
    );

    let wrapped_by_pw = cantus_fermata::wrap_master_key_with_password_with_floor(
        &umk,
        b"correct horse battery staple",
        fast_params,
        fast_params,
    )?;
    let pw_umk = unwrap_master_key_with_password(&wrapped_by_pw, b"correct horse battery staple")?;
    let pw_app_key = pw_umk.derive_app_key(OpusId::DEFAULT, OctaveId::DEFAULT, "contacts")?;
    assert_eq!(original_app_key.key_id(), pw_app_key.key_id());

    assert!(matches!(
        unwrap_master_key_with_password(&wrapped_by_pw, b"wrong password"),
        Err(FermataError::DecryptionFailed)
    ));

    Ok(())
}

#[test]
fn hyphenated_recovery_code_format_checksum_and_typo_normalization() -> Result<(), FermataError> {
    use cantus_fermata::RecoveryCode;

    let code = RecoveryCode::generate()?;
    let printable = code.to_printable();

    // Canonical 28-char format: 7 hyphenated groups of 4 (`XXXX-XXXX-...-XXXX`, len 34).
    assert_eq!(printable.len(), 34);
    let groups: Vec<&str> = printable.split('-').collect();
    assert_eq!(groups.len(), 7);
    assert!(groups.iter().all(|g| g.len() == 4));

    // Lowercase + whitespace + visual typo substitutions (0->O, 1->l/I) normalize identically.
    let messy = printable
        .to_lowercase()
        .replace('0', "o")
        .replace('1', "I")
        .replace('-', " ");
    let parsed = RecoveryCode::from_printable(&messy)?;
    assert_eq!(parsed.as_bytes(), code.as_bytes());
    assert_eq!(RecoveryCode::normalize(&messy)?, printable);

    // Single-character flip fails the 12-bit BLAKE3 checksum immediately.
    let mut bad = printable.into_bytes();
    bad[0] = if bad[0] == b'2' { b'3' } else { b'2' };
    let bad_str = String::from_utf8(bad).map_err(|_| FermataError::InvalidEnvelope)?;
    assert!(matches!(
        RecoveryCode::from_printable(&bad_str),
        Err(FermataError::InvalidRecoveryKit)
    ));

    // Keyed digest & subkey derivation are deterministic and domain-separated.
    let key = [0x42u8; 32];
    assert_eq!(
        code.keyed_digest(&key, b"ctx-a"),
        parsed.keyed_digest(&key, b"ctx-a")
    );
    assert_ne!(
        code.keyed_digest(&key, b"ctx-a"),
        code.keyed_digest(&key, b"ctx-b")
    );
    assert_eq!(
        code.derive_subkey("backup")?.key_id(),
        parsed.derive_subkey("backup")?.key_id()
    );
    Ok(())
}
