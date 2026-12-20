//! Minimal one-shot example: Zero-Knowledge `Vault` (`0x01`), per-app HKDF isolation,
//! AAD rollback protection, and Personal Recovery Kit restoration.
//!
//! Run with:
//! `cargo run -p cantus-fermata --example vault_and_recovery`

use cantus_fermata::{
    EnvelopeContext, FermataError, PaddingProfile, RecoveryKit, UserMasterKey, VaultEnvelope,
};
use cantus_tonic::{OctaveId, OpusId, RecordId};

fn main() -> Result<(), FermataError> {
    let opus = OpusId::DEFAULT;
    let home = OctaveId::DEFAULT;
    let record_id = RecordId::from_bytes([0x42; 16]);
    let plaintext = b"Pay mortgage on Friday";

    // 1. Generate a root UserMasterKey (trapped in zeroizing SecretBytes) and derive
    //    cryptographically isolated per-app keys for "todo" and "contacts".
    let master_key = UserMasterKey::generate()?;
    let todo_key = master_key.derive_app_key(opus, home, "todo")?;
    let contacts_key = master_key.derive_app_key(opus, home, "contacts")?;

    // 2. Seal with Bucket4K padding to hide plaintext length on untrusted storage/networks.
    let ctx_v1 = EnvelopeContext {
        opus_id: opus,
        octave_id: home,
        record_id,
        version: 1,
    };
    let envelope =
        VaultEnvelope::seal_for_app(&ctx_v1, plaintext, &todo_key, PaddingProfile::Bucket4K)?;
    println!(
        "Sealed {} plaintext bytes into {} padded Vault (0x01) bytes.",
        plaintext.len(),
        envelope.len()
    );

    // 3. Correct app key + context opens cleanly.
    let opened = VaultEnvelope::open_with_app(&ctx_v1, &envelope, &todo_key)?;
    assert_eq!(opened, plaintext);
    println!(
        "Opened with 'todo' AppKey: {:?}",
        String::from_utf8_lossy(&opened)
    );

    // 4. Cross-app isolation and version-rollback AAD defense both fail closed.
    let cross_app = VaultEnvelope::open_with_app(&ctx_v1, &envelope, &contacts_key);
    let ctx_v2 = EnvelopeContext {
        version: 2,
        ..ctx_v1
    };
    let rollback = VaultEnvelope::open_with_app(&ctx_v2, &envelope, &todo_key);
    assert_eq!(cross_app, Err(FermataError::RecipientNotFound));
    assert_eq!(rollback, Err(FermataError::DecryptionFailed));
    println!(
        "Verified cross-app rejection ({cross_app:?}) and AAD rollback rejection ({rollback:?})."
    );

    // 5. Mint a printable checksummed Recovery Kit, wrap the UMK, and drop the original keys.
    let kit = RecoveryKit::generate()?;
    let printable = kit.to_printable();
    let wrapped_umk = kit.wrap_master_key(&master_key)?;
    drop((master_key, todo_key, contacts_key, kit));
    println!("Generated printable Recovery Kit: {printable}");

    // 6. Recover the exact UserMasterKey from the printable string + wrapped blob.
    let parsed_kit = RecoveryKit::from_printable(&printable)?;
    let restored_umk = parsed_kit.unwrap_master_key(&wrapped_umk)?;
    let restored_todo_key = restored_umk.derive_app_key(opus, home, "todo")?;
    let recovered = VaultEnvelope::open_with_app(&ctx_v1, &envelope, &restored_todo_key)?;
    assert_eq!(recovered, plaintext);
    println!("Recovered original record cleanly after wiping in-memory keys.");
    Ok(())
}
