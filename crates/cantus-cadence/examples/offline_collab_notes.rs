//! Minimal one-shot example: Offline-first encrypted field CRDT, collaborative RGA `TextCrdt`,
//! ephemeral live cursor presence, and two-stage Trash -> Restore -> Shred lifecycle.
//!
//! Run with:
//! `cargo run -p cantus-cadence --example offline_collab_notes`

use cantus_cadence::{
    BlindRelayHub, CadenceEngine, CadenceError, ConflictPolicy, DeviceId, FieldValue,
    MemoryCadenceStore, OctaveId, OpusId, PresenceUpdate, RecordId,
};
use cantus_fermata::EpochKey;
use cantus_tonic::UserId;

fn verify_trash_restore_shred(
    engine: &mut CadenceEngine<MemoryCadenceStore>,
    note_id: RecordId,
    epoch_key: &EpochKey,
    t0: u64,
) -> Result<(), CadenceError> {
    engine.soft_delete(note_id, "notes", epoch_key, t0 + 120)?;
    assert!(
        engine
            .get_record(note_id, epoch_key)?
            .ok_or(CadenceError::NotFound)?
            .is_trashed()
    );
    engine.restore_from_trash(note_id, "notes", epoch_key, t0 + 130)?;
    assert!(
        !engine
            .get_record(note_id, epoch_key)?
            .ok_or(CadenceError::NotFound)?
            .is_trashed()
    );
    engine.shred_record(note_id, "notes", epoch_key, t0 + 140)?;
    assert!(
        engine
            .get_record(note_id, epoch_key)?
            .ok_or(CadenceError::NotFound)?
            .is_shredded()
    );
    println!("Verified SoftDelete -> Restore -> Shred lifecycle.");
    Ok(())
}

fn main() -> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_500_000_000;
    let epoch_key = EpochKey::generate(1)?;

    let laptop_id = DeviceId::from_bytes([0x01; 16]);
    let phone_id = DeviceId::from_bytes([0x02; 16]);
    let note_id = RecordId::from_bytes([0x99; 16]);

    let relay = BlindRelayHub::new();
    relay.register_presence_peer(opus, octave, laptop_id)?;
    relay.register_presence_peer(opus, octave, phone_id)?;

    let mut laptop = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, laptop_id, t0);
    let mut phone = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, phone_id, t0);

    // 1. Laptop creates an encrypted note offline (LWW title + collaborative RGA body).
    laptop.set_field(
        note_id,
        "notes",
        "title",
        FieldValue::Text("Weekend Errands".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 10,
    )?;
    laptop.insert_text(
        note_id,
        "notes",
        "body",
        0,
        "Buy groceries",
        &epoch_key,
        t0 + 20,
    )?;
    laptop.sync_with(&relay, "relay", &epoch_key, t0 + 30)?;
    phone.sync_with(&relay, "relay", &epoch_key, t0 + 40)?;

    // 2. Both devices go offline and edit the collaborative text concurrently.
    laptop.insert_text(
        note_id,
        "notes",
        "body",
        13,
        " and coffee",
        &epoch_key,
        t0 + 50,
    )?;
    phone.insert_text(
        note_id,
        "notes",
        "body",
        0,
        "[Urgent] ",
        &epoch_key,
        t0 + 55,
    )?;

    // 3. Reconnect and merge over the blind relay -> deterministic convergence!
    laptop.sync_with(&relay, "relay", &epoch_key, t0 + 60)?;
    phone.sync_with(&relay, "relay", &epoch_key, t0 + 70)?;
    laptop.sync_with(&relay, "relay", &epoch_key, t0 + 80)?;

    let rec_l = laptop
        .get_record(note_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    let rec_p = phone
        .get_record(note_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    let FieldValue::CollaborativeText(ref crdt_l) = rec_l.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    let FieldValue::CollaborativeText(ref crdt_p) = rec_p.fields["body"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    assert_eq!(crdt_l.render_string(), crdt_p.render_string());
    println!("Converged collaborative text: {:?}", crdt_l.render_string());

    // 4. Broadcast ephemeral live cursor presence (encrypted in-flight, never stored on disk).
    phone.publish_presence(
        &relay,
        &PresenceUpdate {
            opus_id: opus,
            octave_id: octave,
            user_id: UserId::from_bytes([0xab; 16]),
            device_id: phone_id,
            record_id: note_id,
            field_name: "body".to_owned(),
            cursor_anchor: crdt_p.anchor_for_visible_pos(9),
            selection_end: None,
            typing: true,
            updated_at_ms: t0 + 90,
        },
        &epoch_key,
    )?;
    assert_eq!(laptop.poll_presence(&relay, &epoch_key, t0 + 100)?, 1);
    println!(
        "Active remote cursors on laptop: {}",
        laptop.active_cursors(note_id, t0 + 110).len()
    );

    // 5. Two-stage delete lifecycle: SoftDelete (Trash) -> Restore -> permanent Shred.
    verify_trash_restore_shred(&mut laptop, note_id, &epoch_key, t0)
}
