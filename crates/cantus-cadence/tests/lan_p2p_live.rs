//! Live offline LAN Peer-to-Peer discovery and direct mutual-auth sync verification
//! (`--features lan-p2p`): zero broker, zero internet, blinded rotating UDP beacons.

#![cfg(feature = "lan-p2p")]

use std::time::Duration;

use cantus_cadence::{
    CadenceEngine, CadenceError, ConflictPolicy, DeviceId, DiscoveryKey, FieldValue,
    LanBeaconSocket, LanPeerNode, LanPeerTransport, MemoryCadenceStore, OctaveId, OpusId,
    PresenceUpdate, RecordId,
};
use cantus_fermata::{EpochKey, SigningKeyPair};
use cantus_tonic::UserId;

#[test]
fn idle_lan_shutdown_does_not_require_a_client() -> Result<(), CadenceError> {
    let identity = SigningKeyPair::generate()?;
    let mut node = LanPeerNode::builder(OpusId::DEFAULT, OctaveId::DEFAULT, identity)
        .bind("127.0.0.1:0")
        .allow_peer(SigningKeyPair::generate()?.verifying_key())
        .start()?;
    std::thread::sleep(Duration::from_millis(30));
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        node.shutdown();
        node.shutdown();
        let _ = tx.send(());
    });
    assert!(rx.recv_timeout(Duration::from_secs(2)).is_ok());
    assert!(worker.join().is_ok());
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[test]
fn offline_lan_blinded_discovery_and_direct_p2p_sync_without_broker() -> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_765_900_000_000;
    let epoch_key = EpochKey::generate(1)?;

    // Generate Ed25519 transport identities for initiator (Alice), responder (Bob), and Rogue.
    let alice_id = SigningKeyPair::generate()?;
    let bob_id = SigningKeyPair::generate()?;
    let rogue_id = SigningKeyPair::generate()?;
    let alice_vk = alice_id.verifying_key();
    let bob_vk = bob_id.verifying_key();

    // 1. Start Bob's direct LAN sync node with an explicit peer allow-list.
    let mut node_b = LanPeerNode::builder(opus, octave, bob_id)
        .bind("127.0.0.1:0")
        .allow_peer(alice_vk)
        .with_io_timeout(Duration::from_secs(5))
        .start()?;
    let node_b_port = node_b.local_addr().port();

    // 2. Blinded rotating UDP discovery: Peer B advertises -> Peer A discovers exact TCP port,
    //    while a foreign-Opus listener sees indistinguishable noise and ignores it.
    let family_discovery = DiscoveryKey::derive(opus, octave, b"home-lan-shared-secret");
    let neighbor_discovery =
        DiscoveryKey::derive(OpusId::from_bytes([0xee; 16]), octave, b"other-home-secret");

    let advertiser = LanBeaconSocket::bind("127.0.0.1:0", family_discovery.duplicate())?;
    let scanner_a = LanBeaconSocket::bind("127.0.0.1:0", family_discovery)?;
    let scanner_neighbor = LanBeaconSocket::bind("127.0.0.1:0", neighbor_discovery)?;

    advertiser.announce(scanner_a.local_addr()?, node_b_port)?;
    advertiser.announce(scanner_neighbor.local_addr()?, node_b_port)?;

    let discovered = scanner_a
        .poll_discover(Duration::from_millis(500))?
        .ok_or_else(|| CadenceError::Transport("expected Peer A to discover Peer B".to_owned()))?;
    assert_eq!(discovered.sync_addr.port(), node_b_port);
    assert!(
        scanner_neighbor
            .poll_discover(Duration::from_millis(50))?
            .is_none()
    );

    // 3. Connect Alice directly to Bob via mutually authenticated FermataChannel TCP.
    let transport_a = LanPeerTransport::builder(opus, octave, alice_id)
        .connect_to(discovered.sync_addr)
        .expect_peer(bob_vk)
        .with_io_timeout(Duration::from_secs(5))
        .connect()?;
    assert_eq!(transport_a.peer_verifying_key(), bob_vk);

    // 4. Unauthorized Rogue (not in Bob's allow-list) fails when trying to issue RPCs.
    let rogue_transport = LanPeerTransport::builder(opus, octave, rogue_id)
        .connect_to(discovered.sync_addr)
        .expect_peer(bob_vk)
        .with_io_timeout(Duration::from_secs(2))
        .connect()?;
    let rogue_pull = cantus_cadence::SyncTransport::pull_ops(&rogue_transport, opus, octave, 0, 10);
    assert!(rogue_pull.is_err());

    // 5. Two offline CadenceEngines sync fields, TextCrdt, live cursors, and attachments directly!
    let dev_a = DeviceId::from_bytes([0xa1; 16]);
    let dev_b = DeviceId::from_bytes([0xb2; 16]);
    let hub_b = node_b.hub();
    hub_b.register_presence_peer(opus, octave, dev_a)?;
    hub_b.register_presence_peer(opus, octave, dev_b)?;

    let mut engine_a = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev_a, t0);
    let mut engine_b = CadenceEngine::new(MemoryCadenceStore::new(), opus, octave, dev_b, t0);

    let doc_id = RecordId::from_bytes([0x55; 16]);
    engine_a.set_field(
        doc_id,
        "recipes",
        "name",
        FieldValue::Text("Sourdough Loaf".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 10,
    )?;
    engine_a.insert_text(
        doc_id,
        "recipes",
        "steps",
        0,
        "Mix flour and water.",
        &epoch_key,
        t0 + 20,
    )?;

    let photo = b"HOME-LAN-PHOTO-BYTES-OFFLINE-SYNC".repeat(150);
    let manifest = engine_a.store_attachment(&photo, &epoch_key, 2_048)?;
    assert_eq!(
        engine_a.push_attachment_chunks(&transport_a, &manifest)?,
        manifest.chunk_hashes.len()
    );

    // Peer A pushes directly over LAN TCP to Peer B's node; Peer B pulls locally from its hub.
    engine_a.sync_with(&transport_a, "lan-peer-b", &epoch_key, t0 + 30)?;
    engine_b.sync_with(hub_b.as_ref(), "local-hub", &epoch_key, t0 + 40)?;

    // Peer B appends an edit and broadcasts a live cursor back to Peer A!
    engine_b.insert_text(
        doc_id,
        "recipes",
        "steps",
        20,
        " Fold hourly.",
        &epoch_key,
        t0 + 50,
    )?;
    engine_b.sync_with(hub_b.as_ref(), "local-hub", &epoch_key, t0 + 60)?;
    engine_a.sync_with(&transport_a, "lan-peer-b", &epoch_key, t0 + 70)?;

    let rec_a = engine_a
        .get_record(doc_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    let FieldValue::CollaborativeText(ref crdt_a) = rec_a.fields["steps"].value else {
        return Err(CadenceError::FieldTypeMismatch);
    };
    assert_eq!(crdt_a.render_string(), "Mix flour and water. Fold hourly.");

    // Peer B lazily downloads attachment directly from its hub.
    let loaded_photo = engine_b.load_attachment(Some(hub_b.as_ref()), &manifest, &epoch_key)?;
    assert_eq!(loaded_photo, photo);

    // Live cursor over direct LAN P2P.
    let anchor = crdt_a.anchor_for_visible_pos(10);
    engine_b.publish_presence(
        hub_b.as_ref(),
        &PresenceUpdate {
            opus_id: opus,
            octave_id: octave,
            user_id: UserId::from_bytes([0x0b; 16]),
            device_id: dev_b,
            record_id: doc_id,
            field_name: "steps".to_owned(),
            cursor_anchor: anchor,
            selection_end: None,
            typing: true,
            updated_at_ms: t0 + 100,
        },
        &epoch_key,
    )?;
    assert_eq!(
        engine_a.poll_presence(&transport_a, &epoch_key, t0 + 110)?,
        1
    );
    assert_eq!(engine_a.active_cursors(doc_id, t0 + 120).len(), 1);

    drop(transport_a);
    node_b.shutdown();
    Ok(())
}

#[test]
fn lan_peer_node_fails_closed_without_allow_list_unless_explicitly_opted_in()
-> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let node_id = SigningKeyPair::generate()?;

    // Default builder with no allow_peer(...) MUST fail closed!
    let failed = LanPeerNode::builder(opus, octave, node_id)
        .bind("127.0.0.1:0")
        .start();
    assert!(matches!(failed, Err(CadenceError::Transport(_))));

    // Explicit opt-in succeeds cleanly.
    let node_id2 = SigningKeyPair::generate()?;
    let mut open_node = LanPeerNode::builder(opus, octave, node_id2)
        .bind("127.0.0.1:0")
        .allow_any_peer_insecure(true)
        .with_max_connections(8)
        .start()?;
    open_node.shutdown();
    Ok(())
}
