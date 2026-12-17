//! Minimal one-shot example: Serverless offline LAN P2P sync using blinded rotating UDP
//! discovery beacons and mutually-authenticated `cantus-fermata::channel` TCP.
//!
//! Run with:
//! `cargo run -p cantus-cadence --features lan-p2p --example lan_p2p_sync`

use std::time::Duration;

use cantus_cadence::{
    CadenceEngine, CadenceError, ConflictPolicy, DeviceId, DiscoveryKey, FieldValue,
    LanBeaconSocket, LanPeerNode, LanPeerTransport, MemoryCadenceStore, OctaveId, OpusId, RecordId,
};
use cantus_fermata::{EpochKey, SigningKeyPair};

fn main() -> Result<(), CadenceError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let t0: u64 = 1_766_500_000_000;
    let epoch_key = EpochKey::generate(1)?;

    let alice_id = SigningKeyPair::generate()?;
    let bob_id = SigningKeyPair::generate()?;
    let (alice_vk, bob_vk) = (alice_id.verifying_key(), bob_id.verifying_key());

    // 1. Bob starts a local P2P listener allowing only Alice's verified Ed25519 transport key.
    let mut bob_node = LanPeerNode::builder(opus, octave, bob_id)
        .bind("127.0.0.1:0")
        .allow_peer(alice_vk)
        .with_io_timeout(Duration::from_secs(5))
        .start()?;
    let bob_port = bob_node.local_addr().port();

    // 2. Blinded rotating UDP discovery: same-Opus peer decodes Bob's port; outsider sees noise.
    let home_key = DiscoveryKey::derive(opus, octave, b"home-lan-secret");
    let neighbor_key = DiscoveryKey::derive(OpusId::from_bytes([0xee; 16]), octave, b"other-home");

    let advertiser = LanBeaconSocket::bind("127.0.0.1:0", home_key.duplicate())?;
    let alice_scanner = LanBeaconSocket::bind("127.0.0.1:0", home_key)?;
    let neighbor_scanner = LanBeaconSocket::bind("127.0.0.1:0", neighbor_key)?;

    advertiser.announce(alice_scanner.local_addr()?, bob_port)?;
    advertiser.announce(neighbor_scanner.local_addr()?, bob_port)?;

    let discovered = alice_scanner
        .poll_discover(Duration::from_millis(500))?
        .ok_or_else(|| CadenceError::Transport("expected Alice to discover Bob".to_owned()))?;
    assert!(
        neighbor_scanner
            .poll_discover(Duration::from_millis(50))?
            .is_none()
    );
    println!(
        "Alice discovered Bob at {} (neighbor saw indistinguishable noise).",
        discovered.sync_addr
    );

    // 3. Alice connects directly to Bob with mutual Ed25519 key pinning (zero broker/TLS certs).
    let transport = LanPeerTransport::builder(opus, octave, alice_id)
        .connect_to(discovered.sync_addr)
        .expect_peer(bob_vk)
        .with_io_timeout(Duration::from_secs(5))
        .connect()?;

    // 4. Sync an encrypted recipe record directly between Alice and Bob offline.
    let mut alice_eng = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([1; 16]),
        t0,
    );
    let mut bob_eng = CadenceEngine::new(
        MemoryCadenceStore::new(),
        opus,
        octave,
        DeviceId::from_bytes([2; 16]),
        t0,
    );
    let rec_id = RecordId::from_bytes([0x77; 16]);

    alice_eng.set_field(
        rec_id,
        "recipes",
        "title",
        FieldValue::Text("Sourdough Loaf".to_owned()),
        ConflictPolicy::LastWriteWins,
        &epoch_key,
        t0 + 10,
    )?;
    alice_eng.sync_with(&transport, "bob-lan", &epoch_key, t0 + 20)?;
    bob_eng.sync_with(bob_node.hub().as_ref(), "local-hub", &epoch_key, t0 + 30)?;

    let synced = bob_eng
        .get_record(rec_id, &epoch_key)?
        .ok_or(CadenceError::NotFound)?;
    println!(
        "Bob synced directly over LAN P2P: {:?}",
        synced.fields["title"].value
    );

    drop(transport);
    bob_node.shutdown();
    Ok(())
}
