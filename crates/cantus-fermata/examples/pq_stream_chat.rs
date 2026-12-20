//! Minimal one-shot example: Forward-secret Hybrid Post-Quantum (`X25519 + ML-KEM-768`)
//! `Stream` (`0x02`) group ratchet with out-of-order delivery, replay rejection, and revocation.
//!
//! Run with:
//! `cargo run -p cantus-fermata --example pq_stream_chat`

use cantus_fermata::{
    FermataError, HybridKeyPair, PaddingProfile, SigningKeyPair, StreamCommitKind, StreamMember,
    StreamSession,
};
use cantus_tonic::{OctaveId, OpusId};

fn main() -> Result<(), FermataError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let group_id = [0x24u8; 16];

    // 1. Provision Hybrid PQ encryption keys + Ed25519 signing keys for Alice, Bob, and Carol.
    let (alice_enc, alice_sig) = (HybridKeyPair::generate()?, SigningKeyPair::generate()?);
    let (bob_enc, bob_sig) = (HybridKeyPair::generate()?, SigningKeyPair::generate()?);
    let (carol_enc, carol_sig) = (HybridKeyPair::generate()?, SigningKeyPair::generate()?);

    let m_alice = StreamMember {
        leaf_index: 0,
        encryption_key: alice_enc.public_key().clone(),
        signing_key: alice_sig.verifying_key(),
    };
    let m_bob = StreamMember {
        leaf_index: 1,
        encryption_key: bob_enc.public_key().clone(),
        signing_key: bob_sig.verifying_key(),
    };
    let m_carol = StreamMember {
        leaf_index: 2,
        encryption_key: carol_enc.public_key().clone(),
        signing_key: carol_sig.verifying_key(),
    };

    // 2. Start epoch 1 with Alice and Bob; send 3 ratcheted frames and deliver out-of-order.
    let (mut alice, genesis) =
        StreamSession::create(opus, octave, group_id, 0, &alice_sig, vec![m_alice, m_bob])?;
    let mut bob = StreamSession::join_from_commit(
        &genesis,
        1,
        &bob_enc,
        &bob_sig,
        &alice_sig.verifying_key(),
    )?;
    println!(
        "Started Stream (0x02) epoch {} with Alice & Bob.",
        alice.epoch()
    );

    let f0 = alice.seal_message(b"First message", PaddingProfile::Bucket256)?;
    let f1 = alice.seal_message(b"Second message", PaddingProfile::Bucket256)?;
    let f2 = alice.seal_message(b"Third message", PaddingProfile::Bucket256)?;

    let (h2, p2) = bob.open_message(&f2)?;
    let (h0, p0) = bob.open_message(&f0)?;
    let (h1, p1) = bob.open_message(&f1)?;
    println!(
        "Bob opened out-of-order: gen {}={:?}, gen {}={:?}, gen {}={:?}",
        h2.generation,
        String::from_utf8_lossy(&p2),
        h0.generation,
        String::from_utf8_lossy(&p0),
        h1.generation,
        String::from_utf8_lossy(&p1),
    );

    // Replaying an already-consumed ratchet frame fails closed (one-time key already destroyed).
    assert_eq!(bob.open_message(&f1), Err(FermataError::DecryptionFailed));
    println!("Verified replay of gen 1 frame rejected.");

    // 3. Add Carol (epoch 2), then revoke Bob (epoch 3) via Hybrid X25519 + ML-KEM-768 PCS.
    let add_carol = alice.commit(StreamCommitKind::AddMember(m_carol), &alice_sig)?;
    bob.apply_commit(&add_carol, &bob_enc)?;
    let mut carol = StreamSession::join_from_commit(
        &add_carol,
        2,
        &carol_enc,
        &carol_sig,
        &alice_sig.verifying_key(),
    )?;
    println!("Added Carol -> epoch {}.", carol.epoch());

    let revoke_bob = alice.commit(StreamCommitKind::RemoveMember { leaf_index: 1 }, &alice_sig)?;
    carol.apply_commit(&revoke_bob, &carol_enc)?;
    assert_eq!(
        bob.apply_commit(&revoke_bob, &bob_enc),
        Err(FermataError::RecipientNotFound)
    );

    let post_revoke =
        alice.seal_message(b"Only Alice & Carol can read this", PaddingProfile::Exact)?;
    let (_, carol_pt) = carol.open_message(&post_revoke)?;
    assert_eq!(carol_pt, b"Only Alice & Carol can read this");
    assert_eq!(
        bob.open_message(&post_revoke),
        Err(FermataError::DecryptionFailed)
    );
    println!(
        "Revoked Bob -> epoch {}: Carol read {:?}, Bob blocked.",
        alice.epoch(),
        String::from_utf8_lossy(&carol_pt)
    );
    Ok(())
}
