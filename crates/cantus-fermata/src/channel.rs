//! Sans-I/O mutually authenticated encrypted transport channel (`Noise_XX`-inspired).
//!
//! Provides forward-secret, encrypted-in-flight framing over any byte stream (TCP, IPC, LAN P2P)
//! with zero TLS certificate setup required:
//!
//! 1. **`ClientHello`** (`Initiator -> Responder`): version, ephemeral `X25519` public key, random nonce.
//! 2. **`ServerHello`** (`Responder -> Initiator`): version, ephemeral `X25519` public key, random nonce,
//!    plus encrypted `(responder Ed25519 verifying key || Ed25519 transcript signature)` under an
//!    ephemeral `X25519` handshake key (hiding peer identities from passive eavesdroppers).
//! 3. **`ClientFinish`** (`Initiator -> Responder`): encrypted `(initiator Ed25519 verifying key ||
//!    Ed25519 transcript signature)` under the initiator handshake key.
//! 4. **`TransportSession`**: directional `XChaCha20-Poly1305` AEAD keys with strict monotonic `u64`
//!    sequence counters, directional AAD bound to the final handshake hash, and optional `rekey()`.

use cantus_tonic::SecretBytes;
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::secret::zeroize_slice;

use crate::error::FermataError;
use crate::keys::{SigningKeyPair, VerifyingKey};
use crate::prim::{
    self, AEAD_NONCE_LEN, ED25519_KEY_LEN, ED25519_SIG_LEN, HASH_LEN, SYMMETRIC_KEY_LEN,
    X25519_KEY_LEN,
};

/// Wire protocol version for [`ChannelInitiator`] / [`ChannelResponder`].
pub const CHANNEL_PROTOCOL_VERSION: u8 = 1;

const CHANNEL_DOMAIN: &[u8] = b"cantus.fermata.channel.v1";
const CTX_HS_S2C_KEY: &str = "cantus.fermata.channel.v1.hs.s2c.key";
const CTX_HS_S2C_NONCE: &str = "cantus.fermata.channel.v1.hs.s2c.nonce";
const CTX_HS_C2S_KEY: &str = "cantus.fermata.channel.v1.hs.c2s.key";
const CTX_HS_C2S_NONCE: &str = "cantus.fermata.channel.v1.hs.c2s.nonce";
const CTX_TR_C2S_KEY: &str = "cantus.fermata.channel.v1.tr.c2s.key";
const CTX_TR_S2C_KEY: &str = "cantus.fermata.channel.v1.tr.s2c.key";
const CTX_TR_C2S_SALT: &str = "cantus.fermata.channel.v1.tr.c2s.salt";
const CTX_TR_S2C_SALT: &str = "cantus.fermata.channel.v1.tr.s2c.salt";
const CTX_REKEY: &str = "cantus.fermata.channel.v1.rekey";

const DIR_C2S: u8 = 0x01;
const DIR_S2C: u8 = 0x02;

/// Role in an established [`TransportSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelRole {
    /// Initiating client peer.
    Initiator,
    /// Listening server/responder peer.
    Responder,
}

fn mix_transcript(
    current: &[u8; HASH_LEN],
    label: &[u8],
    data: &[u8],
) -> Result<[u8; HASH_LEN], FermataError> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(current)?;
    enc.write_bytes(label)?;
    enc.write_bytes(data)?;
    Ok(prim::hash(&enc.finish()))
}

fn initial_transcript(prologue: &[u8]) -> Result<[u8; HASH_LEN], FermataError> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(CHANNEL_DOMAIN)?;
    enc.write_bytes(prologue)?;
    Ok(prim::hash(&enc.finish()))
}

fn combine_key_material(ee_secret: &SecretBytes, transcript: &[u8; HASH_LEN]) -> SecretBytes {
    let mut buf = Vec::with_capacity(ee_secret.len() + HASH_LEN);
    buf.extend_from_slice(ee_secret.as_slice());
    buf.extend_from_slice(transcript);
    SecretBytes::from_vec(buf)
}

fn derive_nonce24(context: &str, material: &[u8]) -> [u8; AEAD_NONCE_LEN] {
    let mut full = prim::kdf_derive_key(context, material);
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&full[..AEAD_NONCE_LEN]);
    zeroize_slice(&mut full);
    nonce
}

fn derive_salt16(context: &str, material: &[u8]) -> [u8; 16] {
    let mut full = prim::kdf_derive_key(context, material);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&full[..16]);
    zeroize_slice(&mut full);
    salt
}

fn read_fixed_bytes<const N: usize>(dec: &mut WireDecoder<'_>) -> Result<[u8; N], FermataError> {
    let raw = dec
        .read_bytes()
        .map_err(|_| FermataError::HandshakeFailed)?;
    raw.try_into().map_err(|_| FermataError::HandshakeFailed)
}

fn encode_identity_payload(pk: &[u8; ED25519_KEY_LEN], sig: &[u8; ED25519_SIG_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ED25519_KEY_LEN + ED25519_SIG_LEN);
    out.extend_from_slice(pk);
    out.extend_from_slice(sig);
    out
}

fn decode_identity_payload(
    raw: &[u8],
) -> Result<([u8; ED25519_KEY_LEN], [u8; ED25519_SIG_LEN]), FermataError> {
    if raw.len() != ED25519_KEY_LEN + ED25519_SIG_LEN {
        return Err(FermataError::HandshakeFailed);
    }
    let pk: [u8; ED25519_KEY_LEN] = raw[..ED25519_KEY_LEN]
        .try_into()
        .map_err(|_| FermataError::HandshakeFailed)?;
    let sig: [u8; ED25519_SIG_LEN] = raw[ED25519_KEY_LEN..]
        .try_into()
        .map_err(|_| FermataError::HandshakeFailed)?;
    Ok((pk, sig))
}

fn build_sig_input(
    role_tag: &[u8],
    transcript: &[u8; HASH_LEN],
    pk: &[u8; ED25519_KEY_LEN],
) -> Result<[u8; HASH_LEN], FermataError> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(CHANNEL_DOMAIN)?;
    enc.write_bytes(role_tag)?;
    enc.write_bytes(transcript)?;
    enc.write_bytes(pk)?;
    Ok(prim::hash(&enc.finish()))
}

/// Client-side Sans-I/O handshake state machine.
pub struct ChannelInitiator {
    local_identity: SigningKeyPair,
    expected_peer: Option<VerifyingKey>,
    eph_secret: SecretBytes,
    transcript: [u8; HASH_LEN],
}

impl ChannelInitiator {
    /// Starts a new authenticated handshake and produces the `ClientHello` frame bytes to send.
    pub fn start(
        local_identity: SigningKeyPair,
        prologue: &[u8],
        expected_peer: Option<VerifyingKey>,
    ) -> Result<(Self, Vec<u8>), FermataError> {
        let (eph_secret, eph_public) = prim::x25519_keygen()?;
        let client_nonce = prim::random_array::<16>()?;

        let mut enc = WireEncoder::new();
        enc.write_u8(CHANNEL_PROTOCOL_VERSION);
        enc.write_bytes(&eph_public)?;
        enc.write_bytes(&client_nonce)?;
        let msg1 = enc.finish();

        let t0 = initial_transcript(prologue)?;
        let transcript = mix_transcript(&t0, b"msg1", &msg1)?;

        Ok((
            Self {
                local_identity,
                expected_peer,
                eph_secret,
                transcript,
            },
            msg1,
        ))
    }

    /// Consumes the responder's `ServerHello`, verifies its identity signature, and returns
    /// `(ClientFinish bytes to send, established TransportSession)`.
    pub fn finish(self, server_hello: &[u8]) -> Result<(Vec<u8>, TransportSession), FermataError> {
        let mut dec = WireDecoder::new(server_hello);
        let version = dec.read_u8().map_err(|_| FermataError::HandshakeFailed)?;
        if version != CHANNEL_PROTOCOL_VERSION {
            return Err(FermataError::UnsupportedVersion(version));
        }
        let server_eph_pk = read_fixed_bytes::<X25519_KEY_LEN>(&mut dec)?;
        let server_nonce = read_fixed_bytes::<16>(&mut dec)?;
        let enc_server_id = dec
            .read_bytes()
            .map_err(|_| FermataError::HandshakeFailed)?;
        dec.finish().map_err(|_| FermataError::HandshakeFailed)?;

        let ee_secret = prim::x25519_dh(self.eph_secret.as_slice(), &server_eph_pk)?;

        let mut header_enc = WireEncoder::new();
        header_enc.write_u8(version);
        header_enc.write_bytes(&server_eph_pk)?;
        header_enc.write_bytes(&server_nonce)?;
        let t_pre_id = mix_transcript(&self.transcript, b"msg2.hdr", &header_enc.finish())?;

        let hs_mat_s2c = combine_key_material(&ee_secret, &t_pre_id);
        let k_s2c = prim::WipeOnDrop(prim::kdf_derive_key(CTX_HS_S2C_KEY, hs_mat_s2c.as_slice()));
        let n_s2c = derive_nonce24(CTX_HS_S2C_NONCE, hs_mat_s2c.as_slice());
        let plain_server_id = prim::aead_open(&k_s2c.0, &n_s2c, &t_pre_id, enc_server_id)
            .map_err(|_| FermataError::HandshakeFailed)?;
        drop(k_s2c);

        let (server_pk_bytes, server_sig) = decode_identity_payload(&plain_server_id)?;
        let server_vk = VerifyingKey::from_bytes(server_pk_bytes);
        if let Some(expected) = self.expected_peer
            && expected != server_vk
        {
            return Err(FermataError::HandshakeFailed);
        }

        let sig_digest = build_sig_input(b"responder", &t_pre_id, &server_pk_bytes)?;
        server_vk
            .verify(&sig_digest, &server_sig)
            .map_err(|_| FermataError::HandshakeFailed)?;

        let t_after_msg2 = mix_transcript(&t_pre_id, b"msg2.body", enc_server_id)?;

        let client_vk = self.local_identity.verifying_key();
        let client_sig_digest = build_sig_input(b"initiator", &t_after_msg2, client_vk.as_bytes())?;
        let client_sig = self.local_identity.sign(&client_sig_digest)?;
        let client_id_plain = encode_identity_payload(client_vk.as_bytes(), &client_sig);

        let hs_mat_c2s = combine_key_material(&ee_secret, &t_after_msg2);
        let k_c2s = prim::WipeOnDrop(prim::kdf_derive_key(CTX_HS_C2S_KEY, hs_mat_c2s.as_slice()));
        let n_c2s = derive_nonce24(CTX_HS_C2S_NONCE, hs_mat_c2s.as_slice());
        let enc_client_id = prim::aead_seal(&k_c2s.0, &n_c2s, &t_after_msg2, &client_id_plain)?;
        drop(k_c2s);

        let mut msg3_enc = WireEncoder::new();
        msg3_enc.write_bytes(&enc_client_id)?;
        let msg3 = msg3_enc.finish();

        let final_hash = mix_transcript(&t_after_msg2, b"msg3", &msg3)?;
        let session = TransportSession::from_handshake(
            ChannelRole::Initiator,
            &ee_secret,
            final_hash,
            server_vk,
        );
        Ok((msg3, session))
    }
}

/// Server/responder-side Sans-I/O handshake state machine.
pub struct ChannelResponder {
    expected_peer: Option<VerifyingKey>,
    ee_secret: SecretBytes,
    transcript_after_msg2: [u8; HASH_LEN],
}

impl ChannelResponder {
    /// Processes the initiator's `ClientHello` and returns `(ChannelResponder, ServerHello bytes)`.
    pub fn accept(
        local_identity: &SigningKeyPair,
        prologue: &[u8],
        client_hello: &[u8],
        expected_peer: Option<VerifyingKey>,
    ) -> Result<(Self, Vec<u8>), FermataError> {
        let mut dec = WireDecoder::new(client_hello);
        let version = dec.read_u8().map_err(|_| FermataError::HandshakeFailed)?;
        if version != CHANNEL_PROTOCOL_VERSION {
            return Err(FermataError::UnsupportedVersion(version));
        }
        let client_eph_pk = read_fixed_bytes::<X25519_KEY_LEN>(&mut dec)?;
        let _client_nonce = read_fixed_bytes::<16>(&mut dec)?;
        dec.finish().map_err(|_| FermataError::HandshakeFailed)?;

        let t0 = initial_transcript(prologue)?;
        let t1 = mix_transcript(&t0, b"msg1", client_hello)?;

        let (server_eph_secret, server_eph_pk) = prim::x25519_keygen()?;
        let server_nonce = prim::random_array::<16>()?;
        let ee_secret = prim::x25519_dh(server_eph_secret.as_slice(), &client_eph_pk)?;

        let mut header_enc = WireEncoder::new();
        header_enc.write_u8(CHANNEL_PROTOCOL_VERSION);
        header_enc.write_bytes(&server_eph_pk)?;
        header_enc.write_bytes(&server_nonce)?;
        let t_pre_id = mix_transcript(&t1, b"msg2.hdr", &header_enc.finish())?;

        let server_vk = local_identity.verifying_key();
        let sig_digest = build_sig_input(b"responder", &t_pre_id, server_vk.as_bytes())?;
        let server_sig = local_identity.sign(&sig_digest)?;
        let server_id_plain = encode_identity_payload(server_vk.as_bytes(), &server_sig);

        let hs_mat_s2c = combine_key_material(&ee_secret, &t_pre_id);
        let k_s2c = prim::WipeOnDrop(prim::kdf_derive_key(CTX_HS_S2C_KEY, hs_mat_s2c.as_slice()));
        let n_s2c = derive_nonce24(CTX_HS_S2C_NONCE, hs_mat_s2c.as_slice());
        let enc_server_id = prim::aead_seal(&k_s2c.0, &n_s2c, &t_pre_id, &server_id_plain)?;
        drop(k_s2c);

        let t_after_msg2 = mix_transcript(&t_pre_id, b"msg2.body", &enc_server_id)?;

        let mut msg2_enc = WireEncoder::new();
        msg2_enc.write_u8(CHANNEL_PROTOCOL_VERSION);
        msg2_enc.write_bytes(&server_eph_pk)?;
        msg2_enc.write_bytes(&server_nonce)?;
        msg2_enc.write_bytes(&enc_server_id)?;
        let msg2 = msg2_enc.finish();

        Ok((
            Self {
                expected_peer,
                ee_secret,
                transcript_after_msg2: t_after_msg2,
            },
            msg2,
        ))
    }

    /// Consumes the initiator's `ClientFinish`, verifies its identity signature, and produces
    /// the established [`TransportSession`].
    pub fn finish(self, client_finish: &[u8]) -> Result<TransportSession, FermataError> {
        let mut dec = WireDecoder::new(client_finish);
        let enc_client_id = dec
            .read_bytes()
            .map_err(|_| FermataError::HandshakeFailed)?;
        dec.finish().map_err(|_| FermataError::HandshakeFailed)?;

        let hs_mat_c2s = combine_key_material(&self.ee_secret, &self.transcript_after_msg2);
        let k_c2s = prim::WipeOnDrop(prim::kdf_derive_key(CTX_HS_C2S_KEY, hs_mat_c2s.as_slice()));
        let n_c2s = derive_nonce24(CTX_HS_C2S_NONCE, hs_mat_c2s.as_slice());
        let plain_client_id =
            prim::aead_open(&k_c2s.0, &n_c2s, &self.transcript_after_msg2, enc_client_id)
                .map_err(|_| FermataError::HandshakeFailed)?;
        drop(k_c2s);

        let (client_pk_bytes, client_sig) = decode_identity_payload(&plain_client_id)?;
        let client_vk = VerifyingKey::from_bytes(client_pk_bytes);
        if let Some(expected) = self.expected_peer
            && expected != client_vk
        {
            return Err(FermataError::HandshakeFailed);
        }

        let sig_digest =
            build_sig_input(b"initiator", &self.transcript_after_msg2, &client_pk_bytes)?;
        client_vk
            .verify(&sig_digest, &client_sig)
            .map_err(|_| FermataError::HandshakeFailed)?;

        let final_hash = mix_transcript(&self.transcript_after_msg2, b"msg3", client_finish)?;
        Ok(TransportSession::from_handshake(
            ChannelRole::Responder,
            &self.ee_secret,
            final_hash,
            client_vk,
        ))
    }
}

/// Established bidirectional AEAD transport session produced by a verified handshake.
///
/// Each direction maintains independent `XChaCha20-Poly1305` keys, nonce salts, and strictly
/// monotonic `u64` sequence counters bound into frame AAD to block replay, reordering, or
/// reflection attacks.
pub struct TransportSession {
    role: ChannelRole,
    peer_key: VerifyingKey,
    handshake_hash: [u8; HASH_LEN],
    tx_key: SecretBytes,
    rx_key: SecretBytes,
    tx_salt: [u8; 16],
    rx_salt: [u8; 16],
    tx_seq: u64,
    rx_seq: u64,
}

impl TransportSession {
    fn from_handshake(
        role: ChannelRole,
        ee_secret: &SecretBytes,
        handshake_hash: [u8; HASH_LEN],
        peer_key: VerifyingKey,
    ) -> Self {
        let mat = combine_key_material(ee_secret, &handshake_hash);
        let mut k_c2s = prim::kdf_derive_key(CTX_TR_C2S_KEY, mat.as_slice());
        let mut k_s2c = prim::kdf_derive_key(CTX_TR_S2C_KEY, mat.as_slice());
        let salt_c2s = derive_salt16(CTX_TR_C2S_SALT, mat.as_slice());
        let salt_s2c = derive_salt16(CTX_TR_S2C_SALT, mat.as_slice());

        let c2s_secret = SecretBytes::from_vec(k_c2s.to_vec());
        let s2c_secret = SecretBytes::from_vec(k_s2c.to_vec());
        zeroize_slice(&mut k_c2s);
        zeroize_slice(&mut k_s2c);

        let (tx_key, rx_key, tx_salt, rx_salt) = match role {
            ChannelRole::Initiator => (c2s_secret, s2c_secret, salt_c2s, salt_s2c),
            ChannelRole::Responder => (s2c_secret, c2s_secret, salt_s2c, salt_c2s),
        };

        Self {
            role,
            peer_key,
            handshake_hash,
            tx_key,
            rx_key,
            tx_salt,
            rx_salt,
            tx_seq: 0,
            rx_seq: 0,
        }
    }

    /// Returns the authenticated `Ed25519` public key of the remote peer.
    pub const fn peer_verifying_key(&self) -> VerifyingKey {
        self.peer_key
    }

    /// Returns the 32-byte unique session binding hash computed over the full handshake transcript.
    pub const fn handshake_hash(&self) -> &[u8; HASH_LEN] {
        &self.handshake_hash
    }

    /// Returns this side's role in the session.
    pub const fn role(&self) -> ChannelRole {
        self.role
    }

    const fn tx_dir(&self) -> u8 {
        match self.role {
            ChannelRole::Initiator => DIR_C2S,
            ChannelRole::Responder => DIR_S2C,
        }
    }

    const fn rx_dir(&self) -> u8 {
        match self.role {
            ChannelRole::Initiator => DIR_S2C,
            ChannelRole::Responder => DIR_C2S,
        }
    }

    fn make_nonce(salt: &[u8; 16], seq: u64) -> [u8; AEAD_NONCE_LEN] {
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce[..16].copy_from_slice(salt);
        nonce[16..].copy_from_slice(&seq.to_be_bytes());
        nonce
    }

    fn make_aad(&self, dir: u8, seq: u64) -> [u8; HASH_LEN + 1 + 8] {
        let mut aad = [0u8; HASH_LEN + 1 + 8];
        aad[..HASH_LEN].copy_from_slice(&self.handshake_hash);
        aad[HASH_LEN] = dir;
        aad[HASH_LEN + 1..].copy_from_slice(&seq.to_be_bytes());
        aad
    }

    /// Encrypts and authenticates an outgoing application frame, advancing the send sequence counter.
    pub fn seal_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, FermataError> {
        let seq = self.tx_seq;
        let next_seq = seq.checked_add(1).ok_or(FermataError::NonceExhausted)?;
        let nonce = Self::make_nonce(&self.tx_salt, seq);
        let aad = self.make_aad(self.tx_dir(), seq);
        let mut key: [u8; SYMMETRIC_KEY_LEN] = self
            .tx_key
            .as_slice()
            .try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?;
        let ct = prim::aead_seal(&key, &nonce, &aad, plaintext);
        zeroize_slice(&mut key);
        let ct = ct?;
        self.tx_seq = next_seq;
        Ok(ct)
    }

    /// Decrypts and authenticates an incoming application frame at the expected receive sequence.
    ///
    /// Rejects replays, out-of-order frames, reflected frames, or tampered ciphertext.
    pub fn open_frame(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, FermataError> {
        let seq = self.rx_seq;
        let next_seq = seq.checked_add(1).ok_or(FermataError::NonceExhausted)?;
        let nonce = Self::make_nonce(&self.rx_salt, seq);
        let aad = self.make_aad(self.rx_dir(), seq);
        let mut key: [u8; SYMMETRIC_KEY_LEN] = self
            .rx_key
            .as_slice()
            .try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?;
        let pt = prim::aead_open(&key, &nonce, &aad, ciphertext);
        zeroize_slice(&mut key);
        let pt = pt?;
        self.rx_seq = next_seq;
        Ok(pt)
    }

    /// Ratchets both send and receive symmetric keys one-way, giving forward secrecy: a key
    /// captured after `rekey()` cannot decrypt frames sealed under earlier keys.
    ///
    /// This is a deterministic hash ratchet with no fresh key agreement, so it does not provide
    /// post-compromise security: anyone holding the current keys can derive every later key.
    ///
    /// Both peers must invoke `rekey()` at the same synchronized frame boundary.
    pub fn rekey(&mut self) {
        let mut next_tx = prim::kdf_derive_key(CTX_REKEY, self.tx_key.as_slice());
        let mut next_rx = prim::kdf_derive_key(CTX_REKEY, self.rx_key.as_slice());
        self.tx_key = SecretBytes::from_vec(next_tx.to_vec());
        self.rx_key = SecretBytes::from_vec(next_rx.to_vec());
        zeroize_slice(&mut next_tx);
        zeroize_slice(&mut next_rx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_handshake_encrypts_and_blocks_replay_and_reflection() -> Result<(), FermataError> {
        let client_id = SigningKeyPair::generate()?;
        let server_id = SigningKeyPair::generate()?;
        let client_vk = client_id.verifying_key();
        let server_vk = server_id.verifying_key();

        let (init, msg1) = ChannelInitiator::start(client_id, b"cantus-echo", Some(server_vk))?;
        let (resp, msg2) =
            ChannelResponder::accept(&server_id, b"cantus-echo", &msg1, Some(client_vk))?;
        let (msg3, mut client_sess) = init.finish(&msg2)?;
        let mut server_sess = resp.finish(&msg3)?;

        assert_eq!(client_sess.peer_verifying_key(), server_vk);
        assert_eq!(server_sess.peer_verifying_key(), client_vk);
        assert_eq!(client_sess.handshake_hash(), server_sess.handshake_hash());

        let f1 = client_sess.seal_frame(b"hello blind broker")?;
        // Reflection back to sender must fail (wrong direction + key).
        assert_eq!(
            client_sess.open_frame(&f1),
            Err(FermataError::DecryptionFailed)
        );
        // Server opens cleanly.
        assert_eq!(server_sess.open_frame(&f1)?, b"hello blind broker");
        // Replay of f1 must fail (rx_seq advanced to 1).
        assert_eq!(
            server_sess.open_frame(&f1),
            Err(FermataError::DecryptionFailed)
        );

        // Synchronized rekey works bidirectionally.
        client_sess.rekey();
        server_sess.rekey();
        let reply = server_sess.seal_frame(b"ack after rekey")?;
        assert_eq!(client_sess.open_frame(&reply)?, b"ack after rekey");
        Ok(())
    }

    #[test]
    fn mismatched_prologue_or_expected_peer_fails_closed() -> Result<(), FermataError> {
        let client_id = SigningKeyPair::generate()?;
        let server_id = SigningKeyPair::generate()?;
        let wrong_id = SigningKeyPair::generate()?;

        let (init, msg1) =
            ChannelInitiator::start(client_id, b"scope-a", Some(wrong_id.verifying_key()))?;
        let (_resp, msg2) = ChannelResponder::accept(&server_id, b"scope-a", &msg1, None)?;
        assert_eq!(
            init.finish(&msg2).err(),
            Some(FermataError::HandshakeFailed)
        );
        Ok(())
    }
}
