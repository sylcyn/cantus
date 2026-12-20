//! `Fermata` binary Vault envelope standard with AAD context binding and multi-recipient wrapping.

use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::secret::zeroize_slice;
use cantus_tonic::{OctaveId, OpusId, RecordId, SecretBytes};

use crate::error::FermataError;
use crate::keys::{AppKey, EpochKey, HybridKeyPair, HybridPublicKey, KeyId, RecordDek};
use crate::padding::{self, PaddingProfile};
use crate::prim::{self, AEAD_NONCE_LEN, MLKEM768_CT_LEN, X25519_KEY_LEN};
use crate::{CipherSuite, ENVELOPE_VERSION, EnvelopeMode};

const ENVELOPE_MAGIC: &[u8; 4] = b"FRMT";
const WRAP_KIND_SYMMETRIC_EPOCH: u8 = 0x01;
const WRAP_KIND_HYBRID_PQ: u8 = 0x02;
const MAX_RECIPIENTS: usize = 64;

/// External context bound into every `Fermata` envelope's AEAD Associated Data (AAD).
///
/// The caller supplies this context from its local database slot or request metadata during both
/// `seal` and `open`, defeating ciphertext swapping across records/Octaves and version tampering.
/// Preventing state rollback requires the caller to supply `version` from a trusted monotonic
/// source or signed chain rather than an untrusted server field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnvelopeContext {
    /// Owning `Opus` (organization) identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` (tenant / location) identifier.
    pub octave_id: OctaveId,
    /// Target record identifier.
    pub record_id: RecordId,
    /// Monotonic record version bound into AAD (caller must track expected minimum version to
    /// detect rollback).
    pub version: u64,
}

/// Recipient target for sealing a [`VaultEnvelope`].
pub enum VaultRecipient<'a> {
    /// Wrap the record DEK under a symmetric `Octave` or `Group` [`EpochKey`].
    Epoch(&'a EpochKey),
    /// Wrap the record DEK asymmetrically using hybrid `X25519 + ML-KEM-768` (e.g., Octave Escrow).
    HybridPq(&'a HybridPublicKey),
}

/// Public metadata for one wrapped DEK slot inside an envelope header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientSlotSummary {
    /// Wrapped under a symmetric [`EpochKey`].
    SymmetricEpoch {
        /// Key fingerprint.
        key_id: KeyId,
        /// Epoch number.
        epoch: u32,
    },
    /// Wrapped under a hybrid `X25519 + ML-KEM-768` public key.
    HybridPq {
        /// Recipient key fingerprint.
        key_id: KeyId,
    },
}

/// Unencrypted public header parsed from a `Fermata` binary envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Format version byte.
    pub version: u8,
    /// Cryptographic operating mode (`Vault` or reserved `Stream`).
    pub mode: EnvelopeMode,
    /// Cipher suite identifier.
    pub cipher_suite: CipherSuite,
    /// Summary of recipient key slots present in this envelope.
    pub recipients: Vec<RecipientSlotSummary>,
}

enum WrappedSlot {
    SymmetricEpoch {
        key_id: KeyId,
        epoch: u32,
        nonce: [u8; AEAD_NONCE_LEN],
        ciphertext: Vec<u8>,
    },
    HybridPq {
        recipient_key_id: KeyId,
        ephemeral_x25519_pk: [u8; X25519_KEY_LEN],
        mlkem_ct: Vec<u8>,
        nonce: [u8; AEAD_NONCE_LEN],
        ciphertext: Vec<u8>,
    },
}

/// Stateless operations for sealing, inspecting, and opening `Fermata` Vault envelopes.
pub struct VaultEnvelope;

impl VaultEnvelope {
    /// Seals `plaintext` into a canonical `Fermata` Vault binary envelope bound to `ctx`.
    ///
    /// A fresh random 256-bit [`RecordDek`] is generated per call, wrapped for every recipient in
    /// `recipients`, and used to seal the bucket-padded payload with full header + context AAD.
    pub fn seal(
        ctx: &EnvelopeContext,
        plaintext: &[u8],
        recipients: &[VaultRecipient<'_>],
        padding_profile: PaddingProfile,
    ) -> Result<Vec<u8>, FermataError> {
        if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
            return Err(FermataError::NoRecipients);
        }

        let dek = RecordDek::generate()?;
        let dek_raw = prim::WipeOnDrop(dek.raw_key()?);

        let mut slots = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            match recipient {
                VaultRecipient::Epoch(epoch_key) => {
                    let kek = prim::WipeOnDrop(epoch_key.raw_key()?);
                    let nonce = prim::random_array::<AEAD_NONCE_LEN>()?;
                    let wrap_aad = build_wrap_aad(
                        ctx,
                        WRAP_KIND_SYMMETRIC_EPOCH,
                        epoch_key.key_id(),
                        epoch_key.epoch(),
                    );
                    let ct = prim::aead_seal(&kek.0, &nonce, &wrap_aad, &dek_raw.0);
                    drop(kek);
                    slots.push(WrappedSlot::SymmetricEpoch {
                        key_id: epoch_key.key_id(),
                        epoch: epoch_key.epoch(),
                        nonce,
                        ciphertext: ct?,
                    });
                }
                VaultRecipient::HybridPq(recipient_pk) => {
                    let encap = prim::hybrid_kem_encap(
                        recipient_pk.x25519_bytes(),
                        recipient_pk.mlkem_bytes(),
                    )?;
                    let kek = prim::WipeOnDrop::<32>(
                        encap
                            .shared_secret
                            .as_slice()
                            .try_into()
                            .map_err(|_| FermataError::InvalidKeyMaterial)?,
                    );
                    let nonce = prim::random_array::<AEAD_NONCE_LEN>()?;
                    let wrap_aad =
                        build_wrap_aad(ctx, WRAP_KIND_HYBRID_PQ, recipient_pk.key_id(), 0);
                    let ct = prim::aead_seal(&kek.0, &nonce, &wrap_aad, &dek_raw.0);
                    drop(kek);
                    slots.push(WrappedSlot::HybridPq {
                        recipient_key_id: recipient_pk.key_id(),
                        ephemeral_x25519_pk: encap.ephemeral_x25519_pk,
                        mlkem_ct: encap.mlkem_ciphertext,
                        nonce,
                        ciphertext: ct?,
                    });
                }
            }
        }

        let header_bytes = encode_header(
            ENVELOPE_VERSION,
            EnvelopeMode::Vault,
            CipherSuite::XChaCha20Poly1305X25519MlKem768Blake3,
            &slots,
        )?;

        let mut padded_pt = padding::pad(plaintext, padding_profile)?;
        let payload_nonce = prim::random_array::<AEAD_NONCE_LEN>()?;
        let payload_aad = build_payload_aad(&header_bytes, ctx);
        let payload_ct = prim::aead_seal(&dek_raw.0, &payload_nonce, &payload_aad, &padded_pt);

        zeroize_slice(&mut padded_pt);
        drop(dek_raw);
        let payload_ct = payload_ct?;

        let mut frame = WireEncoder::with_capacity(header_bytes.len() + payload_ct.len() + 64);
        frame.write_bytes(ENVELOPE_MAGIC)?;
        frame.write_bytes(&header_bytes)?;
        frame.write_bytes(&payload_nonce)?;
        frame.write_bytes(&payload_ct)?;
        Ok(frame.finish())
    }

    /// Convenience helper to seal a single-user record directly under an isolated [`AppKey`].
    pub fn seal_for_app(
        ctx: &EnvelopeContext,
        plaintext: &[u8],
        app_key: &AppKey,
        padding_profile: PaddingProfile,
    ) -> Result<Vec<u8>, FermataError> {
        let epoch_view = app_key.as_epoch_key()?;
        Self::seal(
            ctx,
            plaintext,
            &[VaultRecipient::Epoch(&epoch_view)],
            padding_profile,
        )
    }

    /// Parses the unencrypted header and recipient slot list without attempting decryption.
    pub fn inspect_header(envelope_bytes: &[u8]) -> Result<EnvelopeHeader, FermataError> {
        let parsed = decode_envelope(envelope_bytes)?;
        let recipients = parsed
            .slots
            .iter()
            .map(|slot| match slot {
                WrappedSlot::SymmetricEpoch { key_id, epoch, .. } => {
                    RecipientSlotSummary::SymmetricEpoch {
                        key_id: *key_id,
                        epoch: *epoch,
                    }
                }
                WrappedSlot::HybridPq {
                    recipient_key_id, ..
                } => RecipientSlotSummary::HybridPq {
                    key_id: *recipient_key_id,
                },
            })
            .collect();

        Ok(EnvelopeHeader {
            version: parsed.version,
            mode: parsed.mode,
            cipher_suite: parsed.cipher_suite,
            recipients,
        })
    }

    /// Opens and authenticates a Vault envelope using a symmetric [`EpochKey`].
    pub fn open_with_epoch(
        ctx: &EnvelopeContext,
        envelope_bytes: &[u8],
        epoch_key: &EpochKey,
    ) -> Result<Vec<u8>, FermataError> {
        let parsed = decode_envelope(envelope_bytes)?;
        ensure_vault_mode(parsed.mode)?;

        let slot = parsed.slots.iter().find_map(|s| match s {
            WrappedSlot::SymmetricEpoch {
                key_id,
                epoch,
                nonce,
                ciphertext,
            } if *key_id == epoch_key.key_id() && *epoch == epoch_key.epoch() => {
                Some((nonce, ciphertext))
            }
            _ => None,
        });

        let (wrap_nonce, wrapped_dek) = slot.ok_or(FermataError::RecipientNotFound)?;

        let mut kek = epoch_key.raw_key()?;
        let wrap_aad = build_wrap_aad(
            ctx,
            WRAP_KIND_SYMMETRIC_EPOCH,
            epoch_key.key_id(),
            epoch_key.epoch(),
        );
        let dek_vec = prim::aead_open(&kek, wrap_nonce, &wrap_aad, wrapped_dek);
        zeroize_slice(&mut kek);

        let dek = RecordDek::from_bytes(SecretBytes::from_vec(dek_vec?))?;
        decrypt_payload(
            &dek,
            &parsed.header_bytes,
            ctx,
            &parsed.payload_nonce,
            parsed.payload_ct,
        )
    }

    /// Convenience helper to open a single-user record sealed with an [`AppKey`].
    pub fn open_with_app(
        ctx: &EnvelopeContext,
        envelope_bytes: &[u8],
        app_key: &AppKey,
    ) -> Result<Vec<u8>, FermataError> {
        let epoch_view = app_key.as_epoch_key()?;
        Self::open_with_epoch(ctx, envelope_bytes, &epoch_view)
    }

    /// Opens and authenticates a Vault envelope using a hybrid `X25519 + ML-KEM-768` [`HybridKeyPair`].
    pub fn open_with_hybrid(
        ctx: &EnvelopeContext,
        envelope_bytes: &[u8],
        keypair: &HybridKeyPair,
    ) -> Result<Vec<u8>, FermataError> {
        let parsed = decode_envelope(envelope_bytes)?;
        ensure_vault_mode(parsed.mode)?;

        let slot = parsed.slots.iter().find_map(|s| match s {
            WrappedSlot::HybridPq {
                recipient_key_id,
                ephemeral_x25519_pk,
                mlkem_ct,
                nonce,
                ciphertext,
            } if *recipient_key_id == keypair.key_id() => {
                Some((ephemeral_x25519_pk, mlkem_ct, nonce, ciphertext))
            }
            _ => None,
        });

        let (eph_pk, mlkem_ct, wrap_nonce, wrapped_dek) =
            slot.ok_or(FermataError::RecipientNotFound)?;

        let shared = prim::hybrid_kem_decap(
            keypair.x25519_sk(),
            keypair.public_key().x25519_bytes(),
            keypair.mlkem_seed(),
            keypair.public_key().mlkem_bytes(),
            eph_pk,
            mlkem_ct,
        )?;

        let mut kek: [u8; 32] = shared
            .as_slice()
            .try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?;
        let wrap_aad = build_wrap_aad(ctx, WRAP_KIND_HYBRID_PQ, keypair.key_id(), 0);
        let dek_vec = prim::aead_open(&kek, wrap_nonce, &wrap_aad, wrapped_dek);
        zeroize_slice(&mut kek);

        let dek = RecordDek::from_bytes(SecretBytes::from_vec(dek_vec?))?;
        decrypt_payload(
            &dek,
            &parsed.header_bytes,
            ctx,
            &parsed.payload_nonce,
            parsed.payload_ct,
        )
    }

    /// Encodes a minimal placeholder header carrying `EnvelopeMode::Stream` (for protocol tests).
    #[cfg(test)]
    pub(crate) fn encode_stream_placeholder() -> Result<Vec<u8>, FermataError> {
        let header_bytes = encode_header(
            ENVELOPE_VERSION,
            EnvelopeMode::Stream,
            CipherSuite::XChaCha20Poly1305X25519MlKem768Blake3,
            &[],
        )?;
        let mut frame = WireEncoder::new();
        frame.write_bytes(ENVELOPE_MAGIC)?;
        frame.write_bytes(&header_bytes)?;
        frame.write_bytes(&[0u8; AEAD_NONCE_LEN])?;
        frame.write_bytes(&[])?;
        Ok(frame.finish())
    }
}

struct DecodedEnvelope<'a> {
    version: u8,
    mode: EnvelopeMode,
    cipher_suite: CipherSuite,
    header_bytes: Vec<u8>,
    slots: Vec<WrappedSlot>,
    payload_nonce: [u8; AEAD_NONCE_LEN],
    payload_ct: &'a [u8],
}

const fn ensure_vault_mode(mode: EnvelopeMode) -> Result<(), FermataError> {
    match mode {
        EnvelopeMode::Vault => Ok(()),
        EnvelopeMode::Stream => Err(FermataError::UnsupportedMode(EnvelopeMode::Stream as u8)),
    }
}

fn decrypt_payload(
    dek: &RecordDek,
    header_bytes: &[u8],
    ctx: &EnvelopeContext,
    payload_nonce: &[u8; AEAD_NONCE_LEN],
    payload_ct: &[u8],
) -> Result<Vec<u8>, FermataError> {
    let mut dek_raw = dek.raw_key()?;
    let payload_aad = build_payload_aad(header_bytes, ctx);
    let padded_pt = prim::aead_open(&dek_raw, payload_nonce, &payload_aad, payload_ct);
    zeroize_slice(&mut dek_raw);
    padding::unpad(padded_pt?)
}

fn build_wrap_aad(ctx: &EnvelopeContext, wrap_kind: u8, key_id: KeyId, epoch: u32) -> Vec<u8> {
    let mut enc = WireEncoder::with_capacity(128);
    enc.write_u8(ENVELOPE_VERSION);
    enc.write_u8(EnvelopeMode::Vault as u8);
    enc.write_u16(CipherSuite::XChaCha20Poly1305X25519MlKem768Blake3 as u16);
    enc.write_id16(ctx.opus_id.as_bytes());
    enc.write_id16(ctx.octave_id.as_bytes());
    enc.write_id16(ctx.record_id.as_bytes());
    enc.write_u64(ctx.version);
    enc.write_u8(wrap_kind);
    enc.write_id16(key_id.as_bytes());
    enc.write_u32(epoch);
    enc.finish()
}

fn build_payload_aad(header_bytes: &[u8], ctx: &EnvelopeContext) -> Vec<u8> {
    let mut enc = WireEncoder::with_capacity(header_bytes.len() + 96);
    // Length-prefixed header binding prevents any header/recipient/suite tampering.
    let header_hash = prim::hash(header_bytes);
    enc.write_u8(ENVELOPE_VERSION);
    enc.write_id16(ctx.opus_id.as_bytes());
    enc.write_id16(ctx.octave_id.as_bytes());
    enc.write_id16(ctx.record_id.as_bytes());
    enc.write_u64(ctx.version);
    // `header_hash` is a fixed 32-byte BLAKE3 digest, so `write_bytes` cannot fail length bounds.
    let _ = enc.write_bytes(&header_hash);
    enc.finish()
}

fn encode_header(
    version: u8,
    mode: EnvelopeMode,
    suite: CipherSuite,
    slots: &[WrappedSlot],
) -> Result<Vec<u8>, FermataError> {
    let count = u32::try_from(slots.len()).map_err(|_| FermataError::InvalidEnvelope)?;
    let mut enc = WireEncoder::new();
    enc.write_u8(version);
    enc.write_u8(mode as u8);
    enc.write_u16(suite as u16);
    enc.write_array_header(count);

    for slot in slots {
        match slot {
            WrappedSlot::SymmetricEpoch {
                key_id,
                epoch,
                nonce,
                ciphertext,
            } => {
                enc.write_u8(WRAP_KIND_SYMMETRIC_EPOCH);
                enc.write_id16(key_id.as_bytes());
                enc.write_u32(*epoch);
                enc.write_bytes(nonce)?;
                enc.write_bytes(ciphertext)?;
            }
            WrappedSlot::HybridPq {
                recipient_key_id,
                ephemeral_x25519_pk,
                mlkem_ct,
                nonce,
                ciphertext,
            } => {
                enc.write_u8(WRAP_KIND_HYBRID_PQ);
                enc.write_id16(recipient_key_id.as_bytes());
                enc.write_bytes(ephemeral_x25519_pk)?;
                enc.write_bytes(mlkem_ct)?;
                enc.write_bytes(nonce)?;
                enc.write_bytes(ciphertext)?;
            }
        }
    }

    Ok(enc.finish())
}

fn decode_envelope(envelope_bytes: &[u8]) -> Result<DecodedEnvelope<'_>, FermataError> {
    let mut frame = WireDecoder::new(envelope_bytes);
    let magic = frame.read_bytes()?;
    if magic != ENVELOPE_MAGIC {
        return Err(FermataError::InvalidEnvelope);
    }
    let header_slice = frame.read_bytes()?;
    let payload_nonce: [u8; AEAD_NONCE_LEN] = frame
        .read_bytes()?
        .try_into()
        .map_err(|_| FermataError::InvalidEnvelope)?;
    let payload_ct = frame.read_bytes()?;
    frame.finish()?;

    let mut hdr = WireDecoder::new(header_slice);
    let version = hdr.read_u8()?;
    if version != ENVELOPE_VERSION {
        return Err(FermataError::UnsupportedVersion(version));
    }

    let mode_byte = hdr.read_u8()?;
    let mode = EnvelopeMode::from_u8(mode_byte).ok_or(FermataError::UnsupportedMode(mode_byte))?;

    let suite_u16 = hdr.read_u16()?;
    let cipher_suite =
        CipherSuite::from_u16(suite_u16).ok_or(FermataError::UnsupportedCipherSuite(suite_u16))?;

    let slot_count = hdr.enter_array()? as usize;
    if slot_count > MAX_RECIPIENTS {
        return Err(FermataError::InvalidEnvelope);
    }

    let mut slots = Vec::with_capacity(slot_count);
    for _ in 0..slot_count {
        let kind = hdr.read_u8()?;
        match kind {
            WRAP_KIND_SYMMETRIC_EPOCH => {
                let key_id = KeyId::from_bytes(hdr.read_id16()?);
                let epoch = hdr.read_u32()?;
                let nonce: [u8; AEAD_NONCE_LEN] = hdr
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| FermataError::InvalidEnvelope)?;
                let ciphertext = hdr.read_bytes()?.to_vec();
                slots.push(WrappedSlot::SymmetricEpoch {
                    key_id,
                    epoch,
                    nonce,
                    ciphertext,
                });
            }
            WRAP_KIND_HYBRID_PQ => {
                let recipient_key_id = KeyId::from_bytes(hdr.read_id16()?);
                let ephemeral_x25519_pk: [u8; X25519_KEY_LEN] = hdr
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| FermataError::InvalidEnvelope)?;
                let mlkem_ct = hdr.read_bytes()?.to_vec();
                if mlkem_ct.len() != MLKEM768_CT_LEN {
                    return Err(FermataError::InvalidEnvelope);
                }
                let nonce: [u8; AEAD_NONCE_LEN] = hdr
                    .read_bytes()?
                    .try_into()
                    .map_err(|_| FermataError::InvalidEnvelope)?;
                let ciphertext = hdr.read_bytes()?.to_vec();
                slots.push(WrappedSlot::HybridPq {
                    recipient_key_id,
                    ephemeral_x25519_pk,
                    mlkem_ct,
                    nonce,
                    ciphertext,
                });
            }
            _ => return Err(FermataError::InvalidEnvelope),
        }
    }
    hdr.exit_array();
    hdr.finish()?;

    Ok(DecodedEnvelope {
        version,
        mode,
        cipher_suite,
        header_bytes: header_slice.to_vec(),
        slots,
        payload_nonce,
        payload_ct,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_stream_mode_is_recognized_and_cleanly_rejected_by_vault() -> Result<(), FermataError>
    {
        let placeholder = VaultEnvelope::encode_stream_placeholder()?;
        let header = VaultEnvelope::inspect_header(&placeholder)?;
        assert_eq!(header.mode, EnvelopeMode::Stream);

        let ctx = EnvelopeContext {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            record_id: RecordId::from_bytes([0x01; 16]),
            version: 1,
        };
        let epoch = EpochKey::generate(1)?;
        assert_eq!(
            VaultEnvelope::open_with_epoch(&ctx, &placeholder, &epoch),
            Err(FermataError::UnsupportedMode(EnvelopeMode::Stream as u8))
        );
        Ok(())
    }
}
