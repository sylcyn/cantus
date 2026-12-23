//! Out-of-band chunked, content-addressed (`BLAKE3`), `Fermata`-encrypted attachment storage.
//!
//! Large binaries (PDFs, images, backups) are split into encrypted chunks fetched lazily on demand
//! so the live CRDT sync log stays compact and fast on mobile devices.

use cantus_fermata::{
    EnvelopeContext, EpochKey, PaddingProfile, VaultEnvelope, VaultRecipient, blake3_hash,
    random_array,
};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{OctaveId, OpusId, RecordId};

use crate::error::CadenceError;

/// Default plaintext chunk size (256 KiB).
pub const DEFAULT_BLOB_CHUNK_BYTES: usize = 256 * 1024;

const MANIFEST_MAGIC: &[u8; 4] = b"CDBL";
const MANIFEST_VERSION: u8 = 1;

/// Single encrypted attachment chunk addressed by the `BLAKE3` hash of its `Fermata` ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedBlobChunk {
    /// Content-addressed `BLAKE3` digest of `fermata_envelope`.
    pub chunk_hash: [u8; 32],
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Padded, AAD-bound `Fermata` Vault envelope sealing this chunk's plaintext slice.
    pub fermata_envelope: Vec<u8>,
}

/// Compact manifest describing a chunked encrypted attachment (storable inside a record field).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobManifest {
    /// Unique identifier for this attachment (bound into every chunk's `Fermata` AAD).
    pub blob_id: RecordId,
    /// Total original unencrypted byte length.
    pub total_len: u64,
    /// `BLAKE3` digest of the complete unencrypted attachment for end-to-end integrity verification.
    pub plaintext_hash: [u8; 32],
    /// Ordered list of ciphertext `chunk_hash`es to fetch lazily and reassemble.
    pub chunk_hashes: Vec<[u8; 32]>,
}

impl BlobManifest {
    /// Encodes the manifest into canonical binary bytes (e.g., to embed inside [`crate::domain::record::FieldValue::Bytes`]).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CadenceError> {
        let count =
            u32::try_from(self.chunk_hashes.len()).map_err(|_| CadenceError::InvalidOperation)?;
        let mut enc = WireEncoder::with_capacity(96 + self.chunk_hashes.len() * 37);
        enc.write_bytes(MANIFEST_MAGIC)?;
        enc.write_u8(MANIFEST_VERSION);
        enc.write_id16(self.blob_id.as_bytes());
        enc.write_u64(self.total_len);
        enc.write_bytes(&self.plaintext_hash)?;
        enc.write_array_header(count);
        for hash in &self.chunk_hashes {
            enc.write_bytes(hash)?;
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`BlobManifest`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CadenceError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != MANIFEST_MAGIC {
            return Err(CadenceError::InvalidOperation);
        }
        if dec.read_u8()? != MANIFEST_VERSION {
            return Err(CadenceError::InvalidOperation);
        }
        let blob_id = RecordId::from_bytes(dec.read_id16()?);
        let total_len = dec.read_u64()?;
        let plaintext_hash: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| CadenceError::InvalidOperation)?;
        let count = dec.enter_array()? as usize;
        let mut chunk_hashes = Vec::with_capacity(count.min(1_024));
        for _ in 0..count {
            let h: [u8; 32] = dec
                .read_bytes()?
                .try_into()
                .map_err(|_| CadenceError::InvalidOperation)?;
            chunk_hashes.push(h);
        }
        dec.exit_array();
        dec.finish()?;

        Ok(Self {
            blob_id,
            total_len,
            plaintext_hash,
            chunk_hashes,
        })
    }
}

/// Splits `data` into chunks of at most `chunk_size` bytes and seals each in a `Fermata` envelope
/// bound to `(opus_id, octave_id, blob_id, chunk_index)`.
pub fn seal_blob_chunks(
    opus_id: OpusId,
    octave_id: OctaveId,
    data: &[u8],
    epoch_key: &EpochKey,
    chunk_size: usize,
) -> Result<(BlobManifest, Vec<EncryptedBlobChunk>), CadenceError> {
    let effective_chunk = chunk_size.max(1);
    let blob_id = RecordId::from_bytes(random_array::<16>()?);
    let plaintext_hash = blake3_hash(data);
    let total_len = u64::try_from(data.len()).map_err(|_| CadenceError::InvalidOperation)?;

    let mut chunk_hashes = Vec::new();
    let mut chunks = Vec::new();

    // Even empty 0-byte attachments emit one chunk so manifest handling is uniform.
    let slices: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(effective_chunk).collect()
    };

    for (idx, slice) in slices.into_iter().enumerate() {
        let ctx = EnvelopeContext {
            opus_id,
            octave_id,
            record_id: blob_id,
            version: idx as u64,
        };
        let envelope = VaultEnvelope::seal(
            &ctx,
            slice,
            &[VaultRecipient::Epoch(epoch_key)],
            PaddingProfile::Bucket4K,
        )?;
        let chunk_hash = blake3_hash(&envelope);
        chunk_hashes.push(chunk_hash);
        chunks.push(EncryptedBlobChunk {
            chunk_hash,
            opus_id,
            octave_id,
            fermata_envelope: envelope,
        });
    }

    let manifest = BlobManifest {
        blob_id,
        total_len,
        plaintext_hash,
        chunk_hashes,
    };
    Ok((manifest, chunks))
}

/// Verifies every chunk's `BLAKE3` content hash, opens each `Fermata` envelope with strict chunk-index
/// AAD binding, and validates the final reassembled `plaintext_hash`.
pub fn open_blob_chunks<F>(
    opus_id: OpusId,
    octave_id: OctaveId,
    manifest: &BlobManifest,
    epoch_key: &EpochKey,
    mut fetch_chunk: F,
) -> Result<Vec<u8>, CadenceError>
where
    F: FnMut(&[u8; 32]) -> Result<Option<EncryptedBlobChunk>, CadenceError>,
{
    let expected_len =
        usize::try_from(manifest.total_len).map_err(|_| CadenceError::InvalidOperation)?;
    let mut out = Vec::new();

    for (idx, expected_hash) in manifest.chunk_hashes.iter().enumerate() {
        let chunk =
            fetch_chunk(expected_hash)?.ok_or(CadenceError::MissingBlobChunk(*expected_hash))?;
        let actual_hash = blake3_hash(&chunk.fermata_envelope);
        if actual_hash != *expected_hash || chunk.chunk_hash != *expected_hash {
            return Err(CadenceError::BlobIntegrityFailed);
        }
        let ctx = EnvelopeContext {
            opus_id,
            octave_id,
            record_id: manifest.blob_id,
            version: idx as u64,
        };
        let mut pt = VaultEnvelope::open_with_epoch(&ctx, &chunk.fermata_envelope, epoch_key)?;
        out.extend_from_slice(&pt);
        cantus_tonic::secret::zeroize_slice(&mut pt);
        if out.len() > expected_len {
            return Err(CadenceError::BlobIntegrityFailed);
        }
    }

    if out.len() != expected_len || blake3_hash(&out) != manifest.plaintext_hash {
        return Err(CadenceError::BlobIntegrityFailed);
    }
    Ok(out)
}
