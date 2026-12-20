//! Structured error types for `cantus-cadence`.

use core::fmt;

use cantus_fermata::FermataError;
use cantus_tonic::TonicError;

/// Errors returned by `cantus-cadence` CRDT, sync, blob, and storage operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CadenceError {
    /// Underlying `cantus-tonic` error.
    Tonic(TonicError),
    /// Underlying `cantus-fermata` encryption or authentication error.
    Fermata(FermataError),
    /// Operation targeted a record that has already been permanently crypto-shredded.
    RecordShredded,
    /// Requested record, field, or blob chunk does not exist.
    NotFound,
    /// Required entity field was missing from a stored record (e.g., after schema evolution).
    MissingField(String),
    /// Attempted a text CRDT operation on a field holding a non-text scalar value.
    FieldTypeMismatch,
    /// Binary sync frame or operation payload was malformed.
    InvalidOperation,
    /// Chunk hash verification failed during attachment reassembly (tampering detected).
    BlobIntegrityFailed,
    /// Requested attachment chunk was missing from the blob store.
    MissingBlobChunk([u8; 32]),
    /// Sync transport failed to transmit or receive a frame.
    Transport(String),
    /// Storage adapter error.
    Storage(String),
    /// Pure-Rust schema migration error.
    MigrationFailed(String),
    /// The durable per-Octave remote-op quarantine is at capacity, so a pulled remote op could be
    /// neither applied nor stored. The sync cursor was left **before** that op (nothing is lost):
    /// register the missing epoch key(s) or discard unrecoverable quarantined ops, then sync again.
    QuarantineFull,
    /// A remote op targets a record whose local snapshot is sealed under an epoch key that is not
    /// registered in the engine's historical keyring; the op is quarantined and applies once the
    /// key is added.
    LocalSnapshotKeyMissing,
}

impl From<TonicError> for CadenceError {
    fn from(err: TonicError) -> Self {
        Self::Tonic(err)
    }
}

impl From<FermataError> for CadenceError {
    fn from(err: FermataError) -> Self {
        Self::Fermata(err)
    }
}

impl fmt::Display for CadenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tonic(e) => write!(f, "tonic error: {e}"),
            Self::Fermata(e) => write!(f, "fermata error: {e}"),
            Self::RecordShredded => f.write_str("record has been permanently crypto-shredded"),
            Self::NotFound => f.write_str("record or chunk not found"),
            Self::MissingField(field) => write!(f, "missing required entity field '{field}'"),
            Self::FieldTypeMismatch => f.write_str("field type mismatch"),
            Self::InvalidOperation => f.write_str("malformed sync operation"),
            Self::BlobIntegrityFailed => f.write_str("blob chunk content hash mismatch"),
            Self::MissingBlobChunk(_) => f.write_str("missing attachment chunk"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::Storage(msg) => write!(f, "storage error: {msg}"),
            Self::MigrationFailed(msg) => write!(f, "migration error: {msg}"),
            Self::QuarantineFull => {
                f.write_str("remote op quarantine is full; sync cursor held before the unstored op")
            }
            Self::LocalSnapshotKeyMissing => {
                f.write_str("local snapshot key missing from historical keyring")
            }
        }
    }
}

impl std::error::Error for CadenceError {}
