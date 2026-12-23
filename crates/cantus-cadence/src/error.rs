//! Structured error types for `cantus-cadence`.

use core::fmt;

use cantus_fermata::FermataError;
use cantus_tonic::TonicError;

/// Errors returned by `cantus-cadence` CRDT, sync, blob, and storage operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CadenceError {
    /// Invalid entity descriptor or field representation.
    Schema(crate::SchemaError),
    /// Underlying `cantus-tonic` error.
    Tonic(TonicError),
    /// Underlying `cantus-fermata` encryption or authentication error.
    Fermata(FermataError),
    /// Operation targeted a record that has already been permanently crypto-shredded.
    RecordShredded,
    /// Requested record, field, or blob chunk does not exist.
    NotFound,
    /// A snapshot changed during batch preparation.
    StaleRevision,
    /// No space for all required delivery slots.
    OutboxFull,
    /// Required entity field was missing from a stored record (e.g., after schema evolution).
    MissingField(String),
    /// Attempted a text CRDT operation on a field holding a non-text scalar value.
    FieldTypeMismatch,
    /// Binary sync frame or operation payload was malformed.
    InvalidOperation,
    /// A closure cannot become a detached query.
    UnsupportedWatchPredicate,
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
    /// An authenticated op (or a value inside it) uses an op version, op kind, or value tag this
    /// build does not understand, typically because a newer peer wrote it. Remote ops failing
    /// this way are quarantined and apply after the local build is upgraded.
    UnsupportedOpVersion,
    /// A remote op was sealed under a retired (historical) epoch key outside the acceptance
    /// policy registered for that key. The op is quarantined in the evictable class, never
    /// dropped: widen the policy (e.g. [`crate::CadenceEngine::add_historical_key_with_seq_cutoff`])
    /// to accept it (an evicted op is pulled from the relay again) or discard it explicitly.
    RetiredKeyWrite,
    /// A single op is too large to seal and transmit (`len` bytes or text ops, `max` permitted).
    OpTooLarge {
        /// Actual size of the offending op.
        len: usize,
        /// Maximum permitted size.
        max: usize,
    },
    /// A record's encrypted snapshot would exceed the size that can be sealed and stored.
    RecordTooLarge {
        /// Sealed snapshot size in bytes (`0` when the snapshot could not be sealed at all).
        len: usize,
        /// Maximum permitted sealed snapshot size in bytes.
        max: usize,
    },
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
            Self::StaleRevision => f.write_str("stale record revision"),
            Self::OutboxFull => f.write_str("outbox full"),
            Self::NotFound => f.write_str("record or chunk not found"),
            Self::MissingField(field) => write!(f, "missing required entity field '{field}'"),
            Self::FieldTypeMismatch => f.write_str("field type mismatch"),
            Self::Schema(error) => error.fmt(f),
            Self::UnsupportedWatchPredicate => f.write_str("watch requires declarative predicates"),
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
            Self::UnsupportedOpVersion => {
                f.write_str("op version, kind, or value tag not supported by this build")
            }
            Self::RetiredKeyWrite => {
                f.write_str("remote op sealed under a retired epoch key outside its policy")
            }
            Self::OpTooLarge { len, max } => {
                write!(f, "op size {len} exceeds maximum allowed {max}")
            }
            Self::RecordTooLarge { len, max } => {
                write!(
                    f,
                    "record snapshot size {len} exceeds maximum allowed {max}"
                )
            }
        }
    }
}

impl std::error::Error for CadenceError {}
