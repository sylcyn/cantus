//! Pure cryptographic audit ledger primitives: [`AuditEvent`], [`SignedAuditEntry`],
//! [`AuditCheckpoint`], [`AuditBundle`], [`PrunedRangeSummary`], and offline chain verification.

use std::collections::BTreeMap;

use cantus_fermata::{
    EnvelopeContext, EpochKey, KeyId, PaddingProfile, SigningKeyPair, VaultEnvelope,
    VaultRecipient, VerifyingKey, blake3_hash,
};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::secret::ct_eq;
use cantus_tonic::{DeviceId, OctaveId, OpusId, RecordId, SpanId, TraceId, UserId};

use crate::error::ScoreError;
use crate::trace::TraceContext;

const ENTRY_HASH_DOMAIN: &[u8] = b"cantus.score.v1.entry-hash\0";
const CHECKPOINT_DOMAIN: &[u8] = b"cantus.score.v1.checkpoint\0";
const BUNDLE_DOMAIN_V1: &[u8] = b"cantus.score.v1.bundle\0";
const BUNDLE_DOMAIN_V2: &[u8] = b"cantus.score.v2.bundle\0";
const PRUNED_DOMAIN: &[u8] = b"cantus.score.v1.pruned-range\0";
const ENTRY_MAGIC: &[u8; 4] = b"SCOR";
const ENTRY_VERSION: u8 = 1;
const EVENT_VERSION_V1: u8 = 1;
const EVENT_VERSION_V2: u8 = 2;
const EVENT_VERSION_V3: u8 = 3;
const BUNDLE_MAGIC: &[u8; 4] = b"SCBD";
const BUNDLE_VERSION_V1: u8 = 1;
const BUNDLE_VERSION_V2: u8 = 2;

/// Severity tier for configurable sink filtering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AuditSeverity {
    /// Low-level security diagnostics.
    Debug = 1,
    /// Standard operational security event (e.g., successful login, token issuance).
    #[default]
    Info = 2,
    /// Notable administrative change (e.g., role assigned, group created).
    Notice = 3,
    /// Suspicious or sensitive event (e.g., failed MFA, password reset, role revocation).
    Warning = 4,
    /// High-impact sovereignty event (e.g., Admin Escrow unwrap, rollback alarm, key compromise).
    Critical = 5,
}

impl AuditSeverity {
    const fn from_u8(b: u8) -> Result<Self, ScoreError> {
        match b {
            1 => Ok(Self::Debug),
            2 => Ok(Self::Info),
            3 => Ok(Self::Notice),
            4 => Ok(Self::Warning),
            5 => Ok(Self::Critical),
            _ => Err(ScoreError::InvalidEncoding),
        }
    }
}

/// Encoding mode of [`SignedAuditEntry::payload_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuditPayloadMode {
    /// Default hostile-cloud mode: payload is a `Fermata` Vault (`0x01`) ciphertext envelope.
    EncryptedFermata = 1,
    /// Explicit opt-in mode for trusted self-hosted environments: canonical plaintext event bytes.
    PlaintextOptIn = 2,
}

impl AuditPayloadMode {
    const fn from_u8(b: u8) -> Result<Self, ScoreError> {
        match b {
            1 => Ok(Self::EncryptedFermata),
            2 => Ok(Self::PlaintextOptIn),
            _ => Err(ScoreError::InvalidEncoding),
        }
    }
}

/// Lifecycle marker carried only by the automatic bookend events of a trace span.
///
/// Set exclusively by [`crate::AuditTraceBuilder::start`] and the [`crate::AuditTrace`] closing
/// methods; ordinary events never carry one, whatever their action name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SpanBookend {
    /// The span started.
    Started = 1,
    /// The span finished successfully.
    Completed = 2,
    /// The span finished with a failure.
    Failed = 3,
    /// The span handle was dropped without being finished or failed.
    Abandoned = 4,
}

impl SpanBookend {
    const fn from_u8(b: u8) -> Result<Self, ScoreError> {
        match b {
            1 => Ok(Self::Started),
            2 => Ok(Self::Completed),
            3 => Ok(Self::Failed),
            4 => Ok(Self::Abandoned),
            _ => Err(ScoreError::InvalidEncoding),
        }
    }

    /// Dotted action suffix used by this bookend (`"started"`, `"completed"`, ...).
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Abandoned => "abandoned",
        }
    }
}

/// Extensible structured audit event usable by `Clef`, `Echo`, or any downstream application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// Severity level for sink filtering.
    pub severity: AuditSeverity,
    /// Dotted event category (e.g., `"clef.auth.login_failed"`, `"billing.invoice.exported"`).
    pub action: String,
    /// Optional acting user identifier.
    pub actor_user: Option<UserId>,
    /// Optional acting device identifier.
    pub actor_device: Option<DeviceId>,
    /// Optional target resource type (e.g., `"user"`, `"document"`, `"escrow"`).
    pub target_kind: Option<String>,
    /// Optional target resource identifier string.
    pub target_id: Option<String>,
    /// Extensible structured key-value attributes.
    pub attributes: BTreeMap<String, String>,
    /// Optional correlated trace identifier grouping related actions end-to-end.
    pub trace_id: Option<TraceId>,
    /// Optional span identifier for this unit of work within a trace.
    pub span_id: Option<SpanId>,
    /// Optional parent span identifier for nested sub-tasks within a trace.
    pub parent_span_id: Option<SpanId>,
    /// Span lifecycle marker, present only on automatic span bookend events.
    pub(crate) bookend: Option<SpanBookend>,
}

impl AuditEvent {
    /// Starts a fluent [`AuditEvent`] with `severity` and dotted `action` name.
    pub fn new(severity: AuditSeverity, action: impl Into<String>) -> Self {
        Self {
            severity,
            action: action.into(),
            actor_user: None,
            actor_device: None,
            target_kind: None,
            target_id: None,
            attributes: BTreeMap::new(),
            trace_id: None,
            span_id: None,
            parent_span_id: None,
            bookend: None,
        }
    }

    /// Returns the span lifecycle marker when this is an automatic span bookend event.
    #[must_use]
    pub const fn bookend(&self) -> Option<SpanBookend> {
        self.bookend
    }

    pub(crate) const fn with_bookend(mut self, bookend: SpanBookend) -> Self {
        self.bookend = Some(bookend);
        self
    }

    /// Attaches the acting [`UserId`].
    #[must_use]
    pub const fn with_actor_user(mut self, user_id: UserId) -> Self {
        self.actor_user = Some(user_id);
        self
    }

    /// Attaches the acting [`DeviceId`].
    #[must_use]
    pub const fn with_actor_device(mut self, device_id: DeviceId) -> Self {
        self.actor_device = Some(device_id);
        self
    }

    /// Attaches the target resource kind and identifier.
    #[must_use]
    pub fn with_target(mut self, kind: impl Into<String>, id: impl Into<String>) -> Self {
        self.target_kind = Some(kind.into());
        self.target_id = Some(id.into());
        self
    }

    /// Attaches a custom structured attribute pair.
    #[must_use]
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Attaches a correlated [`TraceId`] to this event.
    #[must_use]
    pub const fn with_trace(mut self, trace_id: TraceId) -> Self {
        self.trace_id = Some(trace_id);
        self
    }

    /// Attaches explicit trace and span correlation identifiers to this event.
    #[must_use]
    pub const fn with_span(
        mut self,
        trace_id: TraceId,
        span_id: SpanId,
        parent_span_id: Option<SpanId>,
    ) -> Self {
        self.trace_id = Some(trace_id);
        self.span_id = Some(span_id);
        self.parent_span_id = parent_span_id;
        self
    }

    /// Attaches a [`TraceContext`] (`trace_id`, `span_id`, and optional `parent_span_id`).
    #[must_use]
    pub const fn with_trace_context(mut self, ctx: TraceContext) -> Self {
        self.trace_id = Some(ctx.trace_id);
        self.span_id = Some(ctx.span_id);
        self.parent_span_id = ctx.parent_span_id;
        self
    }

    /// Encodes this event into canonical binary bytes.
    ///
    /// Events without trace/span correlation use `v1` encoding for full backward compatibility;
    /// events carrying trace or span metadata use `v2` encoding, and span bookend events use
    /// `v3` (`v2` plus a trailing [`SpanBookend`] byte).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ScoreError> {
        let has_trace = self.trace_id.is_some()
            || self.span_id.is_some()
            || self.parent_span_id.is_some()
            || self.bookend.is_some();
        if has_trace && self.trace_id.is_none() {
            return Err(ScoreError::InvalidEncoding);
        }
        if self.bookend.is_some() && self.span_id.is_none() {
            return Err(ScoreError::InvalidEncoding);
        }
        if self.trace_id.is_some_and(|t| t.is_nil())
            || self.span_id.is_some_and(|s| s.is_nil())
            || self.parent_span_id.is_some_and(|p| p.is_nil())
        {
            return Err(ScoreError::InvalidEncoding);
        }
        let mut enc = WireEncoder::new();
        enc.write_u8(if self.bookend.is_some() {
            EVENT_VERSION_V3
        } else if has_trace {
            EVENT_VERSION_V2
        } else {
            EVENT_VERSION_V1
        });
        enc.write_u8(self.severity as u8);
        enc.write_str(&self.action)?;
        write_opt_id16(&mut enc, self.actor_user.map(|u| *u.as_bytes()));
        write_opt_id16(&mut enc, self.actor_device.map(|d| *d.as_bytes()));
        write_opt_str(&mut enc, self.target_kind.as_deref())?;
        write_opt_str(&mut enc, self.target_id.as_deref())?;
        let count =
            u32::try_from(self.attributes.len()).map_err(|_| ScoreError::InvalidEncoding)?;
        enc.write_array_header(count);
        for (k, v) in &self.attributes {
            enc.write_str(k)?;
            enc.write_str(v)?;
        }
        if has_trace {
            write_opt_id16(&mut enc, self.trace_id.map(|t| *t.as_bytes()));
            write_opt_id16(&mut enc, self.span_id.map(|s| *s.as_bytes()));
            write_opt_id16(&mut enc, self.parent_span_id.map(|p| *p.as_bytes()));
        }
        if let Some(bookend) = self.bookend {
            enc.write_u8(bookend as u8);
        }
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`AuditEvent`] (`v1`, `v2` or `v3`).
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ScoreError> {
        let mut dec = WireDecoder::new(bytes);
        let version = dec.read_u8()?;
        if !matches!(
            version,
            EVENT_VERSION_V1 | EVENT_VERSION_V2 | EVENT_VERSION_V3
        ) {
            return Err(ScoreError::InvalidEncoding);
        }
        let severity = AuditSeverity::from_u8(dec.read_u8()?)?;
        let action = dec.read_str()?.to_owned();
        let actor_user = read_opt_id16(&mut dec)?.map(UserId::from_bytes);
        let actor_device = read_opt_id16(&mut dec)?.map(DeviceId::from_bytes);
        let target_kind = read_opt_str(&mut dec)?;
        let target_id = read_opt_str(&mut dec)?;
        let count = dec.enter_array()? as usize;
        let mut attributes = BTreeMap::new();
        for _ in 0..count {
            let k = dec.read_str()?.to_owned();
            let v = dec.read_str()?.to_owned();
            attributes.insert(k, v);
        }
        dec.exit_array();
        let (trace_id, span_id, parent_span_id) = if version == EVENT_VERSION_V1 {
            (None, None, None)
        } else {
            let trace_id = read_opt_id16(&mut dec)?.map(TraceId::from_bytes);
            let span_id = read_opt_id16(&mut dec)?.map(SpanId::from_bytes);
            let parent_span_id = read_opt_id16(&mut dec)?.map(SpanId::from_bytes);
            if trace_id.is_none_or(|t| t.is_nil())
                || span_id.is_some_and(|s| s.is_nil())
                || parent_span_id.is_some_and(|p| p.is_nil())
            {
                return Err(ScoreError::InvalidEncoding);
            }
            (trace_id, span_id, parent_span_id)
        };
        let bookend = if version == EVENT_VERSION_V3 {
            if span_id.is_none() {
                return Err(ScoreError::InvalidEncoding);
            }
            Some(SpanBookend::from_u8(dec.read_u8()?)?)
        } else {
            None
        };
        dec.finish()?;
        Ok(Self {
            severity,
            action,
            actor_user,
            actor_device,
            target_kind,
            target_id,
            attributes,
            trace_id,
            span_id,
            parent_span_id,
            bookend,
        })
    }
}

/// One hash-chained, `Ed25519`-signed entry in a tamper-evident Cantus audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAuditEntry {
    /// Strictly monotonic sequence number (`1, 2, 3, ...`) per `(OpusId, OctaveId)`.
    pub seq: u64,
    /// Owning `OpusId`.
    pub opus_id: OpusId,
    /// Owning `OctaveId`.
    pub octave_id: OctaveId,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Outer severity level (visible for sink routing even when payload is encrypted).
    pub severity: AuditSeverity,
    /// Whether `payload_bytes` is `Fermata`-encrypted or explicit opt-in plaintext.
    pub payload_mode: AuditPayloadMode,
    /// `BLAKE3` `entry_hash` of entry `seq - 1` (`[0u8; 32]` for `seq == 1`).
    pub prev_hash: [u8; 32],
    /// Fingerprint of the `Ed25519` key that signed this entry.
    pub signer_key_id: KeyId,
    /// Sealed `Fermata` envelope (default) or canonical `AuditEvent` bytes (plaintext opt-in).
    pub payload_bytes: Vec<u8>,
    /// `BLAKE3` digest binding every field above (including `payload_bytes`).
    pub entry_hash: [u8; 32],
    /// `Ed25519` signature over `entry_hash`.
    pub signature: [u8; 64],
}

impl SignedAuditEntry {
    /// Builds, optionally encrypts, hashes, and signs a new [`SignedAuditEntry`].
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        seq: u64,
        opus_id: OpusId,
        octave_id: OctaveId,
        timestamp_ms: u64,
        prev_hash: [u8; 32],
        event: &AuditEvent,
        encrypt_key: Option<&EpochKey>,
        signer: &SigningKeyPair,
    ) -> Result<Self, ScoreError> {
        let mut raw_event = event.to_canonical_bytes()?;
        let (payload_mode, payload_bytes) = if let Some(ek) = encrypt_key {
            let ctx = audit_envelope_ctx(opus_id, octave_id, seq);
            let sealed = VaultEnvelope::seal(
                &ctx,
                &raw_event,
                &[VaultRecipient::Epoch(ek)],
                PaddingProfile::Bucket256,
            );
            cantus_tonic::secret::zeroize_slice(&mut raw_event);
            (AuditPayloadMode::EncryptedFermata, sealed?)
        } else {
            (AuditPayloadMode::PlaintextOptIn, raw_event)
        };

        let signer_key_id = signer.verifying_key().key_id();
        let entry_hash = compute_entry_hash(
            seq,
            opus_id,
            octave_id,
            timestamp_ms,
            event.severity,
            payload_mode,
            &prev_hash,
            signer_key_id,
            &payload_bytes,
        )?;
        let signature = signer.sign(&entry_hash)?;

        Ok(Self {
            seq,
            opus_id,
            octave_id,
            timestamp_ms,
            severity: event.severity,
            payload_mode,
            prev_hash,
            signer_key_id,
            payload_bytes,
            entry_hash,
            signature,
        })
    }

    /// Verifies this entry's `BLAKE3` hash and `Ed25519` signature against `verifying_key`.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ScoreError> {
        if verifying_key.key_id() != self.signer_key_id {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "entry {} signer key_id mismatch",
                self.seq
            )));
        }
        let expected_hash = compute_entry_hash(
            self.seq,
            self.opus_id,
            self.octave_id,
            self.timestamp_ms,
            self.severity,
            self.payload_mode,
            &self.prev_hash,
            self.signer_key_id,
            &self.payload_bytes,
        )?;
        if !ct_eq(&expected_hash, &self.entry_hash) {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "entry {} hash mismatch",
                self.seq
            )));
        }
        verifying_key
            .verify(&self.entry_hash, &self.signature)
            .map_err(|_| {
                ScoreError::ChainIntegrityViolation(format!("entry {} invalid signature", self.seq))
            })
    }

    /// Decrypts (when `EncryptedFermata`) or decodes (when `PlaintextOptIn`) the inner [`AuditEvent`].
    pub fn open_event(&self, decrypt_key: Option<&EpochKey>) -> Result<AuditEvent, ScoreError> {
        match self.payload_mode {
            AuditPayloadMode::EncryptedFermata => {
                let ek = decrypt_key.ok_or_else(|| {
                    ScoreError::Config(
                        "decrypt_key required to open encrypted audit entry".to_owned(),
                    )
                })?;
                let ctx = audit_envelope_ctx(self.opus_id, self.octave_id, self.seq);
                let mut pt = VaultEnvelope::open_with_epoch(&ctx, &self.payload_bytes, ek)?;
                let res = AuditEvent::from_canonical_bytes(&pt);
                cantus_tonic::secret::zeroize_slice(&mut pt);
                res
            }
            AuditPayloadMode::PlaintextOptIn => {
                AuditEvent::from_canonical_bytes(&self.payload_bytes)
            }
        }
    }

    /// Encodes this entry into canonical binary bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ScoreError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(ENTRY_MAGIC)?;
        enc.write_u8(ENTRY_VERSION);
        enc.write_u64(self.seq);
        enc.write_id16(self.opus_id.as_bytes());
        enc.write_id16(self.octave_id.as_bytes());
        enc.write_u64(self.timestamp_ms);
        enc.write_u8(self.severity as u8);
        enc.write_u8(self.payload_mode as u8);
        enc.write_bytes(&self.prev_hash)?;
        enc.write_id16(self.signer_key_id.as_bytes());
        enc.write_bytes(&self.payload_bytes)?;
        enc.write_bytes(&self.entry_hash)?;
        enc.write_bytes(&self.signature)?;
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`SignedAuditEntry`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ScoreError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != ENTRY_MAGIC || dec.read_u8()? != ENTRY_VERSION {
            return Err(ScoreError::InvalidEncoding);
        }
        let seq = dec.read_u64()?;
        let opus_id = OpusId::from_bytes(dec.read_id16()?);
        let octave_id = OctaveId::from_bytes(dec.read_id16()?);
        let timestamp_ms = dec.read_u64()?;
        let severity = AuditSeverity::from_u8(dec.read_u8()?)?;
        let payload_mode = AuditPayloadMode::from_u8(dec.read_u8()?)?;
        let prev_hash: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ScoreError::InvalidEncoding)?;
        let signer_key_id = KeyId::from_bytes(dec.read_id16()?);
        let payload_bytes = dec.read_bytes()?.to_vec();
        let entry_hash: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ScoreError::InvalidEncoding)?;
        let signature: [u8; 64] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ScoreError::InvalidEncoding)?;
        dec.finish()?;
        Ok(Self {
            seq,
            opus_id,
            octave_id,
            timestamp_ms,
            severity,
            payload_mode,
            prev_hash,
            signer_key_id,
            payload_bytes,
            entry_hash,
            signature,
        })
    }
}

/// Signed anchor summarizing the chain up through `end_seq` (enables hot-table compaction and
/// client-side tail-truncation / rollback detection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    /// Owning `OpusId`.
    pub opus_id: OpusId,
    /// Owning `OctaveId`.
    pub octave_id: OctaveId,
    /// Highest sequence number covered by this checkpoint.
    pub end_seq: u64,
    /// `entry_hash` of entry `end_seq`.
    pub end_hash: [u8; 32],
    /// Checkpoint issuance timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Optional `BLAKE3` digest of the cold [`AuditBundle`] archived up through `end_seq`.
    pub bundle_hash: Option<[u8; 32]>,
    /// Fingerprint of the authority key signing this checkpoint.
    pub signer_key_id: KeyId,
    /// `Ed25519` signature over the canonical checkpoint digest.
    pub signature: [u8; 64],
}

impl AuditCheckpoint {
    /// Signs a new [`AuditCheckpoint`] with `signer`.
    pub fn sign(
        opus_id: OpusId,
        octave_id: OctaveId,
        end_seq: u64,
        end_hash: [u8; 32],
        created_at_ms: u64,
        bundle_hash: Option<[u8; 32]>,
        signer: &SigningKeyPair,
    ) -> Result<Self, ScoreError> {
        let signer_key_id = signer.verifying_key().key_id();
        let digest = compute_checkpoint_digest(
            opus_id,
            octave_id,
            end_seq,
            &end_hash,
            created_at_ms,
            bundle_hash.as_ref(),
            signer_key_id,
        )?;
        let signature = signer.sign(&digest)?;
        Ok(Self {
            opus_id,
            octave_id,
            end_seq,
            end_hash,
            created_at_ms,
            bundle_hash,
            signer_key_id,
            signature,
        })
    }

    /// Verifies this checkpoint's `Ed25519` signature.
    pub fn verify(&self, vk: &VerifyingKey) -> Result<(), ScoreError> {
        if vk.key_id() != self.signer_key_id {
            return Err(ScoreError::ChainIntegrityViolation(
                "checkpoint signer key_id mismatch".to_owned(),
            ));
        }
        let digest = compute_checkpoint_digest(
            self.opus_id,
            self.octave_id,
            self.end_seq,
            &self.end_hash,
            self.created_at_ms,
            self.bundle_hash.as_ref(),
            self.signer_key_id,
        )?;
        vk.verify(&digest, &self.signature).map_err(|_| {
            ScoreError::ChainIntegrityViolation("checkpoint signature invalid".to_owned())
        })
    }
}

/// Signed attestation recording an intentionally policy-thinned cold window without breaking the
/// surrounding chain's cryptographic verifiability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedRangeSummary {
    /// Owning `OpusId`.
    pub opus_id: OpusId,
    /// Owning `OctaveId`.
    pub octave_id: OctaveId,
    /// First pruned sequence number (inclusive).
    pub from_seq: u64,
    /// Last pruned sequence number (inclusive).
    pub to_seq: u64,
    /// `prev_hash` entering `from_seq`.
    pub prev_hash: [u8; 32],
    /// `entry_hash` leaving `to_seq`.
    pub end_hash: [u8; 32],
    /// Number of entries removed in this thinned window.
    pub entry_count: u64,
    /// `BLAKE3` digest of the pruned bundle.
    pub bundle_hash: [u8; 32],
    /// Timestamp when retention thinning executed.
    pub pruned_at_ms: u64,
    /// Signing key fingerprint.
    pub signer_key_id: KeyId,
    /// `Ed25519` signature attesting that this gap was intentional retention thinning.
    pub signature: [u8; 64],
}

impl PrunedRangeSummary {
    /// Signs a [`PrunedRangeSummary`] attesting the legitimate thinning of `bundle`.
    ///
    /// `bundle` is fully verified first; this variant accepts only bundles whose entries and
    /// bundle signature were all produced by `signer`. Use [`Self::from_bundle_with`] when other
    /// keys signed entries in the bundle.
    pub fn from_bundle(
        bundle: &AuditBundle,
        pruned_at_ms: u64,
        signer: &SigningKeyPair,
    ) -> Result<Self, ScoreError> {
        let vk = signer.verifying_key();
        Self::from_bundle_with(bundle, pruned_at_ms, signer, |kid| {
            (kid == vk.key_id()).then_some(vk)
        })
    }

    /// Verifies `bundle` against `resolve_vk` and only then signs a [`PrunedRangeSummary`]
    /// attesting its legitimate thinning.
    pub fn from_bundle_with(
        bundle: &AuditBundle,
        pruned_at_ms: u64,
        signer: &SigningKeyPair,
        resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey>,
    ) -> Result<Self, ScoreError> {
        bundle.verify_with(resolve_vk)?;
        let signer_key_id = signer.verifying_key().key_id();
        let entry_count = bundle.entries.len() as u64;
        let digest = compute_pruned_digest(
            bundle.opus_id,
            bundle.octave_id,
            bundle.from_seq,
            bundle.to_seq,
            &bundle.prev_hash,
            &bundle.end_hash,
            entry_count,
            &bundle.bundle_hash,
            pruned_at_ms,
            signer_key_id,
        )?;
        let signature = signer.sign(&digest)?;
        Ok(Self {
            opus_id: bundle.opus_id,
            octave_id: bundle.octave_id,
            from_seq: bundle.from_seq,
            to_seq: bundle.to_seq,
            prev_hash: bundle.prev_hash,
            end_hash: bundle.end_hash,
            entry_count,
            bundle_hash: bundle.bundle_hash,
            pruned_at_ms,
            signer_key_id,
            signature,
        })
    }

    /// Verifies the signed retention attestation.
    pub fn verify(&self, vk: &VerifyingKey) -> Result<(), ScoreError> {
        if vk.key_id() != self.signer_key_id {
            return Err(ScoreError::ChainIntegrityViolation(
                "pruned summary key_id mismatch".to_owned(),
            ));
        }
        let digest = compute_pruned_digest(
            self.opus_id,
            self.octave_id,
            self.from_seq,
            self.to_seq,
            &self.prev_hash,
            &self.end_hash,
            self.entry_count,
            &self.bundle_hash,
            self.pruned_at_ms,
            self.signer_key_id,
        )?;
        vk.verify(&digest, &self.signature).map_err(|_| {
            ScoreError::ChainIntegrityViolation("pruned summary signature invalid".to_owned())
        })
    }
}

/// Immutable cold-storage archive window bundling a contiguous range of [`SignedAuditEntry`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditBundle {
    /// Bundle format version (`2` for newly sealed bundles; `1` for archives written by earlier
    /// releases, whose header timestamps may not be covered by `bundle_hash`).
    pub format_version: u8,
    /// Owning `OpusId`.
    pub opus_id: OpusId,
    /// Owning `OctaveId`.
    pub octave_id: OctaveId,
    /// First entry sequence in this bundle.
    pub from_seq: u64,
    /// Last entry sequence in this bundle.
    pub to_seq: u64,
    /// Timestamp of earliest entry in this bundle.
    pub first_timestamp_ms: u64,
    /// Timestamp of latest entry in this bundle.
    pub last_timestamp_ms: u64,
    /// `prev_hash` entering `from_seq`.
    pub prev_hash: [u8; 32],
    /// `entry_hash` of `to_seq`.
    pub end_hash: [u8; 32],
    /// Contiguous signed entries contained in this window.
    pub entries: Vec<SignedAuditEntry>,
    /// `BLAKE3` digest committing to the entire bundle.
    pub bundle_hash: [u8; 32],
    /// Signer key fingerprint.
    pub signer_key_id: KeyId,
    /// `Ed25519` signature over `bundle_hash`.
    pub signature: [u8; 64],
}

impl AuditBundle {
    /// Packs and signs a contiguous non-empty window of [`SignedAuditEntry`]s into a cold bundle.
    pub fn seal_window(
        entries: Vec<SignedAuditEntry>,
        signer: &SigningKeyPair,
    ) -> Result<Self, ScoreError> {
        let first = entries
            .first()
            .ok_or_else(|| ScoreError::Config("cannot create empty audit bundle".to_owned()))?;
        let last = entries
            .last()
            .ok_or_else(|| ScoreError::Config("cannot create empty audit bundle".to_owned()))?;

        let opus_id = first.opus_id;
        let octave_id = first.octave_id;
        let from_seq = first.seq;
        let to_seq = last.seq;
        let first_timestamp_ms = first.timestamp_ms;
        let last_timestamp_ms = last.timestamp_ms;
        let prev_hash = first.prev_hash;
        let end_hash = last.entry_hash;

        let signer_key_id = signer.verifying_key().key_id();
        let mut bundle = Self {
            format_version: BUNDLE_VERSION_V2,
            opus_id,
            octave_id,
            from_seq,
            to_seq,
            first_timestamp_ms,
            last_timestamp_ms,
            prev_hash,
            end_hash,
            entries,
            bundle_hash: [0u8; 32],
            signer_key_id,
            signature: [0u8; 64],
        };
        bundle.bundle_hash = bundle.compute_hash(BundleHashForm::V2)?;
        bundle.signature = signer.sign(&bundle.bundle_hash)?;
        Ok(bundle)
    }

    /// Newest entry timestamp in this bundle, derived from the signed entries rather than the
    /// header so it is trustworthy for every format version once the bundle has been verified.
    #[must_use]
    pub fn newest_timestamp_ms(&self) -> u64 {
        self.entries
            .iter()
            .map(|e| e.timestamp_ms)
            .max()
            .unwrap_or(0)
    }

    fn compute_hash(&self, form: BundleHashForm) -> Result<[u8; 32], ScoreError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(match form {
            BundleHashForm::V2 => BUNDLE_DOMAIN_V2,
            BundleHashForm::V1Timestamped | BundleHashForm::V1Legacy => BUNDLE_DOMAIN_V1,
        })?;
        enc.write_id16(self.opus_id.as_bytes());
        enc.write_id16(self.octave_id.as_bytes());
        enc.write_u64(self.from_seq);
        enc.write_u64(self.to_seq);
        if form != BundleHashForm::V1Legacy {
            enc.write_u64(self.first_timestamp_ms);
            enc.write_u64(self.last_timestamp_ms);
        }
        enc.write_bytes(&self.prev_hash)?;
        enc.write_bytes(&self.end_hash)?;
        if form == BundleHashForm::V2 {
            enc.write_id16(self.signer_key_id.as_bytes());
        }
        for e in &self.entries {
            enc.write_bytes(&e.entry_hash)?;
        }
        Ok(blake3_hash(&enc.finish()))
    }

    /// Serializes this cold bundle into canonical binary bytes for archival storage.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ScoreError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(BUNDLE_MAGIC)?;
        enc.write_u8(self.format_version);
        enc.write_id16(self.opus_id.as_bytes());
        enc.write_id16(self.octave_id.as_bytes());
        enc.write_u64(self.from_seq);
        enc.write_u64(self.to_seq);
        enc.write_u64(self.first_timestamp_ms);
        enc.write_u64(self.last_timestamp_ms);
        enc.write_bytes(&self.prev_hash)?;
        enc.write_bytes(&self.end_hash)?;
        let count = u32::try_from(self.entries.len()).map_err(|_| ScoreError::InvalidEncoding)?;
        enc.write_array_header(count);
        for e in &self.entries {
            enc.write_bytes(&e.to_canonical_bytes()?)?;
        }
        enc.write_bytes(&self.bundle_hash)?;
        enc.write_id16(self.signer_key_id.as_bytes());
        enc.write_bytes(&self.signature)?;
        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`AuditBundle`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ScoreError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != BUNDLE_MAGIC {
            return Err(ScoreError::InvalidEncoding);
        }
        let format_version = dec.read_u8()?;
        if format_version != BUNDLE_VERSION_V1 && format_version != BUNDLE_VERSION_V2 {
            return Err(ScoreError::InvalidEncoding);
        }
        let opus_id = OpusId::from_bytes(dec.read_id16()?);
        let octave_id = OctaveId::from_bytes(dec.read_id16()?);
        let from_seq = dec.read_u64()?;
        let to_seq = dec.read_u64()?;
        let first_timestamp_ms = dec.read_u64()?;
        let last_timestamp_ms = dec.read_u64()?;
        let prev_hash: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ScoreError::InvalidEncoding)?;
        let end_hash: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ScoreError::InvalidEncoding)?;
        let count = dec.enter_array()? as usize;
        let mut entries = Vec::with_capacity(count.min(1_024));
        for _ in 0..count {
            entries.push(SignedAuditEntry::from_canonical_bytes(dec.read_bytes()?)?);
        }
        dec.exit_array();
        let bundle_hash: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ScoreError::InvalidEncoding)?;
        let signer_key_id = KeyId::from_bytes(dec.read_id16()?);
        let signature: [u8; 64] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ScoreError::InvalidEncoding)?;
        dec.finish()?;

        Ok(Self {
            format_version,
            opus_id,
            octave_id,
            from_seq,
            to_seq,
            first_timestamp_ms,
            last_timestamp_ms,
            prev_hash,
            end_hash,
            entries,
            bundle_hash,
            signer_key_id,
            signature,
        })
    }

    /// Verifies this cold bundle against a single key that signed both the bundle and every
    /// contained entry. Use [`Self::verify_with`] when entries were signed by other keys.
    pub fn verify(&self, vk: &VerifyingKey) -> Result<(), ScoreError> {
        if vk.key_id() != self.signer_key_id {
            return Err(ScoreError::ChainIntegrityViolation(
                "audit bundle signer key_id mismatch".to_owned(),
            ));
        }
        self.verify_with(|kid| (kid == vk.key_id()).then_some(*vk))
    }

    /// Verifies this cold bundle's header fields, internal entry hash chain, every entry
    /// signature, the `BLAKE3` bundle digest, and the bundle's `Ed25519` signature, resolving the
    /// bundle signer and each entry signer through `resolve_vk`.
    ///
    /// Format version `2` binds both header timestamps and the signer key id into the digest.
    /// Format version `1` archives are accepted with either digest construction used by earlier
    /// releases; the older construction does not cover the header timestamps, so they are not
    /// relied on — use [`Self::newest_timestamp_ms`], which reads the signed entries.
    pub fn verify_with(
        &self,
        resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey>,
    ) -> Result<(), ScoreError> {
        let bundle_vk = resolve_vk(self.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("unknown audit bundle signing key".to_owned())
        })?;
        let first = self.entries.first().ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("audit bundle has no entries".to_owned())
        })?;
        let last = self.entries.last().ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("audit bundle has no entries".to_owned())
        })?;
        if first.opus_id != self.opus_id
            || first.octave_id != self.octave_id
            || first.seq != self.from_seq
            || last.seq != self.to_seq
            || first.prev_hash != self.prev_hash
            || last.entry_hash != self.end_hash
        {
            return Err(ScoreError::ChainIntegrityViolation(
                "audit bundle header does not match contained entries".to_owned(),
            ));
        }
        let mut expected_seq = self.from_seq;
        let mut expected_prev = self.prev_hash;
        for entry in &self.entries {
            if entry.opus_id != self.opus_id
                || entry.octave_id != self.octave_id
                || entry.seq != expected_seq
                || entry.prev_hash != expected_prev
            {
                return Err(ScoreError::ChainIntegrityViolation(
                    "audit bundle internal chain broken".to_owned(),
                ));
            }
            let vk = resolve_vk(entry.signer_key_id).ok_or_else(|| {
                ScoreError::ChainIntegrityViolation(format!(
                    "unknown signer key for entry {}",
                    entry.seq
                ))
            })?;
            entry.verify(&vk)?;
            expected_seq = expected_seq.saturating_add(1);
            expected_prev = entry.entry_hash;
        }
        let timestamps_match = first.timestamp_ms == self.first_timestamp_ms
            && last.timestamp_ms == self.last_timestamp_ms;
        let digest_ok = match self.format_version {
            BUNDLE_VERSION_V2 => {
                if !timestamps_match {
                    return Err(ScoreError::ChainIntegrityViolation(
                        "audit bundle header does not match contained entries".to_owned(),
                    ));
                }
                ct_eq(&self.compute_hash(BundleHashForm::V2)?, &self.bundle_hash)
            }
            BUNDLE_VERSION_V1 => {
                (timestamps_match
                    && ct_eq(
                        &self.compute_hash(BundleHashForm::V1Timestamped)?,
                        &self.bundle_hash,
                    ))
                    || ct_eq(
                        &self.compute_hash(BundleHashForm::V1Legacy)?,
                        &self.bundle_hash,
                    )
            }
            _ => false,
        };
        if !digest_ok {
            return Err(ScoreError::ChainIntegrityViolation(
                "audit bundle digest mismatch".to_owned(),
            ));
        }
        bundle_vk
            .verify(&self.bundle_hash, &self.signature)
            .map_err(|_| {
                ScoreError::ChainIntegrityViolation("audit bundle signature invalid".to_owned())
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BundleHashForm {
    /// Format version 1 as first released: header timestamps not covered.
    V1Legacy,
    /// Format version 1 with header timestamps covered.
    V1Timestamped,
    /// Format version 2: timestamps and signer key id covered under a new domain string.
    V2,
}

fn bridge_pruned(
    expected_seq: &mut u64,
    expected_prev: &mut [u8; 32],
    target_seq: u64,
    pruned_ranges: &[PrunedRangeSummary],
) {
    while *expected_seq < target_seq {
        let Some(bridge) = pruned_ranges
            .iter()
            .find(|p| p.from_seq == *expected_seq && ct_eq(&p.prev_hash, expected_prev))
        else {
            return;
        };
        *expected_seq = bridge.to_seq.saturating_add(1);
        *expected_prev = bridge.end_hash;
    }
}

/// Verifies that already verified cold `bundles` (ordered by `from_seq`) form one unbroken
/// chain: every bundle must start exactly where the previous one ended, or be joined to it by
/// signed [`PrunedRangeSummary`] attestations. When `tail` is given, the chain must also reach
/// that hot [`AuditCheckpoint`], so a deleted trailing bundle is detected as well.
///
/// The oldest bundle may start at any sequence number because hard expiry legitimately removes
/// the head of the archive.
pub fn verify_bundle_continuity(
    bundles: &[AuditBundle],
    pruned_ranges: &[PrunedRangeSummary],
    tail: Option<&AuditCheckpoint>,
    resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey>,
) -> Result<(), ScoreError> {
    let Some(first) = bundles.first() else {
        return Ok(());
    };
    for summary in pruned_ranges {
        let vk = resolve_vk(summary.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("unknown pruned summary signing key".to_owned())
        })?;
        summary.verify(&vk)?;
    }
    let mut expected_seq = first.from_seq;
    let mut expected_prev = first.prev_hash;
    for bundle in bundles {
        bridge_pruned(
            &mut expected_seq,
            &mut expected_prev,
            bundle.from_seq,
            pruned_ranges,
        );
        if bundle.from_seq != expected_seq || !ct_eq(&bundle.prev_hash, &expected_prev) {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "cold bundle chain broken at seq {expected_seq} (next bundle starts at {})",
                bundle.from_seq
            )));
        }
        expected_seq = bundle.to_seq.saturating_add(1);
        expected_prev = bundle.end_hash;
    }
    if let Some(cp) = tail {
        let vk = resolve_vk(cp.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("unknown checkpoint signing key".to_owned())
        })?;
        cp.verify(&vk)?;
        let after_checkpoint = cp.end_seq.saturating_add(1);
        bridge_pruned(
            &mut expected_seq,
            &mut expected_prev,
            after_checkpoint,
            pruned_ranges,
        );
        if expected_seq < after_checkpoint
            || (expected_seq == after_checkpoint && !ct_eq(&expected_prev, &cp.end_hash))
        {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "cold bundle chain does not reach checkpoint seq {} (ends before seq {expected_seq})",
                cp.end_seq
            )));
        }
    }
    Ok(())
}

/// Small serialisable `(seq, entry_hash)` record of a chain head.
///
/// A database alone cannot prove that its newest rows were not removed: a truncated chain is
/// still a valid, shorter chain. To detect tail truncation an application must keep the latest
/// anchor (see [`crate::ScoreLogger::head_anchor`]) somewhere outside the audit database and
/// present it on restart through [`crate::ScoreLoggerBuilder::resume_with_anchor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainAnchor {
    /// Sequence number of the chain head (`0` for an empty chain).
    pub seq: u64,
    /// `entry_hash` of the chain head (`[0u8; 32]` for an empty chain).
    pub hash: [u8; 32],
}

impl ChainAnchor {
    /// Length in bytes of the fixed encoding produced by [`Self::to_bytes`].
    pub const ENCODED_LEN: usize = 40;

    /// Encodes this anchor as `seq` (big-endian `u64`) followed by the 32-byte hash.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[..8].copy_from_slice(&self.seq.to_be_bytes());
        out[8..].copy_from_slice(&self.hash);
        out
    }

    /// Decodes an anchor previously produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ScoreError> {
        let (seq, hash) = bytes
            .split_first_chunk::<8>()
            .ok_or(ScoreError::InvalidEncoding)?;
        Ok(Self {
            seq: u64::from_be_bytes(*seq),
            hash: hash.try_into().map_err(|_| ScoreError::InvalidEncoding)?,
        })
    }
}

/// Verified tip summary returned by [`verify_audit_chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditChainTip {
    /// Highest verified sequence number (`0` when empty with no checkpoint).
    pub tip_seq: u64,
    /// Hash of `tip_seq` (`[0u8; 32]` when empty with no checkpoint).
    pub tip_hash: [u8; 32],
    /// Number of individual entries verified.
    pub verified_entries: usize,
}

/// Verifies a sequence of [`SignedAuditEntry`]s offline, optionally anchored to a prior
/// [`AuditCheckpoint`] (from hot compaction) and/or known [`PrunedRangeSummary`] attestations.
pub fn verify_audit_chain(
    entries: &[SignedAuditEntry],
    anchor: Option<&AuditCheckpoint>,
    pruned_ranges: &[PrunedRangeSummary],
    resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey>,
) -> Result<AuditChainTip, ScoreError> {
    let (mut expected_seq, mut expected_prev_hash) = if let Some(cp) = anchor {
        let cp_vk = resolve_vk(cp.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("unknown checkpoint signing key".to_owned())
        })?;
        cp.verify(&cp_vk)?;
        (cp.end_seq + 1, cp.end_hash)
    } else {
        (1, [0u8; 32])
    };

    for summary in pruned_ranges {
        let vk = resolve_vk(summary.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("unknown pruned summary signing key".to_owned())
        })?;
        summary.verify(&vk)?;
    }

    for entry in entries {
        // Bridge any legitimately signed thinned range immediately preceding `entry.seq`.
        while entry.seq > expected_seq {
            let Some(bridge) = pruned_ranges
                .iter()
                .find(|p| p.from_seq == expected_seq && ct_eq(&p.prev_hash, &expected_prev_hash))
            else {
                return Err(ScoreError::ChainIntegrityViolation(format!(
                    "missing audit entry at seq {expected_seq} (found {})",
                    entry.seq
                )));
            };
            expected_seq = bridge.to_seq + 1;
            expected_prev_hash = bridge.end_hash;
        }

        if entry.seq != expected_seq {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "expected seq {expected_seq}, got {}",
                entry.seq
            )));
        }
        if !ct_eq(&entry.prev_hash, &expected_prev_hash) {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "broken prev_hash link at seq {}",
                entry.seq
            )));
        }
        let vk = resolve_vk(entry.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation(format!(
                "unknown signer key for entry {}",
                entry.seq
            ))
        })?;
        entry.verify(&vk)?;

        expected_seq = entry.seq + 1;
        expected_prev_hash = entry.entry_hash;
    }

    Ok(AuditChainTip {
        tip_seq: expected_seq.saturating_sub(1),
        tip_hash: expected_prev_hash,
        verified_entries: entries.len(),
    })
}

/// Checks a newly observed chain tip against a client's previously cached `(seq, hash)` checkpoint
/// to catch server tail-truncation or history forks immediately.
pub fn verify_no_rollback(
    last_seen_seq: u64,
    last_seen_hash: [u8; 32],
    entries: &[SignedAuditEntry],
    current_tip: AuditChainTip,
) -> Result<(), ScoreError> {
    if current_tip.tip_seq < last_seen_seq {
        return Err(ScoreError::RollbackDetected {
            expected_min_seq: last_seen_seq,
            observed_seq: current_tip.tip_seq,
        });
    }
    if last_seen_seq == current_tip.tip_seq && !ct_eq(&last_seen_hash, &current_tip.tip_hash) {
        return Err(ScoreError::ChainIntegrityViolation(format!(
            "split-view fork detected at seq {last_seen_seq}"
        )));
    }
    if let Some(entry) = entries.iter().find(|e| e.seq == last_seen_seq)
        && !ct_eq(&entry.entry_hash, &last_seen_hash)
    {
        return Err(ScoreError::ChainIntegrityViolation(format!(
            "history rewritten at seq {last_seen_seq}"
        )));
    }
    Ok(())
}

fn audit_envelope_ctx(opus_id: OpusId, octave_id: OctaveId, seq: u64) -> EnvelopeContext {
    let mut rec = [0u8; 16];
    rec[..4].copy_from_slice(ENTRY_MAGIC);
    rec[8..].copy_from_slice(&seq.to_be_bytes());
    EnvelopeContext {
        opus_id,
        octave_id,
        record_id: RecordId::from_bytes(rec),
        version: seq,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    seq: u64,
    opus_id: OpusId,
    octave_id: OctaveId,
    timestamp_ms: u64,
    severity: AuditSeverity,
    payload_mode: AuditPayloadMode,
    prev_hash: &[u8; 32],
    signer_key_id: KeyId,
    payload_bytes: &[u8],
) -> Result<[u8; 32], ScoreError> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(ENTRY_HASH_DOMAIN)?;
    enc.write_u64(seq);
    enc.write_id16(opus_id.as_bytes());
    enc.write_id16(octave_id.as_bytes());
    enc.write_u64(timestamp_ms);
    enc.write_u8(severity as u8);
    enc.write_u8(payload_mode as u8);
    enc.write_bytes(prev_hash)?;
    enc.write_id16(signer_key_id.as_bytes());
    enc.write_bytes(payload_bytes)?;
    Ok(blake3_hash(&enc.finish()))
}

fn compute_checkpoint_digest(
    opus_id: OpusId,
    octave_id: OctaveId,
    end_seq: u64,
    end_hash: &[u8; 32],
    created_at_ms: u64,
    bundle_hash: Option<&[u8; 32]>,
    signer_key_id: KeyId,
) -> Result<[u8; 32], ScoreError> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(CHECKPOINT_DOMAIN)?;
    enc.write_id16(opus_id.as_bytes());
    enc.write_id16(octave_id.as_bytes());
    enc.write_u64(end_seq);
    enc.write_bytes(end_hash)?;
    enc.write_u64(created_at_ms);
    match bundle_hash {
        Some(h) => {
            enc.write_bool(true);
            enc.write_bytes(h)?;
        }
        None => enc.write_bool(false),
    }
    enc.write_id16(signer_key_id.as_bytes());
    Ok(blake3_hash(&enc.finish()))
}

#[allow(clippy::too_many_arguments)]
fn compute_pruned_digest(
    opus_id: OpusId,
    octave_id: OctaveId,
    from_seq: u64,
    to_seq: u64,
    prev_hash: &[u8; 32],
    end_hash: &[u8; 32],
    entry_count: u64,
    bundle_hash: &[u8; 32],
    pruned_at_ms: u64,
    signer_key_id: KeyId,
) -> Result<[u8; 32], ScoreError> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(PRUNED_DOMAIN)?;
    enc.write_id16(opus_id.as_bytes());
    enc.write_id16(octave_id.as_bytes());
    enc.write_u64(from_seq);
    enc.write_u64(to_seq);
    enc.write_bytes(prev_hash)?;
    enc.write_bytes(end_hash)?;
    enc.write_u64(entry_count);
    enc.write_bytes(bundle_hash)?;
    enc.write_u64(pruned_at_ms);
    enc.write_id16(signer_key_id.as_bytes());
    Ok(blake3_hash(&enc.finish()))
}

fn write_opt_id16(enc: &mut WireEncoder, id: Option<[u8; 16]>) {
    match id {
        Some(bytes) => {
            enc.write_bool(true);
            enc.write_id16(&bytes);
        }
        None => enc.write_bool(false),
    }
}

fn read_opt_id16(dec: &mut WireDecoder<'_>) -> Result<Option<[u8; 16]>, ScoreError> {
    if dec.read_bool()? {
        Ok(Some(dec.read_id16()?))
    } else {
        Ok(None)
    }
}

fn write_opt_str(enc: &mut WireEncoder, s: Option<&str>) -> Result<(), ScoreError> {
    match s {
        Some(v) => {
            enc.write_bool(true);
            enc.write_str(v)?;
        }
        None => enc.write_bool(false),
    }
    Ok(())
}

fn read_opt_str(dec: &mut WireDecoder<'_>) -> Result<Option<String>, ScoreError> {
    if dec.read_bool()? {
        Ok(Some(dec.read_str()?.to_owned()))
    } else {
        Ok(None)
    }
}
