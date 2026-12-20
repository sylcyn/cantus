//! Tiered retention & compaction policy (`Hot -> Weekly/Monthly Cold Bundles -> Hard Expiry`
//! plus opt-in signed range thinning) for `cantus-score`.

use cantus_fermata::SigningKeyPair;
use cantus_tonic::{OctaveId, OpusId};

use crate::domain::{
    AuditBundle, AuditCheckpoint, PrunedRangeSummary, SignedAuditEntry, verify_audit_chain,
};
use crate::error::ScoreError;
use crate::sinks::{ColdBundleStore, HotAuditStore};

const MS_PER_DAY: u64 = 86_400_000;

/// Fluent builder for [`RetentionPolicy`].
#[derive(Debug, Clone, Copy)]
pub struct RetentionPolicyBuilder {
    min_hot_age_days: u32,
    bundle_window_days: u32,
    max_retention_days: u32,
    allow_signed_range_thinning: bool,
}

impl RetentionPolicyBuilder {
    /// Minimum age in days before hot entries become eligible for cold bundling (e.g., `1`, `30`, `90`).
    #[must_use]
    pub const fn min_hot_age_days(mut self, days: u32) -> Self {
        self.min_hot_age_days = days;
        self
    }

    /// Window size in days grouped into each compacted cold [`AuditBundle`] (e.g., `7` weekly, `30` monthly).
    #[must_use]
    pub const fn bundle_window_days(mut self, days: u32) -> Self {
        self.bundle_window_days = days;
        self
    }

    /// Hard retention ceiling in days after which cold bundles are permanently expired (e.g., `365` or `730`).
    #[must_use]
    pub const fn max_retention_days(mut self, days: u32) -> Self {
        self.max_retention_days = days;
        self
    }

    /// Opt-in policy permitting alternate aged cold bundles to be thinned while leaving signed
    /// [`PrunedRangeSummary`] attestations (`false` by default for gap-free SOC 2 compliance).
    #[must_use]
    pub const fn allow_signed_range_thinning(mut self, allow: bool) -> Self {
        self.allow_signed_range_thinning = allow;
        self
    }

    /// Finalizes the [`RetentionPolicy`].
    #[must_use]
    pub const fn build(self) -> RetentionPolicy {
        RetentionPolicy {
            min_hot_age_days: self.min_hot_age_days,
            bundle_window_days: if self.bundle_window_days == 0 {
                1
            } else {
                self.bundle_window_days
            },
            max_retention_days: self.max_retention_days,
            allow_signed_range_thinning: self.allow_signed_range_thinning,
        }
    }
}

/// Configurable tiered retention policy for `cantus-score`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Minimum age (days) before entries leave hot storage.
    pub min_hot_age_days: u32,
    /// Size (days) of each compacted cold bundle window.
    pub bundle_window_days: u32,
    /// Hard maximum retention age (days) before cold bundles expire permanently.
    pub max_retention_days: u32,
    /// When `true`, allows thinning alternate aged cold bundles via signed [`PrunedRangeSummary`]s.
    pub allow_signed_range_thinning: bool,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self::builder().build()
    }
}

impl RetentionPolicy {
    /// Starts a fluent [`RetentionPolicyBuilder`] (defaults: 30d hot, 7d weekly bundles, 730d max, gap-free).
    #[must_use]
    pub const fn builder() -> RetentionPolicyBuilder {
        RetentionPolicyBuilder {
            min_hot_age_days: 30,
            bundle_window_days: 7,
            max_retention_days: 730,
            allow_signed_range_thinning: false,
        }
    }
}

/// Summary of actions performed by [`execute_retention`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionReport {
    /// Hot entries compacted into cold bundles and pruned from hot storage.
    pub bundled_entries: usize,
    /// New immutable cold [`AuditBundle`]s created.
    pub created_bundles: usize,
    /// Cold bundles permanently expired past `max_retention_days`.
    pub expired_bundles: usize,
    /// Aged cold bundles thinned via signed [`PrunedRangeSummary`] attestations (opt-in only).
    pub thinned_bundles: usize,
    /// Updated hot checkpoint anchor (if hot storage was compacted).
    pub updated_checkpoint: Option<AuditCheckpoint>,
}

/// Runs tiered compaction (`Hot -> Cold Bundles -> Hard Expiry` + optional signed thinning)
/// cleanly against `hot` and `cold` stores as of `now_ms`.
pub fn execute_retention<H: HotAuditStore, C: ColdBundleStore>(
    policy: RetentionPolicy,
    opus_id: OpusId,
    octave_id: OctaveId,
    hot: &H,
    cold: &C,
    signer: &SigningKeyPair,
    now_ms: u64,
) -> Result<RetentionReport, ScoreError> {
    let mut report = RetentionReport::default();
    let vk = signer.verifying_key();
    let hot_cutoff = now_ms.saturating_sub(u64::from(policy.min_hot_age_days) * MS_PER_DAY);
    let window_ms = u64::from(policy.bundle_window_days).max(1) * MS_PER_DAY;

    // 1. Collect contiguous prefix of hot entries strictly older than `min_hot_age_days`.
    //    Verify the hot chain against the existing checkpoint BEFORE bundling or signing a new
    //    checkpoint so tampered or gapped hot logs are never sealed as valid.
    let hot_entries = hot.list_entries(opus_id, octave_id)?;
    if !hot_entries.is_empty() {
        let existing_cp = hot.latest_checkpoint(opus_id, octave_id)?;
        let pruned_ranges = hot.list_pruned_summaries(opus_id, octave_id)?;
        verify_audit_chain(&hot_entries, existing_cp.as_ref(), &pruned_ranges, |kid| {
            (kid == vk.key_id()).then_some(vk)
        })?;
    }
    let prefix_len = hot_entries
        .iter()
        .take_while(|e| e.timestamp_ms <= hot_cutoff)
        .count();

    if prefix_len > 0 {
        let aged = &hot_entries[..prefix_len];
        let mut cursor = 0usize;
        let mut last_bundled: Option<(u64, [u8; 32], [u8; 32])> = None;

        while cursor < aged.len() {
            let bucket = aged[cursor].timestamp_ms / window_ms;
            let mut end = cursor + 1;
            while end < aged.len() && aged[end].timestamp_ms / window_ms == bucket {
                end += 1;
            }
            let slice: Vec<SignedAuditEntry> = aged[cursor..end].to_vec();
            let bundle = AuditBundle::seal_window(slice, signer)?;
            cold.put_bundle(&bundle)?;
            last_bundled = Some((bundle.to_seq, bundle.end_hash, bundle.bundle_hash));
            report.bundled_entries += end - cursor;
            report.created_bundles += 1;
            cursor = end;
        }

        if let Some((end_seq, end_hash, bundle_hash)) = last_bundled {
            let cp = AuditCheckpoint::sign(
                opus_id,
                octave_id,
                end_seq,
                end_hash,
                now_ms,
                Some(bundle_hash),
                signer,
            )?;
            hot.save_checkpoint(&cp)?;
            hot.delete_entries_up_to(opus_id, octave_id, end_seq)?;
            report.updated_checkpoint = Some(cp);
        }
    }

    // 2. Hard expiry: verify every loaded cold bundle before trusting its timestamp or deleting
    //    bundles whose newest entry is older than `max_retention_days`.
    let expiry_cutoff = now_ms.saturating_sub(u64::from(policy.max_retention_days) * MS_PER_DAY);
    let bundles = cold.list_bundles(opus_id, octave_id)?;
    let mut surviving = Vec::new();
    for b in bundles {
        b.verify(&vk)?;
        if b.last_timestamp_ms < expiry_cutoff {
            cold.delete_bundle(b.bundle_hash)?;
            report.expired_bundles += 1;
        } else {
            surviving.push(b);
        }
    }

    // 3. Opt-in signed thinning: thin alternate aged cold bundles while preserving signed
    //    `PrunedRangeSummary` attestations so chain verifiers distinguish policy thinning from tampering.
    if policy.allow_signed_range_thinning && surviving.len() >= 3 {
        let thin_cutoff = now_ms
            .saturating_sub(u64::from(policy.min_hot_age_days.saturating_mul(2)) * MS_PER_DAY);
        for (idx, b) in surviving.iter().enumerate() {
            if idx % 2 == 1 && b.last_timestamp_ms < thin_cutoff {
                let summary = PrunedRangeSummary::from_bundle(b, now_ms, signer)?;
                hot.save_pruned_summary(&summary)?;
                cold.delete_bundle(b.bundle_hash)?;
                report.thinned_bundles += 1;
            }
        }
    }

    Ok(report)
}
