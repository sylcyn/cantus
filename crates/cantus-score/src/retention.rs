//! Tiered retention & compaction policy (`Hot -> Weekly/Monthly Cold Bundles -> Hard Expiry`
//! plus opt-in signed range thinning) for `cantus-score`.

use std::collections::BTreeMap;

use cantus_fermata::{KeyId, SigningKeyPair, VerifyingKey};
use cantus_tonic::secret::ct_eq;
use cantus_tonic::{OctaveId, OpusId};

use crate::domain::{
    AuditBundle, AuditCheckpoint, PrunedRangeSummary, SignedAuditEntry, verify_audit_chain,
    verify_bundle_continuity,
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
    /// `bundle_hash` (as claimed by the stored copy) of every cold bundle that failed
    /// verification. Such bundles are left untouched: never expired, thinned, or attested.
    pub rejected_bundles: Vec<[u8; 32]>,
    /// Cold archive items that could not even be decoded (left untouched).
    pub unreadable_bundles: usize,
    /// Hot entries at or below the existing checkpoint that an interrupted earlier run left
    /// behind and this run removed.
    pub recovered_hot_entries: usize,
    /// Set when the verified cold bundles remaining after this run do not form one unbroken chain
    /// up to the hot checkpoint (for example because a whole bundle was deleted or rejected).
    pub cold_continuity_error: Option<String>,
}

/// Cold archive contents split by verification outcome, returned by [`load_verified_bundles`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedBundles {
    /// Bundles that passed [`AuditBundle::verify_with`], ordered by `from_seq`.
    pub bundles: Vec<AuditBundle>,
    /// `bundle_hash` (as claimed by the stored copy) of each bundle that failed verification.
    pub rejected: Vec<[u8; 32]>,
    /// Number of archive items that could not be decoded at all.
    pub unreadable: usize,
}

/// Loads the cold bundles of `(opus_id, octave_id)` and verifies each one against `resolve_vk`,
/// returning only verified bundles in [`VerifiedBundles::bundles`]. A corrupt or forged bundle is
/// reported instead of failing the whole listing.
pub fn load_verified_bundles<C: ColdBundleStore + ?Sized>(
    cold: &C,
    opus_id: OpusId,
    octave_id: OctaveId,
    resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey>,
) -> Result<VerifiedBundles, ScoreError> {
    let (listed, unreadable) = cold.list_readable_bundles(opus_id, octave_id)?;
    let mut out = VerifiedBundles {
        unreadable,
        ..VerifiedBundles::default()
    };
    for bundle in listed {
        if bundle.verify_with(&resolve_vk).is_ok() {
            out.bundles.push(bundle);
        } else {
            out.rejected.push(bundle.bundle_hash);
        }
    }
    Ok(out)
}

/// Runs tiered compaction (`Hot -> Cold Bundles -> Hard Expiry` + optional signed thinning)
/// cleanly against `hot` and `cold` stores as of `now_ms`.
///
/// Only entries, checkpoints, and bundles signed by `signer` itself are accepted. When other
/// keys also sign entries (per-actor signatures, or a rotated authority key), use
/// [`execute_retention_with_keys`].
pub fn execute_retention<H: HotAuditStore, C: ColdBundleStore>(
    policy: RetentionPolicy,
    opus_id: OpusId,
    octave_id: OctaveId,
    hot: &H,
    cold: &C,
    signer: &SigningKeyPair,
    now_ms: u64,
) -> Result<RetentionReport, ScoreError> {
    execute_retention_with_keys(
        policy,
        opus_id,
        octave_id,
        hot,
        cold,
        signer,
        |_| None,
        now_ms,
    )
}

/// Removes hot rows already covered by `checkpoint` (left behind when an earlier run stopped
/// between archiving and pruning), returning how many were removed.
fn recover_covered_hot_entries<H: HotAuditStore>(
    hot: &H,
    checkpoint: &AuditCheckpoint,
    hot_entries: &mut Vec<SignedAuditEntry>,
) -> Result<usize, ScoreError> {
    let covered = hot_entries
        .iter()
        .take_while(|e| e.seq <= checkpoint.end_seq)
        .count();
    if covered == 0 {
        return Ok(0);
    }
    if hot_entries[..covered]
        .iter()
        .any(|e| e.seq == checkpoint.end_seq && !ct_eq(&e.entry_hash, &checkpoint.end_hash))
    {
        return Err(ScoreError::ChainIntegrityViolation(format!(
            "hot entry {} conflicts with the signed checkpoint",
            checkpoint.end_seq
        )));
    }
    hot.delete_entries_up_to(checkpoint.opus_id, checkpoint.octave_id, checkpoint.end_seq)?;
    hot_entries.drain(..covered);
    Ok(covered)
}

/// Like [`execute_retention`], but resolves entry, checkpoint, summary, and bundle signers
/// through `resolve_vk` in addition to `signer`'s own key, so logs containing entries signed via
/// `log_signed_by` or by a previous authority key can still be compacted.
///
/// The run is safe to repeat after an interruption: cold bundles are written before the
/// checkpoint, the checkpoint and the hot prune are committed in one atomic store operation,
/// bundles left over from an interrupted run are reused or replaced, and hot rows already covered
/// by the checkpoint are removed before verification. A cold bundle that fails verification is
/// reported in [`RetentionReport::rejected_bundles`] and otherwise left alone.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn execute_retention_with_keys<H: HotAuditStore, C: ColdBundleStore>(
    policy: RetentionPolicy,
    opus_id: OpusId,
    octave_id: OctaveId,
    hot: &H,
    cold: &C,
    signer: &SigningKeyPair,
    resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey>,
    now_ms: u64,
) -> Result<RetentionReport, ScoreError> {
    let mut report = RetentionReport::default();
    let own_vk = signer.verifying_key();
    let resolve = |kid: KeyId| {
        if kid == own_vk.key_id() {
            Some(own_vk)
        } else {
            resolve_vk(kid)
        }
    };
    let hot_cutoff = now_ms.saturating_sub(u64::from(policy.min_hot_age_days) * MS_PER_DAY);
    let window_ms = u64::from(policy.bundle_window_days).max(1) * MS_PER_DAY;

    let loaded = load_verified_bundles(cold, opus_id, octave_id, resolve)?;
    report.rejected_bundles = loaded.rejected;
    report.unreadable_bundles = loaded.unreadable;
    let mut bundles = loaded.bundles;
    bundles.sort_by_key(|b| b.from_seq);

    // 1. Collect contiguous prefix of hot entries strictly older than `min_hot_age_days`.
    //    Verify the hot chain against the existing checkpoint BEFORE bundling or signing a new
    //    checkpoint so tampered or gapped hot logs are never sealed as valid.
    let mut checkpoint = hot.latest_checkpoint(opus_id, octave_id)?;
    let mut hot_entries = hot.list_entries(opus_id, octave_id)?;
    if let Some(cp) = &checkpoint {
        let cp_vk = resolve(cp.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("unknown checkpoint signing key".to_owned())
        })?;
        cp.verify(&cp_vk)?;
        report.recovered_hot_entries = recover_covered_hot_entries(hot, cp, &mut hot_entries)?;
    }
    if !hot_entries.is_empty() {
        let pruned_ranges = hot.list_pruned_summaries(opus_id, octave_id)?;
        verify_audit_chain(&hot_entries, checkpoint.as_ref(), &pruned_ranges, resolve)?;
    }
    let prefix_len = hot_entries
        .iter()
        .take_while(|e| e.timestamp_ms <= hot_cutoff)
        .count();

    if prefix_len > 0 {
        let aged = &hot_entries[..prefix_len];
        let mut cursor = 0usize;
        let mut sealed: Vec<AuditBundle> = Vec::new();

        while cursor < aged.len() {
            let bucket = aged[cursor].timestamp_ms / window_ms;
            let mut end = cursor + 1;
            while end < aged.len() && aged[end].timestamp_ms / window_ms == bucket {
                end += 1;
            }
            let slice: Vec<SignedAuditEntry> = aged[cursor..end].to_vec();
            let bundle = AuditBundle::seal_window(slice, signer)?;
            // Sealing is deterministic, so a bundle already archived by an interrupted run is
            // recognised by its hash and not written again.
            if !bundles.iter().any(|b| b.bundle_hash == bundle.bundle_hash) {
                cold.put_bundle(&bundle)?;
                report.rejected_bundles.retain(|h| *h != bundle.bundle_hash);
                report.created_bundles += 1;
            }
            report.bundled_entries += end - cursor;
            sealed.push(bundle);
            cursor = end;
        }

        if let Some(last) = sealed.last() {
            let (end_seq, end_hash, bundle_hash) = (last.to_seq, last.end_hash, last.bundle_hash);
            // Verified bundles beyond the existing checkpoint that this run did not reproduce
            // are partial windows from an interrupted run, now covered by the bundles above.
            let covered = checkpoint.as_ref().map_or(0, |cp| cp.end_seq);
            let mut kept = Vec::with_capacity(bundles.len() + sealed.len());
            for b in bundles {
                let reproduced = sealed.iter().any(|s| s.bundle_hash == b.bundle_hash);
                if reproduced {
                    continue;
                }
                if b.from_seq > covered && b.to_seq <= end_seq {
                    cold.delete_bundle(b.bundle_hash)?;
                } else {
                    kept.push(b);
                }
            }
            kept.extend(sealed);
            kept.sort_by_key(|b| b.from_seq);
            bundles = kept;

            let cp = AuditCheckpoint::sign(
                opus_id,
                octave_id,
                end_seq,
                end_hash,
                now_ms,
                Some(bundle_hash),
                signer,
            )?;
            hot.commit_checkpoint(&cp)?;
            report.updated_checkpoint = Some(cp.clone());
            checkpoint = Some(cp);
        }
    }

    // 2. Hard expiry: only verified bundles are considered, and their age is read from the
    //    signed entries, so nothing is deleted on the strength of an unauthenticated header.
    //    Only the oldest part of the archive expires: expiry stops at the first bundle that is
    //    still within retention, so out-of-order timestamps can never open a gap mid-chain.
    let expiry_cutoff = now_ms.saturating_sub(u64::from(policy.max_retention_days) * MS_PER_DAY);
    let mut surviving = Vec::new();
    for b in bundles {
        if surviving.is_empty() && b.newest_timestamp_ms() < expiry_cutoff {
            cold.delete_bundle(b.bundle_hash)?;
            report.expired_bundles += 1;
        } else {
            surviving.push(b);
        }
    }

    // 3. Opt-in signed thinning: thin alternate aged cold bundles while preserving signed
    //    `PrunedRangeSummary` attestations so chain verifiers distinguish policy thinning from tampering.
    //    Bundles are grouped by their first entry's timestamp into fixed cells of two windows;
    //    the window of each cell's first bundle in chain order is kept and other windows in that
    //    cell are thinned.
    //    The choice depends only on the bundles' own timestamps, so repeating a run with the
    //    same policy never thins further.
    let mut remaining = Vec::with_capacity(surviving.len());
    let thin = policy.allow_signed_range_thinning && surviving.len() >= 3;
    let thin_cutoff =
        now_ms.saturating_sub(u64::from(policy.min_hot_age_days.saturating_mul(2)) * MS_PER_DAY);
    let mut kept_window_per_cell = BTreeMap::new();
    for b in surviving {
        let start_ms = b.entries.first().map_or(0, |e| e.timestamp_ms);
        let window = start_ms / window_ms;
        let kept_window = *kept_window_per_cell.entry(window / 2).or_insert(window);
        if thin && window != kept_window && b.newest_timestamp_ms() < thin_cutoff {
            let summary = PrunedRangeSummary::from_bundle_with(&b, now_ms, signer, resolve)?;
            hot.save_pruned_summary(&summary)?;
            cold.delete_bundle(b.bundle_hash)?;
            report.thinned_bundles += 1;
        } else {
            remaining.push(b);
        }
    }

    // 4. Continuity: a missing or rejected bundle is reported rather than aborting the run.
    let pruned_ranges = hot.list_pruned_summaries(opus_id, octave_id)?;
    if let Err(err) =
        verify_bundle_continuity(&remaining, &pruned_ranges, checkpoint.as_ref(), resolve)
    {
        report.cold_continuity_error = Some(err.to_string());
    }

    Ok(report)
}
