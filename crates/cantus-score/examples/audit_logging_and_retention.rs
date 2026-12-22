//! Minimal one-shot example: `cantus-score` tamper-evident audit logging with
//! non-blocking `AsyncAuditSink`, process-wide `ScoreRegistry`, encrypted-by-default payloads,
//! offline chain verification, and `Hot -> Weekly Cold Bundles -> Hard Expiry` compaction.
//!
//! Run with:
//! `cargo run -p cantus-score --example audit_logging_and_retention`

use std::sync::Arc;

use cantus_fermata::{EpochKey, SigningKeyPair};
use cantus_score::{
    AuditEvent, AuditQuery, AuditSeverity, AuditSink, BackpressurePolicy, ColdBundleStore,
    ConsoleAuditSink, HotAuditStore, MemoryAuditSink, MemoryColdBundleStore, RetentionPolicy,
    ScoreError, ScoreLogger, ScoreRegistry, verify_audit_chain,
};
use cantus_tonic::{OctaveId, OpusId, UserId};

fn main() -> Result<(), ScoreError> {
    const DAY_MS: u64 = 86_400_000;
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let authority_kp = SigningKeyPair::generate()?;
    let admin_kp = SigningKeyPair::generate()?;
    let audit_key = EpochKey::generate(1)?;

    let hot = Arc::new(MemoryAuditSink::new());
    let cold = MemoryColdBundleStore::new();

    // 1. Configure fluent async multi-sink encrypted pipeline + tiered retention.
    let logger = Arc::new(
        ScoreLogger::builder(opus, octave, authority_kp)
            // Compaction verifies every entry, including the administrator's.
            .with_trusted_signer(admin_kp.verifying_key())
            .minimum_severity(AuditSeverity::Info)
            .encrypted_with(EpochKey::from_bytes(
                audit_key.key_id(),
                audit_key.epoch(),
                cantus_tonic::SecretBytes::from_vec(audit_key.as_bytes().to_vec()),
            )?)
            .write_to_async(
                Arc::clone(&hot) as Arc<dyn AuditSink>,
                64,
                BackpressurePolicy::Block,
            )
            .write_to(Arc::new(ConsoleAuditSink::stdout()))
            .with_retention(
                RetentionPolicy::builder()
                    .min_hot_age_days(30)
                    .bundle_window_days(7)
                    .max_retention_days(365)
                    .build(),
            )
            .build()?,
    );
    ScoreRegistry::register("ops", Arc::clone(&logger))?;

    // 2. Log via ambient ScoreRegistry, level shorthands, and admin-signed calls asynchronously.
    let _ = ScoreRegistry::log_named(
        "ops",
        &AuditEvent::new(AuditSeverity::Warning, "clef.auth.login_failed")
            .with_attr("attempts", "3"),
        10 * DAY_MS,
    )?;
    let _ = logger.log_signed_by(
        &AuditEvent::new(AuditSeverity::Critical, "clef.escrow.unwrapped")
            .with_actor_user(UserId::from_bytes([0xaa; 16]))
            .with_target("user", "bob"),
        &admin_kp,
        12 * DAY_MS,
    )?;
    let _ = logger.notice("billing.invoice.exported", 55 * DAY_MS)?;
    ScoreRegistry::flush_all()?;

    // 3. Compact at day 56: entries older than 30 days move to immutable weekly cold bundles.
    let report = logger.compact_and_prune(hot.as_ref(), &cold, 56 * DAY_MS)?;
    assert_eq!(report.bundled_entries, 2);
    assert_eq!(hot.list_entries(opus, octave)?.len(), 1);
    println!(
        "Retention compacted {} entries into {} cold bundle(s); {} active hot entry remaining.",
        report.bundled_entries,
        cold.list_bundles(opus, octave)?.len(),
        hot.list_entries(opus, octave)?.len()
    );

    // 4. Query with fluent AuditQuery and verify hot chain from the signed compaction checkpoint.
    let latest = AuditQuery::new(hot.as_ref(), opus, octave)
        .with_decryption_key(&audit_key)
        .order_desc()
        .first_or_default()?;
    let auth_vk = logger.verifying_key();
    let admin_vk = admin_kp.verifying_key();
    let entries = hot.list_entries(opus, octave)?;
    let cp = hot.latest_checkpoint(opus, octave)?;
    let tip = verify_audit_chain(&entries, cp.as_ref(), &[], |kid| {
        if kid == auth_vk.key_id() {
            Some(auth_vk)
        } else if kid == admin_vk.key_id() {
            Some(admin_vk)
        } else {
            None
        }
    })?;
    println!(
        "Verified hot chain through seq {} and queried latest event: {:?}",
        tip.tip_seq,
        latest.and_then(|r| r.event).map(|e| e.action)
    );
    ScoreRegistry::close_and_flush_all()?;
    Ok(())
}
