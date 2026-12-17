//! Minimal one-shot example: Serilog-style `cantus-score` tamper-evident audit logging with
//! non-blocking `AsyncAuditSink`, process-wide `ScoreRegistry`, encrypted-by-default payloads,
//! offline chain verification, and `Hot -> Weekly Cold Bundles -> Hard Expiry` compaction.
//!
//! Run with:
//! `cargo run -p cantus-score --example serilog_audit_and_retention`

use std::sync::Arc;

use cantus_core::{OctaveId, OpusId, UserId};
use cantus_fermata::{EpochKey, SigningKeyPair};
use cantus_score::{
    AsyncAuditSink, AuditEvent, AuditSeverity, AuditSink, BackpressurePolicy, ColdBundleStore,
    ConsoleAuditSink, HotAuditStore, MemoryAuditSink, MemoryColdBundleStore, RetentionPolicy,
    ScoreError, ScoreLogger, ScoreRegistry, verify_audit_chain,
};

fn main() -> Result<(), ScoreError> {
    const DAY_MS: u64 = 86_400_000;
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let authority_kp = SigningKeyPair::generate()?;
    let admin_kp = SigningKeyPair::generate()?;
    let audit_key = EpochKey::generate(1)?;

    let hot = Arc::new(MemoryAuditSink::new());
    let async_hot = Arc::new(AsyncAuditSink::new(
        Arc::clone(&hot) as Arc<dyn AuditSink>,
        64,
        BackpressurePolicy::Block,
    ));
    let cold = MemoryColdBundleStore::new();

    // 1. Configure Serilog-style async multi-sink encrypted audit pipeline + tiered retention.
    let logger = Arc::new(
        ScoreLogger::builder(opus, octave, authority_kp)
            .minimum_severity(AuditSeverity::Info)
            .encrypted_with(EpochKey::from_bytes(
                audit_key.key_id(),
                audit_key.epoch(),
                cantus_core::SecretBytes::from_vec(audit_key.as_bytes().to_vec()),
            )?)
            .write_to(Arc::clone(&async_hot) as Arc<dyn AuditSink>)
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

    // 2. Log via ambient ScoreRegistry and admin-signed calls without blocking the main thread.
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
    let _ = ScoreRegistry::log_named(
        "ops",
        &AuditEvent::new(AuditSeverity::Notice, "billing.invoice.exported")
            .with_target("invoice", "inv-2026-04"),
        55 * DAY_MS,
    )?;
    async_hot.flush()?;

    // 3. Compact at day 56: entries older than 30 days move to immutable weekly cold bundles.
    let report = logger.compact_and_prune(hot.as_ref(), &cold, 56 * DAY_MS)?;
    println!(
        "Retention compacted {} entries into {} cold bundle(s); {} active hot entry remaining.",
        report.bundled_entries,
        cold.list_bundles(opus, octave)?.len(),
        hot.list_entries(opus, octave)?.len()
    );

    // 4. Verify hot chain from the signed compaction checkpoint and decrypt inner event.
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
    let opened = entries[0].open_event(Some(&audit_key))?;
    println!(
        "Verified hot chain through seq {} and decrypted latest event: {:?}",
        tip.tip_seq, opened.action
    );
    let _ = ScoreRegistry::unregister("ops")?;
    async_hot.close_and_flush()?;
    Ok(())
}
