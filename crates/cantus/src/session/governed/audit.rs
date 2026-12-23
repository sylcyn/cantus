use super::{AtomicOutboxStore, Error, Governance, GovernedSession, RecordId, UserId};
use cantus_cadence::outbox::Intent;
use cantus_fermata::{EnvelopeContext, PaddingProfile, VaultEnvelope, VaultRecipient};
use cantus_score::{AuditEvent, AuditSeverity};
use std::collections::BTreeSet;

/// Delivery progress measured in destination acknowledgements.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// Slots accepted by the configured sink and removed from the queue.
    /// Durable retention depends on the sink.
    pub delivered: usize,
    /// Slots still queued.
    pub remaining: usize,
    /// Milliseconds since the oldest outstanding enqueue.
    pub oldest_pending_age: Option<u64>,
    /// Destinations blocked by a failed attempt in this pass.
    pub failed: usize,
}

impl Governance {
    pub(super) fn attempt(&self, action: &str, user: Option<UserId>, now: u64) {
        let mut event = AuditEvent::new(AuditSeverity::Info, format!("cantus.{action}"));
        event.actor_user = user;
        for logger in self.destinations.values() {
            if !matches!(logger.log(&event, now), Ok(Some(_))) {
                self.unavailable.set(true);
            }
        }
    }
}

impl GovernedSession<'_> {
    pub(in crate::session) fn attempt(&self, action: &str) {
        if let Ok(now) = (self.inner.config.clock)() {
            self.rules.attempt(action, Some(self.inner.grant.user), now);
        } else {
            self.rules.unavailable.set(true);
        }
    }

    fn context(&self, id: [u8; 16], destination: u32) -> EnvelopeContext {
        EnvelopeContext {
            opus_id: self.inner.config.opus,
            octave_id: self.inner.config.octave,
            record_id: RecordId::from_bytes(id),
            version: 0x4155_4449_0000_0000 | u64::from(destination),
        }
    }

    pub(super) fn intents(
        &self,
        id: [u8; 16],
        revision: u64,
        changes: &[(RecordId, &str)],
        now: u64,
    ) -> Result<Vec<Intent>, Error> {
        if changes.is_empty() {
            return Ok(vec![]);
        }
        let mut event = AuditEvent::new(AuditSeverity::Info, "cantus.commit")
            .with_attr("event_id", RecordId::from_bytes(id).to_string())
            .with_attr("revision", revision.to_string())
            .with_attr("committed_ms", now.to_string())
            .with_attr("outcome", "allowed");
        event.actor_user = Some(self.inner.grant.user);
        for (record, action) in changes {
            event = event.with_attr(format!("record.{record}"), *action);
        }
        let payload = event
            .to_canonical_bytes()
            .map_err(|_| Error::AuditUnavailable)?;
        self.rules
            .destinations
            .keys()
            .map(|&destination| {
                let sealed = VaultEnvelope::seal(
                    &self.context(id, destination),
                    &payload,
                    &[VaultRecipient::Epoch(&self.inner.grant.key)],
                    PaddingProfile::Bucket256,
                )?;
                Ok(Intent {
                    id,
                    destination,
                    created_ms: now,
                    sealed,
                })
            })
            .collect()
    }

    /// Inspect backlog without delivering events.
    pub fn backlog(&self) -> Result<FlushReport, Error> {
        if !self.can_inspect()? {
            return Err(Error::Denied);
        }
        let now = self.inner.now()?;
        let (remaining, oldest) = with_engine!(self, e, e.borrow().store().pending_summary())?;
        Ok(FlushReport {
            remaining,
            oldest_pending_age: oldest.map(|ms| now.saturating_sub(ms)),
            ..FlushReport::default()
        })
    }

    /// Requires both `workspace:status` and `workspace:audit:deliver`.
    /// Load up to 32 payloads per page. Run one dispatcher per workspace.
    /// Deliver up to `limit` slots in order per destination. An unavailable
    /// destination blocks its successors only. A crash before acknowledgement
    /// can repeat the same event ID. Never retry the business write.
    pub fn flush_audit(&mut self, limit: usize) -> Result<FlushReport, Error> {
        if !self.can_deliver()? {
            return Err(Error::Denied);
        }
        self.deliver(None, limit)
    }

    /// Requires the same permissions as [`Self::flush_audit`].
    /// Retry a transaction and any still-pending predecessors through that ID.
    /// Already acknowledged or unknown IDs perform no work.
    pub fn retry_audit(&mut self, transaction_id: [u8; 16]) -> Result<FlushReport, Error> {
        if !self.can_deliver()? {
            return Err(Error::Denied);
        }
        self.deliver(Some(transaction_id), usize::MAX)
    }

    fn deliver(&self, id: Option<[u8; 16]>, limit: usize) -> Result<FlushReport, Error> {
        const PAGE: usize = 32;
        let through = with_engine!(self, e, e.borrow().store().pending_end(id))?;
        let mut after = 0;
        let mut blocked = BTreeSet::new();
        let mut delivered = 0;
        while after < through && delivered + blocked.len() < limit {
            let size = PAGE.min(limit - delivered - blocked.len());
            let page = with_engine!(
                self,
                e,
                e.borrow().store().pending_page(after, through, size)
            )?;
            if page.is_empty() {
                break;
            }
            for (sequence, intent) in page {
                after = sequence;
                let dest = intent.destination;
                if blocked.contains(&dest) {
                    continue;
                }
                if !self.can_deliver()? {
                    return Err(Error::Denied);
                }
                let raw = VaultEnvelope::open_with_epoch(
                    &self.context(intent.id, dest),
                    &intent.sealed,
                    &self.inner.grant.key,
                )?;
                let event =
                    AuditEvent::from_canonical_bytes(&raw).map_err(|_| Error::AuditUnavailable)?;
                let now = self.inner.now()?;
                if self
                    .rules
                    .destinations
                    .get(&dest)
                    .is_some_and(|logger| matches!(logger.log(&event, now), Ok(Some(_))))
                {
                    with_engine!(self, e, e.borrow().store().acknowledge(intent.id, dest))?;
                    delivered += 1;
                } else {
                    blocked.insert(dest);
                }
            }
        }
        Ok(FlushReport {
            delivered,
            failed: blocked.len(),
            ..self.backlog()?
        })
    }
}
