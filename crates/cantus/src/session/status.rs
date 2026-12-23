//! Diagnostics contain counts and outcomes only.
use super::{Session, watch::Access};
use crate::Error;
use cantus_cadence::RecordFilter;
pub use cantus_cadence::service::watch::SyncAttempt;

/// Distinguish a measured zero from an absent capability or restricted metric.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Metric<T> {
    /// Feature not active for this profile.
    Disabled,
    /// Restricted or not measurable by this adapter.
    Unavailable,
    /// Observed value.
    Value(T),
}

/// Current session diagnostics. Sync counts describe a single attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    /// Number of active, readable fields with unresolved siblings.
    pub visible_conflicts: usize,
    /// Outstanding destination acknowledgements.
    pub audit_backlog: Metric<usize>,
    /// Last local attempt. No raw error details.
    pub last_sync: Metric<SyncAttempt>,
    /// Current persisted quarantine depth.
    pub quarantine: Metric<usize>,
    /// Current outstanding record purges.
    pub pending_purges: Metric<usize>,
    /// Per-peer backlog, unavailable without a peer-specific store.
    pub pending_local: Metric<usize>,
}

impl Session<'_> {
    /// Count active conflicts and report operational state.
    pub fn status(&self) -> Result<Status, Error> {
        self.diagnostics(&Access::personal(self)?, true, Metric::Disabled)
    }
    fn diagnostics(
        &self,
        access: &Access,
        operations: bool,
        audit_backlog: Metric<usize>,
    ) -> Result<Status, Error> {
        read_engine!(self, engine, {
            let visible_conflicts = engine
                .query_records(None, RecordFilter::Active, &self.grant.key)?
                .iter()
                .filter(|r| access.visible(r, self.config.schemas.get(r.collection.as_str())))
                .flat_map(|r| r.fields.values())
                .filter(|c| !c.conflicts.is_empty())
                .count();
            let mut status = Status {
                visible_conflicts,
                audit_backlog,
                last_sync: Metric::Unavailable,
                pending_local: Metric::Unavailable,
                quarantine: Metric::Unavailable,
                pending_purges: Metric::Unavailable,
            };
            if operations {
                status.quarantine = Metric::Value(engine.persisted_quarantined_ops()?.len());
                status.pending_purges = Metric::Value(engine.pending_purges()?.len());
                let replica = matches!(
                    self.profile(),
                    crate::SessionProfile::EchoOnline | crate::SessionProfile::EchoOffline
                );
                if let Some(attempt) = engine.last_sync() {
                    status.last_sync = Metric::Value(attempt);
                } else if !replica {
                    status.last_sync = Metric::Disabled;
                    status.pending_local = Metric::Disabled;
                }
            }
            Ok(status)
        })
    }
}

#[cfg(feature = "governance")]
impl crate::GovernedSession<'_> {
    /// Workspace metrics require an explicit `workspace:status` grant.
    pub fn status(&self) -> Result<Status, Error> {
        let access = Access::governed(self)?;
        let allowed = self.can_inspect()?;
        let audit = if allowed {
            Metric::Value(self.backlog()?.remaining)
        } else {
            Metric::Unavailable
        };
        self.inner.diagnostics(&access, allowed, audit)
    }
}
