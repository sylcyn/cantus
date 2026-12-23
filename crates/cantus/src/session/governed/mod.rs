//! Policy-checked single-user operations. Raw data access is deliberately absent.
use super::Session;
use crate::{
    App, AuditStatus, CantusEntity, CommitReceipt, Credentials, Error, RecordId, UserId,
    data::{
        DataAccess,
        status::Metric,
        watch::{Access, Watches, watch_api},
    },
};
use cantus_cadence::{CadenceEngine, outbox::AtomicOutboxStore};
pub use cantus_score::ScoreLogger;
pub use policy::{Condition, Policy, PolicyEngine, PolicySource, PolicyStatement};
use std::{cell::Cell, collections::BTreeMap, rc::Rc};

macro_rules! with_engine {
    ($session:expr, $engine:ident, $body:expr) => {
        match &$session.inner.records {
            crate::data::Records::Memory($engine) => $body,
            #[cfg(feature = "sqlite")]
            crate::data::Records::Sqlite($engine) => $body,
        }
    };
}

mod audit;
mod policy;
mod read;
#[cfg(test)]
mod tests;
mod write;
pub use audit::FlushReport;
pub use read::GovernedQuery;
pub use write::Transaction;

/// Policy and required synchronous Score destinations. Use one dispatcher per
/// workspace. Retain destination keys across restarts and resume each persistent
/// logger from its own store. Slots persist until acknowledged, including when
/// a destination is missing on a later launch. Capacity counts destination slots.
/// Login and failed attempts are separate best-effort events.
#[derive(Clone)]
pub struct Governance {
    source: PolicySource,
    max_age: u64,
    capacity: usize,
    destinations: BTreeMap<u32, Rc<ScoreLogger>>,
    unavailable: Rc<Cell<bool>>,
}
impl Governance {
    /// Start with required delivery, a one-hour freshness limit and 1024 slots.
    pub fn new(source: PolicySource) -> Self {
        Self {
            source,
            max_age: 3_600_000,
            capacity: 1024,
            destinations: BTreeMap::new(),
            unavailable: Rc::default(),
        }
    }
    /// Bound the age of the last trusted refresh in milliseconds.
    #[must_use]
    pub const fn offline_valid_for(mut self, ms: u64) -> Self {
        self.max_age = ms;
        self
    }
    /// Set the maximum outstanding destination acknowledgements.
    #[must_use]
    pub const fn capacity(mut self, n: usize) -> Self {
        self.capacity = n;
        self
    }
    /// Choose a persistent sink for retention across restarts. Deduplicate retries
    /// by destination and event ID. Login and denial attempts are best effort.
    /// Register an independent synchronous logger. Retain its key only for this destination.
    pub fn destination(mut self, id: u32, logger: ScoreLogger) -> Result<Self, Error> {
        if self.destinations.insert(id, Rc::new(logger)).is_some() {
            return Err(Error::InvalidGovernance);
        }
        Ok(self)
    }
    /// Sticky signal shared by clones, including when an unsuccessful login cannot be logged.
    pub fn attempt_failed(&self) -> bool {
        self.unavailable.get()
    }
}

impl App {
    /// Authenticate with Clef and require a valid policy and atomic outbox.
    pub fn login_governed(
        &mut self,
        credentials: Credentials,
        rules: Governance,
    ) -> Result<GovernedSession<'_>, Error> {
        let config = &self.config;
        if rules.capacity == 0
            || rules.destinations.is_empty()
            || rules
                .destinations
                .values()
                .any(|logger| !logger.supports_delivery(config.opus, config.octave))
        {
            return Err(Error::InvalidGovernance);
        }
        let now = (config.clock)()?;
        let inner = match self.login(credentials) {
            Ok(s) => s,
            Err(error) => {
                rules.attempt("login.failed", None, now);
                return Err(error);
            }
        };
        let session = GovernedSession { inner, rules };
        let result = session.policy().and_then(|_| {
            with_engine!(
                session,
                e,
                e.borrow().store().prepare_outbox().map_err(Error::from)
            )
        });
        session.attempt(if result.is_ok() {
            "login.allowed"
        } else {
            "login.denied"
        });
        result?;
        Ok(session)
    }
}

/// A scoped grant for cooperating applications. Local policy cannot constrain
/// another program with direct access to the same keys.
///
/// Actions use the collection followed by `:read`, `:create`, `:update`,
/// `:trash` or `:restore`. The resource ID is the record ID in hex.
/// A mapped `owner: UserId` supplies ownership. Each changed field sets
/// `changed.<field>` to `true`. Transfers require both ownership checks.
/// Only the local Clef user is asserted. No group claims are inferred.
pub struct GovernedSession<'a> {
    pub(super) inner: Session<'a>,
    rules: Governance,
}

impl GovernedSession<'_> {
    pub(super) fn policy(&self) -> Result<Rc<Policy>, Error> {
        self.rules.source.current(&self.inner, self.rules.max_age)
    }
    /// Local session constrained by application policy.
    pub const fn profile(&self) -> crate::SessionProfile {
        crate::SessionProfile::Governed
    }
    pub(in crate::session) fn can_inspect(&self) -> Result<bool, Error> {
        self.workspace_access(false)
    }

    fn can_deliver(&self) -> Result<bool, Error> {
        self.workspace_access(true)
    }

    fn workspace_access(&self, delivery: bool) -> Result<bool, Error> {
        let policy = self.policy()?;
        let user = cantus_keysig::PrincipalContext::new(
            self.inner.grant.user,
            policy.opus,
            policy.octave,
            vec![],
        );
        let resource = cantus_keysig::ResourceContext::new(
            policy.opus,
            policy.octave,
            "workspace",
            &policy.namespace,
        );
        Ok(policy
            .engine
            .evaluate(&user, "workspace:status", &resource)
            .is_allowed()
            && (!delivery
                || policy
                    .engine
                    .evaluate(&user, "workspace:audit:deliver", &resource)
                    .is_allowed()))
    }

    /// Lend the records with what the current policy lets this user read.
    pub(crate) fn data(&self) -> Result<(DataAccess<'_>, Access), Error> {
        let policy = self.policy()?;
        let user = self.inner.grant.user;
        let access = Access::limited(policy.revision, move |row, schema| {
            policy.allows(user, "read", row, &[], schema)
        });
        Ok((self.inner.data()?, access))
    }
    const fn watches(&self) -> &Watches {
        &self.inner.watches
    }
    /// Workspace metrics require an explicit `workspace:status` grant.
    pub fn status(&self) -> Result<crate::Status, Error> {
        let (data, access) = self.data()?;
        let allowed = self.can_inspect()?;
        let audit = if allowed {
            Metric::Value(self.backlog()?.remaining)
        } else {
            Metric::Unavailable
        };
        data.status(&access, allowed, audit, self.inner.replica())
    }

    /// Index a logical field without exposing the number of stored records.
    pub fn index_field<T: CantusEntity>(&mut self, field: &str) -> Result<(), Error> {
        self.policy()?;
        self.inner.index_field::<T>(field)
    }
    /// Last policy refresh as Unix milliseconds.
    pub fn last_refresh_ms(&self) -> Option<u64> {
        self.rules.source.last_refresh_ms()
    }
    /// Return the authenticated principal while the grant and policy remain valid.
    pub fn user_id(&self) -> Result<UserId, Error> {
        self.policy()?;
        self.inner.user_id()
    }
    /// Whether a separate attempt event failed to reach any configured destination.
    pub fn attempt_failed(&self) -> bool {
        self.rules.attempt_failed()
    }
    /// Consume this grant.
    pub fn lock(self) {
        self.inner.lock();
    }
}
watch_api!(GovernedSession<'_>, watches, |s| s.data());
