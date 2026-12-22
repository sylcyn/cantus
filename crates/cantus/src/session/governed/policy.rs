use super::{Error, Session};
use crate::{OctaveId, OpusId, UserId};
use cantus_cadence::{EntityReader, RecordState};
pub use cantus_keysig::{Condition, PolicyEngine, PolicyStatement};
use cantus_keysig::{PrincipalContext, ResourceContext};
use std::{cell::RefCell, rc::Rc};

/// One trusted Keysig snapshot, scoped to an application and workspace.
/// The host authenticates policy updates and their timestamps.
pub struct Policy {
    /// Application namespace.
    pub namespace: String,
    /// Organisation.
    pub opus: OpusId,
    /// Workspace.
    pub octave: OctaveId,
    /// Strictly increasing policy revision.
    pub revision: u64,
    /// Trusted refresh time in Unix milliseconds.
    pub refreshed_ms: u64,
    /// Exclusive expiry in Unix milliseconds.
    pub expires_ms: u64,
    /// Rules for the authenticated local principal.
    pub engine: PolicyEngine,
}

/// In-process trusted policy feed. Clones observe the same updates.
#[derive(Default, Clone)]
pub struct PolicySource(Rc<RefCell<Option<Rc<Policy>>>>);

impl PolicySource {
    /// Publish a newer revision. A session checks again before each commit.
    pub fn refresh(&self, policy: Policy) -> Result<(), Error> {
        let mut slot = self.0.borrow_mut();
        if policy.revision == 0
            || policy.expires_ms <= policy.refreshed_ms
            || slot.as_ref().is_some_and(|old| {
                policy.revision <= old.revision || policy.refreshed_ms < old.refreshed_ms
            })
        {
            return Err(Error::PolicyUnavailable);
        }
        *slot = Some(Rc::new(policy));
        Ok(())
    }

    /// Last trusted refresh, even if the snapshot has since expired.
    pub fn last_refresh_ms(&self) -> Option<u64> {
        self.0.borrow().as_ref().map(|p| p.refreshed_ms)
    }

    pub(super) fn current(&self, session: &Session<'_>, max_age: u64) -> Result<Rc<Policy>, Error> {
        let now = session.now()?;
        let policy = self.0.borrow().clone().ok_or(Error::PolicyUnavailable)?;
        let config = session.config;
        if policy.namespace != config.namespace
            || policy.opus != config.opus
            || policy.octave != config.octave
            || now < policy.refreshed_ms
            || now >= policy.expires_ms
            || now - policy.refreshed_ms > max_age
        {
            return Err(Error::PolicyUnavailable);
        }
        Ok(policy)
    }
}

impl Policy {
    pub(in crate::session) fn allows(
        &self,
        user: UserId,
        action: &str,
        row: &RecordState,
        changed: &[String],
        schema: Option<&crate::EntitySchema>,
    ) -> bool {
        if row.opus_id != self.opus || row.octave_id != self.octave || row.is_shredded() {
            return false;
        }
        let principal = PrincipalContext::new(user, self.opus, self.octave, vec![]);
        let mut resource = ResourceContext::new(
            self.opus,
            self.octave,
            &row.collection,
            row.record_id.to_string(),
        );
        if row
            .fields
            .contains_key(schema.map_or("owner", |s| s.stored("owner")))
        {
            let Ok(owner) = EntityReader::mapped(row, schema).get::<UserId>("owner") else {
                return false;
            };
            resource = resource.with_owner(owner);
        }
        for name in changed {
            let name = schema.map_or(name.as_str(), |s| s.logical(name));
            resource = resource.with_attr(format!("changed.{name}"), "true");
        }
        self.engine
            .evaluate(
                &principal,
                &format!("{}:{action}", row.collection),
                &resource,
            )
            .is_allowed()
    }
}
