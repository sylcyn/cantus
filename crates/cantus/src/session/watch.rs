//! Session-owned page state. Handles retain neither a session nor records.
use super::Session;
use crate::{CantusEntity, Error, RecordId};
#[cfg(feature = "governance")]
use crate::{GovernedSession, Policy, UserId};
use cantus_cadence::{RecordState, service::watch::RecordPlan};
use std::{
    marker::PhantomData,
    rc::{Rc, Weak},
};

const MAX_WATCHES: usize = 32;
const MAX_ROWS: usize = 256;

pub(super) enum Access {
    Personal,
    #[cfg(feature = "governance")]
    Governed(Rc<Policy>, UserId),
}
impl Access {
    pub(super) fn personal(s: &Session<'_>) -> Result<Self, Error> {
        s.now()?;
        Ok(Self::Personal)
    }
    #[cfg(feature = "governance")]
    pub(super) fn governed(s: &GovernedSession<'_>) -> Result<Self, Error> {
        Ok(Self::Governed(s.policy()?, s.inner.grant.user))
    }
    pub(super) fn visible(&self, row: &RecordState, schema: Option<&crate::EntitySchema>) -> bool {
        match self {
            Self::Personal => {
                let _ = schema;
                !row.is_shredded()
            }
            #[cfg(feature = "governance")]
            Self::Governed(policy, user) => policy.allows(*user, "read", row, &[], schema),
        }
    }
    fn revision(&self) -> u64 {
        match self {
            Self::Personal => 0,
            #[cfg(feature = "governance")]
            Self::Governed(policy, _) => policy.revision,
        }
    }
}

/// Owned declarative selection. Rebinds to the subscribing session's permissions.
pub struct WatchPlan<T> {
    pub(super) raw: RecordPlan,
    entity: PhantomData<fn() -> T>,
}
impl<T> WatchPlan<T> {
    pub(super) fn new(raw: RecordPlan) -> Self {
        Self {
            raw,
            entity: PhantomData,
        }
    }
}

/// Detached cancellation token. Closing or dropping releases the slot.
/// On any polling error clear the view and subscribe again.
#[must_use]
pub struct Watch<T> {
    token: Option<Rc<()>>,
    entity: PhantomData<fn() -> T>,
}
impl<T> Watch<T> {
    /// Cancel without a runtime. No further updates can be read.
    pub fn close(&mut self) {
        self.token = None;
    }
}

/// An initial snapshot or an ordered change to the previously delivered page.
/// If `from` differs from the applied generation, request a fresh reset.
#[derive(Debug)]
pub enum WatchUpdate<T> {
    /// Replace the complete view, including after a policy change.
    Reset {
        /// Local view generation.
        generation: u64,
        /// Authorised rows in final order.
        rows: Vec<T>,
    },
    /// Remove, upsert, then reorder.
    Delta {
        /// Expected client generation.
        from: u64,
        /// Resulting client generation.
        to: u64,
        /// Previously visible IDs no longer on this page.
        removed_ids: Vec<RecordId>,
        /// New or changed visible rows.
        upserts: Vec<T>,
        /// Complete new order.
        ordered_ids: Vec<RecordId>,
    },
}

type Revision = (RecordId, [u8; 32]);
pub(super) struct Entry {
    token: Weak<()>,
    plan: RecordPlan,
    engine: u64,
    policy: u64,
    generation: u64,
    page: Vec<Revision>,
    #[cfg(test)]
    scanned: usize,
}

fn revisions(rows: &[RecordState]) -> Result<Vec<Revision>, Error> {
    // An older remote operation can change a field without advancing the row HLC.
    rows.iter()
        .map(|row| {
            Ok((
                row.record_id,
                cantus_fermata::blake3_hash(&row.to_canonical_bytes()?),
            ))
        })
        .collect()
}

impl Session<'_> {
    fn register<T: CantusEntity>(
        &mut self,
        plan: WatchPlan<T>,
        access: &Access,
    ) -> Result<(WatchUpdate<T>, Watch<T>), Error> {
        self.watches.retain(|w| w.token.strong_count() != 0);
        if self.watches.len() >= MAX_WATCHES || !matches!(plan.raw.limit(), Some(1..=MAX_ROWS)) {
            return Err(Error::WatchLimit);
        }
        let token = Rc::new(());
        let schema = self.config.schema::<T>()?;
        read_engine!(self, engine, {
            let (states, scanned) =
                plan.raw
                    .execute_mapped(engine, &self.grant.key, schema, |r| {
                        access.visible(r, schema)
                    })?;
            let _ = scanned;
            let page = revisions(&states)?;
            let rows = states
                .iter()
                .map(|r| engine.hydrate_mapped(r, schema))
                .collect::<Result<_, _>>()?;
            self.watches.push(Entry {
                token: Rc::downgrade(&token),
                plan: plan.raw,
                engine: engine.generation(),
                policy: access.revision(),
                generation: 0,
                page,
                #[cfg(test)]
                scanned,
            });
            Ok((
                WatchUpdate::Reset {
                    generation: 0,
                    rows,
                },
                Watch {
                    token: Some(token),
                    entity: PhantomData,
                },
            ))
        })
    }

    fn advance<T: CantusEntity>(
        &mut self,
        watch: &Watch<T>,
        access: &Access,
        force: bool,
    ) -> Result<Option<WatchUpdate<T>>, Error> {
        let token = watch.token.as_ref().ok_or(Error::InvalidWatch)?;
        let entry = self
            .watches
            .iter_mut()
            .find(|w| std::ptr::eq(w.token.as_ptr(), Rc::as_ptr(token)))
            .ok_or(Error::InvalidWatch)?;
        let schema = self.config.schema::<T>()?;
        if force {
            match &self.records {
                super::Records::Memory(e) => e
                    .borrow_mut()
                    .refresh_indexes(T::COLLECTION, &self.grant.key)?,
                #[cfg(feature = "sqlite")]
                super::Records::Sqlite(e) => e
                    .borrow_mut()
                    .refresh_indexes(T::COLLECTION, &self.grant.key)?,
            }
        }
        read_engine!(self, engine, {
            let reset = force || access.revision() != entry.policy;
            if !reset && entry.engine == engine.generation() {
                return Ok(None);
            }
            let (states, scanned) =
                entry
                    .plan
                    .execute_mapped(engine, &self.grant.key, schema, |r| {
                        access.visible(r, schema)
                    })?;
            let _ = scanned;
            #[cfg(test)]
            {
                entry.scanned = scanned;
            }
            let next = revisions(&states)?;
            if !reset && next == entry.page {
                entry.engine = engine.generation();
                return Ok(None);
            }
            let from = entry.generation;
            let to = from.wrapping_add(1);
            let update = if reset {
                WatchUpdate::Reset {
                    generation: to,
                    rows: states
                        .iter()
                        .map(|r| engine.hydrate_mapped(r, schema))
                        .collect::<Result<_, _>>()?,
                }
            } else {
                let ordered_ids: Vec<_> = next.iter().map(|r| r.0).collect();
                let removed_ids = entry
                    .page
                    .iter()
                    .map(|r| r.0)
                    .filter(|id| !ordered_ids.contains(id))
                    .collect();
                let upserts = states
                    .iter()
                    .zip(&next)
                    .filter(|(_, rev)| !entry.page.contains(rev))
                    .map(|(r, _)| engine.hydrate_mapped(r, schema))
                    .collect::<Result<_, _>>()?;
                WatchUpdate::Delta {
                    from,
                    to,
                    removed_ids,
                    upserts,
                    ordered_ids,
                }
            };
            entry.page = next;
            entry.generation = to;
            entry.engine = engine.generation();
            entry.policy = access.revision();
            Ok(Some(update))
        })
    }
}

macro_rules! watch_api {
    ($ty:ident,$access:ident,$session:ident) => {
        impl $ty<'_> {
            /// Capture a page and register at one engine generation. Limit 32
            /// live handles per session, each with explicit `take(1..=256)`.
            pub fn subscribe<T: CantusEntity>(
                &mut self,
                plan: WatchPlan<T>,
            ) -> Result<(WatchUpdate<T>, Watch<T>), Error> {
                let access = Access::$access(self)?;
                self.$session().register(plan, &access)
            }
            /// Check access even when clean. Poll errors are terminal. Clear
            /// the rendered page before reporting the error.
            pub fn poll<T: CantusEntity>(
                &mut self,
                watch: &mut Watch<T>,
            ) -> Result<Option<WatchUpdate<T>>, Error> {
                let result =
                    Access::$access(self).and_then(|a| self.$session().advance(watch, &a, false));
                if result.is_err() {
                    watch.close();
                }
                result
            }
            /// Force a snapshot after an external write or dropped delta.
            pub fn refresh<T: CantusEntity>(
                &mut self,
                watch: &mut Watch<T>,
            ) -> Result<WatchUpdate<T>, Error> {
                let result = Access::$access(self)
                    .and_then(|a| self.$session().advance(watch, &a, true))
                    .and_then(|v| v.ok_or(Error::InvalidWatch));
                if result.is_err() {
                    watch.close();
                }
                result
            }
        }
    };
}
impl<'a> Session<'a> {
    fn local_mut(&mut self) -> &mut Session<'a> {
        self
    }
}
watch_api!(Session, personal, local_mut);
#[cfg(feature = "governance")]
impl<'a> GovernedSession<'a> {
    fn local_mut(&mut self) -> &mut Session<'a> {
        &mut self.inner
    }
}
#[cfg(feature = "governance")]
watch_api!(GovernedSession, governed, local_mut);

#[cfg(test)]
mod tests;
