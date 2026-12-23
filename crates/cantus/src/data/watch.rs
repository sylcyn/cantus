//! Page state owned by a session or vault. Handles retain neither their owner nor records.
use super::DataAccess;
use crate::{CantusEntity, EntitySchema, Error, RecordId};
use cantus_cadence::{RecordState, service::watch::RecordPlan};
use std::{
    cell::RefCell,
    marker::PhantomData,
    rc::{Rc, Weak},
};

const MAX_WATCHES: usize = 32;
const MAX_ROWS: usize = 256;

type Filter = Box<dyn Fn(&RecordState, Option<&EntitySchema>) -> bool>;

/// Which rows the caller may see, and the revision of the rules that say so.
pub(crate) struct Access {
    revision: u64,
    filter: Option<Filter>,
}
impl Access {
    /// The owner of the store sees every row that still exists.
    pub const ALL: Self = Self {
        revision: 0,
        filter: None,
    };
    #[cfg(feature = "governance")]
    pub fn limited(
        revision: u64,
        filter: impl Fn(&RecordState, Option<&EntitySchema>) -> bool + 'static,
    ) -> Self {
        Self {
            revision,
            filter: Some(Box::new(filter)),
        }
    }
    pub(super) fn visible(&self, row: &RecordState, schema: Option<&EntitySchema>) -> bool {
        self.filter
            .as_ref()
            .map_or_else(|| !row.is_shredded(), |allowed| allowed(row, schema))
    }
}

/// Owned declarative selection. Rebinds to the subscriber's permissions.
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
pub(crate) struct Entry {
    token: Weak<()>,
    plan: RecordPlan,
    engine: u64,
    policy: u64,
    generation: u64,
    page: Vec<Revision>,
    #[cfg(test)]
    scanned: usize,
}
/// The open pages of one session or vault.
pub(crate) type Watches = RefCell<Vec<Entry>>;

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

impl DataAccess<'_> {
    pub fn subscribe<T: CantusEntity>(
        &self,
        watches: &Watches,
        plan: WatchPlan<T>,
        access: &Access,
    ) -> Result<(WatchUpdate<T>, Watch<T>), Error> {
        let mut watches = watches.borrow_mut();
        watches.retain(|w| w.token.strong_count() != 0);
        if watches.len() >= MAX_WATCHES || !matches!(plan.raw.limit(), Some(1..=MAX_ROWS)) {
            return Err(Error::WatchLimit);
        }
        let token = Rc::new(());
        let schema = self.schemas.of::<T>()?;
        read_engine!(self, engine, {
            let (states, scanned) = plan
                .raw
                .execute_mapped(engine, self.key, schema, |r| access.visible(r, schema))?;
            let _ = scanned;
            let page = revisions(&states)?;
            let rows = states
                .iter()
                .map(|r| engine.hydrate_mapped(r, schema))
                .collect::<Result<_, _>>()?;
            watches.push(Entry {
                token: Rc::downgrade(&token),
                plan: plan.raw,
                engine: engine.generation(),
                policy: access.revision,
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

    pub fn advance<T: CantusEntity>(
        &self,
        watches: &Watches,
        watch: &Watch<T>,
        access: &Access,
        force: bool,
    ) -> Result<Option<WatchUpdate<T>>, Error> {
        let token = watch.token.as_ref().ok_or(Error::InvalidWatch)?;
        let mut watches = watches.borrow_mut();
        let entry = watches
            .iter_mut()
            .find(|w| std::ptr::eq(w.token.as_ptr(), Rc::as_ptr(token)))
            .ok_or(Error::InvalidWatch)?;
        let schema = self.schemas.of::<T>()?;
        if force {
            write_engine!(self, engine, {
                engine.refresh_indexes(T::COLLECTION, self.key)?;
            });
        }
        read_engine!(self, engine, {
            let reset = force || access.revision != entry.policy;
            if !reset && entry.engine == engine.generation() {
                return Ok(None);
            }
            let (states, scanned) = entry
                .plan
                .execute_mapped(engine, self.key, schema, |r| access.visible(r, schema))?;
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
            entry.policy = access.revision;
            Ok(Some(update))
        })
    }
}

/// Live pages for a type with `watches` and a method that checks access and says what is visible.
macro_rules! watch_api {
    ($ty:ty, $watches:ident, |$this:ident| $open:expr) => {
        impl $ty {
            /// Capture a page and register at one engine generation. Limit 32
            /// live handles per session or vault, each with explicit `take(1..=256)`.
            pub fn subscribe<T: crate::CantusEntity>(
                &mut self,
                plan: crate::WatchPlan<T>,
            ) -> Result<(crate::WatchUpdate<T>, crate::Watch<T>), crate::Error> {
                let $this = &*self;
                let (data, access) = $open?;
                data.subscribe($this.$watches(), plan, &access)
            }
            /// Check access even when clean. Poll errors are terminal. Clear
            /// the rendered page before reporting the error.
            pub fn poll<T: crate::CantusEntity>(
                &mut self,
                watch: &mut crate::Watch<T>,
            ) -> Result<Option<crate::WatchUpdate<T>>, crate::Error> {
                self.step(watch, false)
            }
            /// Force a snapshot after an external write or dropped delta.
            pub fn refresh<T: crate::CantusEntity>(
                &mut self,
                watch: &mut crate::Watch<T>,
            ) -> Result<crate::WatchUpdate<T>, crate::Error> {
                let update = self.step(watch, true)?;
                update.ok_or(crate::Error::InvalidWatch)
            }
            fn step<T: crate::CantusEntity>(
                &self,
                watch: &mut crate::Watch<T>,
                force: bool,
            ) -> Result<Option<crate::WatchUpdate<T>>, crate::Error> {
                let $this = self;
                let result = $open.and_then(|(data, access)| {
                    data.advance($this.$watches(), watch, &access, force)
                });
                if result.is_err() {
                    watch.close();
                }
                result
            }
        }
    };
}
pub(crate) use watch_api;

#[cfg(all(test, feature = "identity"))]
mod tests;
