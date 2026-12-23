use crate::{Config, ConflictPolicy, Error, FieldValue, RecordId, UserId, app::Grant};
use cantus_cadence::{CadenceEngine, MemoryCadenceStore, RecordState};
#[cfg(feature = "governance")]
pub(crate) mod governed;
macro_rules! read_engine {
    ($session:expr,$name:ident,$body:expr) => {
        match &$session.records {
            crate::session::Records::Memory(cell) => {
                let $name = &*cell.borrow();
                $body
            }
            #[cfg(feature = "sqlite")]
            crate::session::Records::Sqlite(cell) => {
                let $name = &*cell.borrow();
                $body
            }
        }
    };
}
#[cfg(test)]
mod mapping_tests;
#[cfg(feature = "sqlite")]
pub(crate) mod recovery;
pub(crate) mod status;
mod typed;
pub(crate) mod watch;
use std::{
    cell::{Cell, RefCell},
    fmt,
};
pub use typed::{AuditStatus, CommitReceipt, Query};

pub(crate) enum Records<'a> {
    Memory(&'a RefCell<CadenceEngine<MemoryCadenceStore>>),
    #[cfg(feature = "sqlite")]
    Sqlite(&'a RefCell<CadenceEngine<cantus_cadence::SqliteCadenceStore>>),
}

/// An authenticated local grant. Dropping it releases its application key.
pub struct Session<'a> {
    #[cfg(feature = "passkeys")]
    pub(crate) local_app: Option<&'a crate::App>,
    config: &'a Config,
    pub(crate) grant: Grant,
    pub(crate) records: Records<'a>,
    pub(crate) profile: SessionProfile,
    #[cfg(feature = "echo")]
    pub(crate) online: Option<crate::remote::Online>,
    #[cfg(feature = "ipc")]
    pub(crate) broker: Option<crate::replica::Broker>,
    expired: Cell<bool>,
    watches: Vec<watch::Entry>,
}

impl fmt::Debug for Session<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session([REDACTED])")
    }
}

fn resolve(field: &str) -> Result<&str, Error> {
    if field.trim().is_empty() {
        Err(Error::InvalidField)
    } else {
        Ok(field)
    }
}

/// How a session obtained its grant. Connectivity and permissions can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionProfile {
    /// Local account with no relay.
    Local,
    /// Personal account signed in through Echo.
    EchoOnline,
    /// Personal account using a cached lease.
    EchoOffline,
    /// App grant from the local identity broker.
    Ipc,
    /// Local account using a host-supplied policy.
    Governed,
}

impl<'a> Session<'a> {
    /// Login profile, independent of current service health.
    pub const fn profile(&self) -> SessionProfile {
        self.profile
    }

    pub(crate) fn local(app: &'a crate::App, grant: Grant, records: Records<'a>) -> Self {
        let session = Self::new(&app.config, grant, records);
        #[cfg(feature = "passkeys")]
        let session = Self {
            local_app: Some(app),
            ..session
        };
        session
    }

    pub(crate) fn new(config: &'a Config, grant: Grant, records: Records<'a>) -> Self {
        Self {
            config,
            grant,
            records,
            #[cfg(feature = "passkeys")]
            local_app: None,
            profile: SessionProfile::Local,
            #[cfg(feature = "echo")]
            online: None,
            #[cfg(feature = "ipc")]
            broker: None,
            expired: Cell::new(false),
            watches: Vec::new(),
        }
    }
    pub(crate) fn now(&self) -> Result<u64, Error> {
        let now = (self.config.clock)()?;
        if self.expired.get() || now >= self.grant.expires {
            self.expired.set(true);
            return Err(Error::Expired);
        }
        #[cfg(feature = "ipc")]
        if let Some(broker) = &self.broker {
            broker.check(self.config, &self.grant, now)?;
        }
        #[cfg(feature = "echo")]
        if let Some(online) = &self.online {
            online.check()?;
        }
        Ok(now)
    }
    /// Return the identity of a live session.
    pub fn user_id(&self) -> Result<UserId, Error> {
        self.now()?;
        Ok(self.grant.user)
    }
    /// Absolute expiry in Unix milliseconds.
    #[must_use]
    pub const fn expires_at_ms(&self) -> u64 {
        self.grant.expires
    }
    /// Index a logical field for active equality filters. The index is local.
    pub fn index_field<T: crate::CantusEntity>(&mut self, field: &str) -> Result<(), Error> {
        self.now()?;
        let name = match self.config.schema::<T>()? {
            Some(s) => s.resolve(field)?,
            None => resolve(field)?,
        };
        match &self.records {
            Records::Memory(e) => {
                e.borrow_mut()
                    .index_field(T::COLLECTION, name, &self.grant.key)?
            }
            #[cfg(feature = "sqlite")]
            Records::Sqlite(e) => {
                e.borrow_mut()
                    .index_field(T::COLLECTION, name, &self.grant.key)?
            }
        };
        Ok(())
    }

    /// Read a field from an active record in this workspace.
    pub fn field(&self, id: RecordId, field: &str) -> Result<Option<FieldValue>, Error> {
        self.now()?;
        let name = resolve(field)?;
        let row: Option<RecordState> = match &self.records {
            Records::Memory(engine) => engine.borrow().get_record(id, &self.grant.key)?,
            #[cfg(feature = "sqlite")]
            Records::Sqlite(engine) => engine.borrow().get_record(id, &self.grant.key)?,
        };
        let Some(row) = row.filter(|r| !r.is_trashed()) else {
            return Ok(None);
        };
        let schema = self.config.schemas.get(row.collection.as_str());
        if let Some(s) = schema {
            s.resolve(name)?;
        }
        Ok(cantus_cadence::EntityReader::mapped(&row, schema)
            .value(name)
            .cloned())
    }
    /// Commit one scalar change through Cadence with explicit conflict semantics.
    pub fn set_field(
        &mut self,
        id: RecordId,
        collection: &str,
        field: &str,
        value: FieldValue,
        policy: ConflictPolicy,
    ) -> Result<(), Error> {
        let now = self.now()?;
        let name = match self.config.schemas.get(collection) {
            Some(s) => s.resolve_scalar(field, &value)?,
            None => resolve(field)?,
        };
        match &mut self.records {
            Records::Memory(engine) => engine.borrow_mut().set_field(
                id,
                collection,
                name,
                value,
                policy,
                &self.grant.key,
                now,
            )?,
            #[cfg(feature = "sqlite")]
            Records::Sqlite(engine) => engine.borrow_mut().set_field(
                id,
                collection,
                name,
                value,
                policy,
                &self.grant.key,
                now,
            )?,
        };
        Ok(())
    }
    /// Consume the grant. This cannot revoke previously returned data.
    ///
    /// ```compile_fail,E0382
    /// fn cannot_reuse(session: cantus::Session<'_>) {
    ///     session.lock();
    ///     let _ = session.user_id();
    /// }
    /// ```
    pub fn lock(self) {}
}
