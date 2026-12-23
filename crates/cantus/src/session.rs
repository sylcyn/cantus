use crate::{
    Config, Error, Status, UserId,
    app::Grant,
    data::{
        DataAccess, Records, record_api,
        status::Metric,
        watch::{Access, Watches, watch_api},
    },
};
#[cfg(feature = "governance")]
pub(crate) mod governed;
#[cfg(test)]
mod mapping_tests;
#[cfg(feature = "sqlite")]
mod recovery;
use std::{cell::Cell, fmt};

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
    pub(crate) watches: Watches,
}

impl fmt::Debug for Session<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Session([REDACTED])")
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
            watches: Watches::default(),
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
    /// Check that this grant is still valid, then lend the records for one operation.
    pub(crate) fn data(&self) -> Result<DataAccess<'_>, Error> {
        let now = self.now()?;
        Ok(DataAccess {
            schemas: &self.config.schemas,
            key: &self.grant.key,
            records: self.records,
            now,
        })
    }
    /// An app that borrows its identity from a broker cannot export or import.
    #[cfg(feature = "sqlite")]
    fn archives(&self) -> Result<DataAccess<'_>, Error> {
        let data = self.data()?;
        #[cfg(feature = "ipc")]
        if self.broker.is_some() {
            return Err(Error::UnsupportedOperation);
        }
        Ok(data)
    }
    const fn replica(&self) -> bool {
        matches!(
            self.profile,
            SessionProfile::EchoOnline | SessionProfile::EchoOffline
        )
    }
    pub(crate) const fn watches(&self) -> &Watches {
        &self.watches
    }
    /// Count active conflicts and report operational state.
    pub fn status(&self) -> Result<Status, Error> {
        let data = self.data()?;
        data.status(&Access::ALL, true, Metric::Disabled, self.replica())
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
record_api!(Session<'a>, ['a], 'a, crate::data::typed::Origin::Session);
watch_api!(Session<'_>, watches, |s| s
    .data()
    .map(|data| (data, Access::ALL)));
