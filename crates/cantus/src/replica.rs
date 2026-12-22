//! SQLite profiles with an external identity authority.
use crate::{
    Config, EntitySchema, Error, RecordId, config::Adapter, session::Records, sqlite::Staging,
};
use cantus_cadence::{CadenceEngine, SqliteCadenceStore};
use rusqlite::{Connection, OpenFlags, params};
use std::{
    cell::RefCell,
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

/// A device with one pinned identity source. No embedded authority.
pub struct Replica {
    pub(crate) config: Config,
    engine: Option<RefCell<CadenceEngine<SqliteCadenceStore>>>,
}

impl Config {
    /// Prepare an external identity profile. No file is created until authentication.
    pub fn replica(self) -> Result<Replica, Error> {
        self.validate()?;
        if !matches!(self.adapter, Adapter::Sqlite(_)) {
            return Err(Error::UnsupportedOperation);
        }
        Ok(Replica {
            config: self,
            engine: None,
        })
    }

    /// Inspect the profile before choosing a login flow. This hint grants no access.
    pub fn is_replica(&self) -> Result<bool, Error> {
        let Adapter::Sqlite(path) = &self.adapter else {
            return Ok(false);
        };
        if !path.try_exists()? {
            return Ok(false);
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(db.query_row(
            "SELECT version FROM cantus_local WHERE singleton=1",
            [],
            |r| r.get::<_, i64>(0),
        )? != 1)
    }
}

pub(crate) struct Binding {
    pub version: i64,
    pub identity: Vec<u8>,
    pub salt: [u8; 16],
    pub sealed: Vec<u8>,
}
impl std::fmt::Debug for Replica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Replica([REDACTED])")
    }
}
impl Replica {
    /// Install a mapping before sign-in.
    pub fn register_schema(&mut self, schema: EntitySchema) -> Result<(), Error> {
        self.config.register(schema)
    }
    pub(crate) fn path(&self) -> Result<&Path, Error> {
        match &self.config.adapter {
            Adapter::Sqlite(path) => Ok(path),
            Adapter::Memory(_) => Err(Error::UnsupportedOperation),
        }
    }
    pub(crate) fn binding(&self, version: i64) -> Result<Option<Binding>, Error> {
        let path = self.path()?;
        if !path.try_exists()? {
            return Ok(None);
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let (scope, kind): (String, i64) = db.query_row(
            "SELECT scope,version FROM cantus_local WHERE singleton=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if scope != self.config.scope() || kind != version {
            return Err(Error::ScopeMismatch);
        }
        Ok(Some(db.query_row(
            "SELECT identity,salt,sealed FROM cantus_local WHERE singleton=1",
            [],
            |r| {
                Ok(Binding {
                    version,
                    identity: r.get(0)?,
                    salt: r.get(1)?,
                    sealed: r.get(2)?,
                })
            },
        )?))
    }
    pub(crate) fn bind(&mut self, b: &Binding, new: bool) -> Result<(), Error> {
        let path = self.path()?;
        if new {
            let temp = Staging(path.with_file_name(format!(
                ".replica-{}",
                RecordId::from_bytes(cantus_fermata::random_array()?)
            )));
            {
                let db = Connection::open(&temp.0)?;
                db.execute_batch("CREATE TABLE cantus_local(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL, scope TEXT NOT NULL,identity BLOB NOT NULL,salt BLOB NOT NULL,sealed BLOB NOT NULL)")?;
                db.execute(
                    "INSERT INTO cantus_local VALUES(1,?1,?2,?3,?4,?5)",
                    params![b.version, self.config.scope(), b.identity, b.salt, b.sealed],
                )?;
                SqliteCadenceStore::from_shared(Arc::new(Mutex::new(db)))?;
            }
            fs::hard_link(&temp.0, path)?;
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        if db.execute("UPDATE cantus_local SET salt=?1,sealed=?2 WHERE singleton=1 AND version=?3 AND scope=?4 AND identity=?5",params![b.salt,b.sealed,b.version,self.config.scope(),b.identity])?!=1{
            return Err(Error::ScopeMismatch);
        }
        let store = SqliteCadenceStore::from_shared(Arc::new(Mutex::new(db)))?;
        self.engine = Some(RefCell::new(CadenceEngine::new(
            store,
            self.config.opus,
            self.config.octave,
            self.config.device,
            (self.config.clock)()?,
        )));
        Ok(())
    }
    pub(crate) fn records(&self) -> Result<Records<'_>, Error> {
        Ok(Records::Sqlite(
            self.engine.as_ref().ok_or(Error::MissingStore)?,
        ))
    }
}

#[cfg(feature = "ipc")]
mod ipc;
#[cfg(feature = "ipc")]
pub(crate) use ipc::Broker;
