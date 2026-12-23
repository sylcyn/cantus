//! SQLite profiles with an external identity authority.
use crate::{
    Config, EntitySchema, Error, RecordId,
    config::Adapter,
    data::{Records, archive::Staging},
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

/// Credential ID and sealed offline access.
#[cfg(all(feature = "echo", feature = "passkeys"))]
type Lease = (Vec<u8>, Vec<u8>);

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
        self.config.schemas.register(schema)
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
            "SELECT scope,version FROM cantus_local WHERE singleton=1
 AND NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='cantus_vault')",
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
    pub(crate) fn bind(&mut self, b: &Binding, previous: Option<&Binding>) -> Result<(), Error> {
        let path = self.path()?;
        if previous.is_none() {
            let temp = Staging(path.with_file_name(format!(
                ".replica-{}",
                RecordId::from_bytes(cantus_fermata::random_array()?)
            )));
            {
                cantus_tonic::os_security::create_owner_only_file(&temp.0)?;
                let db = Connection::open(&temp.0)?;
                db.execute_batch("CREATE TABLE cantus_local(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL, scope TEXT NOT NULL,identity BLOB NOT NULL,salt BLOB NOT NULL,sealed BLOB NOT NULL);
                    CREATE TABLE cantus_passkey_leases(credential BLOB PRIMARY KEY,sealed BLOB NOT NULL)")?;
                db.execute(
                    "INSERT INTO cantus_local VALUES(1,?1,?2,?3,?4,?5)",
                    params![b.version, self.config.scope(), b.identity, b.salt, b.sealed],
                )?;
                SqliteCadenceStore::from_shared(Arc::new(Mutex::new(db)))?;
            }
            fs::hard_link(&temp.0, path)?;
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        // Offline unlocks never write a lease. Reject a concurrent replacement
        // instead of silently publishing the older credentials again.
        let expected = previous.unwrap_or(b);
        if expected.identity != b.identity {
            return Err(Error::ScopeMismatch);
        }
        let scope = self.config.scope();
        let matched = if expected.salt != b.salt || expected.sealed != b.sealed {
            db.execute(
                "UPDATE cantus_local SET salt=?6, sealed=?7
                 WHERE singleton=1 AND version=?1 AND scope=?2 AND identity=?3 AND salt=?4 AND sealed=?5",
                params![b.version,scope,b.identity,expected.salt,expected.sealed,b.salt,b.sealed],
            )? == 1
        } else {
            db.query_row(
                "SELECT EXISTS(SELECT 1 FROM cantus_local
                 WHERE singleton=1 AND version=?1 AND scope=?2 AND identity=?3 AND salt=?4 AND sealed=?5)",
                params![b.version,scope,b.identity,b.salt,b.sealed],
                |row| row.get::<_,bool>(0),
            )?
        };
        if !matched {
            return Err(Error::ScopeMismatch);
        }
        self.open_records(db)
    }

    /// Open the records of the account already on this device. Leaves the password's lease alone,
    /// which another process may be renewing.
    #[cfg(all(feature = "echo", feature = "passkeys"))]
    pub(crate) fn reopen(&mut self, identity: &[u8]) -> Result<(), Error> {
        let db = Connection::open_with_flags(self.path()?, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let matched: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM cantus_local
             WHERE singleton=1 AND version=2 AND scope=?1 AND identity=?2)",
            params![self.config.scope(), identity],
            |row| row.get(0),
        )?;
        if !matched {
            return Err(Error::ScopeMismatch);
        }
        self.open_records(db)
    }

    fn open_records(&mut self, db: Connection) -> Result<(), Error> {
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
    /// Offline access cached for passkeys, by credential ID.
    #[cfg(all(feature = "echo", feature = "passkeys"))]
    pub(crate) fn leases(&self) -> Result<Vec<Lease>, Error> {
        let db = Connection::open_with_flags(self.path()?, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut query = db.prepare("SELECT credential,sealed FROM cantus_passkey_leases")?;
        let rows = query.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Replace the offline access of one passkey, or drop it.
    #[cfg(all(feature = "echo", feature = "passkeys"))]
    pub(crate) fn set_lease(&self, credential: &[u8], sealed: Option<&[u8]>) -> Result<(), Error> {
        let db = Connection::open_with_flags(self.path()?, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        match sealed {
            Some(sealed) => db.execute(
                "INSERT OR REPLACE INTO cantus_passkey_leases VALUES(?1,?2)",
                params![credential, sealed],
            )?,
            None => db.execute(
                "DELETE FROM cantus_passkey_leases WHERE credential=?1",
                [credential],
            )?,
        };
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

#[cfg(all(test, feature = "echo"))]
mod tests {
    use super::*;

    #[test]
    fn stale_unlock_cannot_replace_a_renewed_lease() -> Result<(), Error> {
        let path = std::env::temp_dir().join(format!("lease-{}.db", crate::new_record_id()?));
        let _cleanup = Staging(path.clone());
        let config = crate::Cantus::local("org.test").local_sqlite(path)?;
        let mut reader = config.clone().replica()?;
        let mut writer = config.replica()?;
        let binding = |value| Binding {
            version: 2,
            identity: vec![1; 96],
            salt: [value; 16],
            sealed: vec![value],
        };
        writer.bind(&binding(1), None)?;
        let stale = reader.binding(2)?.ok_or(Error::MissingStore)?;
        writer.bind(&binding(2), Some(&stale))?;
        assert!(matches!(
            reader.bind(&stale, Some(&stale)),
            Err(Error::ScopeMismatch)
        ));
        assert!(matches!(
            reader.bind(&binding(3), Some(&stale)),
            Err(Error::ScopeMismatch)
        ));
        let current = reader.binding(2)?.ok_or(Error::MissingStore)?;
        assert_eq!(current.sealed, vec![2]);
        Ok(())
    }
}
