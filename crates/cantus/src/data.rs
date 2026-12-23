//! Record operations shared by sessions and vaults. The owner checks its own access, then lends
//! the store and key for one operation. Nothing here knows about accounts.
use crate::{CantusEntity, ConflictPolicy, EntitySchema, Error, FieldValue, RecordId, SchemaIssue};
#[cfg(feature = "identity")]
use cantus_cadence::MemoryCadenceStore;
use cantus_cadence::{CadenceEngine, EntityReader, RecordState};
use cantus_fermata::EpochKey;
use std::{cell::RefCell, collections::BTreeMap};

macro_rules! read_engine {
    ($data:expr,$name:ident,$body:expr) => {
        match &$data.records {
            #[cfg(feature = "identity")]
            crate::data::Records::Memory(cell) => {
                let $name = &*cell.borrow();
                $body
            }
            #[cfg(feature = "sqlite")]
            crate::data::Records::Sqlite(cell) => {
                let $name = &*cell.borrow();
                $body
            }
        }
    };
}
#[cfg(all(test, feature = "identity"))]
pub(crate) use read_engine;
macro_rules! write_engine {
    ($data:expr,$name:ident,$body:expr) => {
        match &$data.records {
            #[cfg(feature = "identity")]
            crate::data::Records::Memory(cell) => {
                let $name = &mut *cell.borrow_mut();
                $body
            }
            #[cfg(feature = "sqlite")]
            crate::data::Records::Sqlite(cell) => {
                let $name = &mut *cell.borrow_mut();
                $body
            }
        }
    };
}
#[cfg(feature = "sqlite")]
pub(crate) mod archive;
pub(crate) mod status;
pub(crate) mod typed;
pub(crate) mod watch;

#[derive(Clone, Copy)]
pub(crate) enum Records<'a> {
    #[cfg(feature = "identity")]
    Memory(&'a RefCell<CadenceEngine<MemoryCadenceStore>>),
    #[cfg(feature = "sqlite")]
    Sqlite(&'a RefCell<CadenceEngine<cantus_cadence::SqliteCadenceStore>>),
}

/// One descriptor per collection.
#[derive(Clone, Default)]
pub(crate) struct Schemas(BTreeMap<&'static str, EntitySchema>);
impl Schemas {
    pub fn register(&mut self, schema: EntitySchema) -> Result<(), Error> {
        if self.0.contains_key(schema.collection()) {
            return Err(schema
                .error(schema.collection(), SchemaIssue::EntityMismatch)
                .into());
        }
        self.0.insert(schema.collection(), schema);
        Ok(())
    }
    pub fn get(&self, collection: &str) -> Option<&EntitySchema> {
        self.0.get(collection)
    }
    pub fn of<T: CantusEntity>(&self) -> Result<Option<&EntitySchema>, Error> {
        let schema = self.get(T::COLLECTION);
        if let Some(s) = schema {
            s.check::<T>()?;
        }
        Ok(schema)
    }
}

/// Dotted names of letters, digits, hyphens and underscores.
pub(crate) fn valid_namespace(name: &str) -> bool {
    name.len() <= 255
        && name.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
}

pub(crate) fn system_clock() -> Result<u64, Error> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Clock)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| Error::Clock)
}

fn resolve(field: &str) -> Result<&str, Error> {
    if field.trim().is_empty() {
        Err(Error::InvalidField)
    } else {
        Ok(field)
    }
}

/// An unlocked store for a single operation. Build it only after checking access.
pub(crate) struct DataAccess<'a> {
    pub schemas: &'a Schemas,
    pub key: &'a EpochKey,
    pub records: Records<'a>,
    /// Trusted time of this operation.
    pub now: u64,
}

impl DataAccess<'_> {
    pub fn index_field<T: CantusEntity>(&self, field: &str) -> Result<(), Error> {
        let name = match self.schemas.of::<T>()? {
            Some(s) => s.resolve(field)?,
            None => resolve(field)?,
        };
        write_engine!(self, engine, {
            engine.index_field(T::COLLECTION, name, self.key)?;
        });
        Ok(())
    }

    pub fn field(&self, id: RecordId, field: &str) -> Result<Option<FieldValue>, Error> {
        let name = resolve(field)?;
        let row: Option<RecordState> = read_engine!(self, engine, engine.get_record(id, self.key)?);
        let Some(row) = row.filter(|r| !r.is_trashed()) else {
            return Ok(None);
        };
        let schema = self.schemas.get(row.collection.as_str());
        if let Some(s) = schema {
            s.resolve(name)?;
        }
        Ok(EntityReader::mapped(&row, schema).value(name).cloned())
    }

    pub fn set_field(
        &self,
        id: RecordId,
        collection: &str,
        field: &str,
        value: FieldValue,
        policy: ConflictPolicy,
    ) -> Result<(), Error> {
        let name = match self.schemas.get(collection) {
            Some(s) => s.resolve_scalar(field, &value)?,
            None => resolve(field)?,
        };
        write_engine!(self, engine, {
            engine.set_field(id, collection, name, value, policy, self.key, self.now)?;
        });
        Ok(())
    }
}

/// The record methods of [`crate::Session`] and [`crate::Vault`]. Each type supplies `data`, which
/// checks its access, and `archives`, which also checks that it may export.
macro_rules! record_api {
    ($ty:ty, $([$new:lifetime],)? $life:lifetime, $origin:path) => {
        impl $(<$new>)? $ty {
            /// Find an active entity in its mapped collection.
            pub fn find<T: crate::CantusEntity>(
                &self,
                id: crate::RecordId,
            ) -> Result<Option<T>, crate::Error> {
                self.data()?.find(id)
            }

            /// Start an active-only query. Access is checked at execution.
            pub fn query<T: crate::CantusEntity>(&self) -> crate::Query<'_, $life, T> {
                crate::Query::new($origin(self))
            }

            /// Insert or diff an active entity against its latest load or save in this engine.
            /// Keep one editable copy per ID. Load existing records before editing.
            pub fn save<T: crate::CantusEntity>(
                &mut self,
                entity: &T,
            ) -> Result<crate::CommitReceipt, crate::Error> {
                self.data()?.save(entity)
            }

            /// Move an active entity to the trash.
            pub fn soft_delete<T: crate::CantusEntity>(
                &mut self,
                id: crate::RecordId,
            ) -> Result<crate::CommitReceipt, crate::Error> {
                self.data()?.soft_delete::<T>(id)
            }

            /// Return a trashed entity to the active collection.
            pub fn restore<T: crate::CantusEntity>(
                &mut self,
                id: crate::RecordId,
            ) -> Result<crate::CommitReceipt, crate::Error> {
                self.data()?.restore::<T>(id)
            }

            /// Permanently delete a trashed entity. This cannot be undone.
            ///
            /// Active entities return [`crate::Error::NotFound`], so trash first. Late edits from other
            /// devices are dropped and the next sync, if any, asks the relay to purge its copies.
            /// Archives made earlier keep theirs.
            pub fn shred<T: crate::CantusEntity>(
                &mut self,
                id: crate::RecordId,
            ) -> Result<crate::CommitReceipt, crate::Error> {
                self.data()?.shred::<T>(id)
            }

            /// Index a logical field for active equality filters. The index is local.
            pub fn index_field<T: crate::CantusEntity>(
                &mut self,
                field: &str,
            ) -> Result<(), crate::Error> {
                self.data()?.index_field::<T>(field)
            }

            /// Read a field from an active record in this workspace.
            pub fn field(
                &self,
                id: crate::RecordId,
                field: &str,
            ) -> Result<Option<crate::FieldValue>, crate::Error> {
                self.data()?.field(id, field)
            }

            /// Commit one scalar change through Cadence with explicit conflict semantics.
            pub fn set_field(
                &mut self,
                id: crate::RecordId,
                collection: &str,
                field: &str,
                value: crate::FieldValue,
                policy: crate::ConflictPolicy,
            ) -> Result<(), crate::Error> {
                self.data()?.set_field(id, collection, field, value, policy)
            }

            /// Write a new encrypted record archive without replacing any file.
            #[cfg(feature = "sqlite")]
            pub fn backup(
                &self,
                destination: &std::path::Path,
                protection: crate::Protection,
            ) -> Result<u64, crate::Error> {
                self.archives()?.backup(destination, protection)
            }

            /// Merge an archive from the same organisation and tenant into this unlocked workspace.
            /// Records are sealed again under the current key, so they can move between a vault, a
            /// local account and an Echo account. Newer edits and permanent deletions win. Imported
            /// changes reach other devices on the next sync, if any. Importing the same archive
            /// again changes nothing.
            #[cfg(feature = "sqlite")]
            pub fn import_backup(
                &mut self,
                archive: &std::path::Path,
                protection: crate::Protection,
            ) -> Result<u64, crate::Error> {
                self.archives()?.import(archive, protection)
            }
        }
    };
}
pub(crate) use record_api;
