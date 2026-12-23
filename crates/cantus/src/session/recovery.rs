//! Personal record archives. Never transfer identity, broker access or relay credentials.
use super::{Records, Session};
use crate::{Cantus, Config, Credentials, Error, RecoveryKit, config::Adapter, sqlite::Staging};
use cantus_cadence::{
    ArchiveExportOptions, ArchiveHeader, ArchiveKey, ArchiveKeyMode, CadenceStore, ImportMode,
    OctaveArchive,
};
use cantus_fermata::Argon2Params;
use cantus_tonic::SecretBytes;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

/// Maximum encrypted archive accepted or published by the facade (64 MiB).
/// Export still assembles a complete archive in memory before checking its size.
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

fn read_bounded(mut reader: impl Read, limit: u64) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    reader.by_ref().take(limit).read_to_end(&mut bytes)?;
    if reader.read(&mut [0])? != 0 {
        return Err(Error::ArchiveTooLarge);
    }
    Ok(bytes)
}

/// Dedicated archive passphrase, independent of any account password.
pub struct Protection(SecretBytes);
impl std::fmt::Debug for Protection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Protection([REDACTED])")
    }
}
impl Protection {
    /// Use a long independent passphrase.
    pub fn new(password: String) -> Result<Self, Error> {
        let bytes = SecretBytes::from_vec(password.into_bytes());
        if bytes.as_slice().len() < 12 {
            return Err(Error::Recovery);
        }
        Ok(Self(bytes))
    }
    fn key(&self) -> ArchiveKey<'_> {
        ArchiveKey::Passphrase {
            passphrase: self.0.as_slice(),
            params: Argon2Params::INTERACTIVE,
        }
    }
}

impl Session<'_> {
    /// Write a new encrypted record archive without replacing any file.
    pub fn backup(&self, destination: &Path, protection: Protection) -> Result<u64, Error> {
        let now = self.now()?;
        #[cfg(feature = "ipc")]
        if self.broker.is_some() {
            return Err(Error::UnsupportedOperation);
        }
        let (bytes, header) = read_engine!(
            self,
            e,
            e.export_octave_archive(
                &self.grant.key,
                ArchiveExportOptions::full_replicable(),
                &protection.key(),
                now
            )?
        );
        if bytes.len() as u64 > MAX_ARCHIVE_BYTES {
            return Err(Error::ArchiveTooLarge);
        }
        let temp =
            Staging(destination.with_file_name(format!(".backup-{}", crate::new_record_id()?)));
        {
            let mut file = fs::File::create_new(&temp.0)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::hard_link(&temp.0, destination)?;
        drop(protection);
        Ok(header.record_count)
    }

    /// Merge an archive from the same organisation and tenant into this signed-in workspace.
    /// Records are sealed again under the current key, so a local or restored workspace can
    /// move to an Echo account. Newer edits and permanent deletions win. Imported changes
    /// reach other devices on the next sync. Importing the same archive again changes nothing.
    pub fn import_backup(&mut self, archive: &Path, protection: Protection) -> Result<u64, Error> {
        let now = self.now()?;
        #[cfg(feature = "ipc")]
        if self.broker.is_some() {
            return Err(Error::UnsupportedOperation);
        }
        let Records::Sqlite(engine) = &self.records else {
            return Err(Error::UnsupportedOperation);
        };
        let (bytes, _) = open(self.config, archive)?;
        let summary = engine
            .borrow_mut()
            .import_octave_archive_at(
                &bytes,
                &protection.key(),
                &self.grant.key,
                ImportMode::Merge,
                now,
            )
            .map_err(|e| match e {
                // Another process wrote meanwhile. The archive is fine and nothing was stored.
                cantus_cadence::CadenceError::StaleRevision => Error::StaleRevision,
                _ => Error::Recovery,
            })?;
        drop(protection);
        Ok(summary.imported_records as u64)
    }

    fn verify_records(&self, count: u64) -> Result<(), Error> {
        // Archive counts include shred tombstones. Even an unfiltered application
        // query hides those, so verify the same snapshots used by the exporter.
        read_engine!(self, engine, {
            let rows = engine
                .store()
                .list_all_record_snapshots(engine.opus_id(), engine.octave_id())?;
            if rows.len() as u64 != count {
                return Err(Error::Recovery);
            }
            for row in &rows {
                engine.open_snapshot_row(row, &self.grant.key)?;
            }
        });
        Ok(())
    }
}

/// Read an archive and reject a foreign scope or unexpected protection before any key work.
fn open(config: &Config, archive: &Path) -> Result<(Vec<u8>, ArchiveHeader), Error> {
    let file = fs::File::open(archive)?;
    if file.metadata()?.len() > MAX_ARCHIVE_BYTES {
        return Err(Error::ArchiveTooLarge);
    }
    let bytes = read_bounded(file, MAX_ARCHIVE_BYTES)?;
    let header = OctaveArchive::verify_integrity(&bytes).map_err(|_| Error::Recovery)?;
    if !matches!(
        header.key_mode,
        ArchiveKeyMode::PassphraseArgon2 {
            params: Argon2Params::INTERACTIVE,
            ..
        }
    ) || header.opus_id != config.opus
        || header.octave_id != config.octave
    {
        return Err(Error::Recovery);
    }
    Ok((bytes, header))
}

fn empty(dir: &Path) -> Result<(), Error> {
    if fs::read_dir(dir)?.next().transpose()?.is_some() {
        return Err(Error::AlreadyProvisioned);
    }
    Ok(())
}
impl Cantus {
    /// Restore into an existing empty directory with a fresh device and new local login.
    /// Publish the closed database only after reopening and decrypting its records.
    /// This creates a new account, so it returns that account's kit with the record count.
    pub fn restore_into_empty(
        mut config: Config,
        archive: &Path,
        protection: Protection,
        login: Credentials,
    ) -> Result<(u64, RecoveryKit), Error> {
        let Adapter::Sqlite(path) = &config.adapter else {
            return Err(Error::UnsupportedOperation);
        };
        let target = path.clone();
        let dir = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(Error::InvalidScope)?;
        empty(dir)?;
        let (bytes, header) = open(&config, archive)?;
        let temp = Staging(dir.join(format!(".restore-{}", crate::new_record_id()?)));
        config = config.local_sqlite(&temp.0)?;
        let copy = || Credentials {
            user: login.user.clone(),
            password: SecretBytes::from_vec(login.password.as_slice().to_vec()),
        };
        let kit = {
            let (mut app, kit) = config.create(copy())?;
            let session = app.login(copy())?;
            let Records::Sqlite(engine) = &session.records else {
                return Err(Error::UnsupportedOperation);
            };
            let summary = engine
                .borrow_mut()
                .import_octave_archive_at(
                    &bytes,
                    &protection.key(),
                    &session.grant.key,
                    ImportMode::RequireEmpty,
                    session.now()?,
                )
                .map_err(|_| Error::Recovery)?;
            if summary.imported_records as u64 != header.record_count
                || summary.imported_ops as u64 != header.op_count
                || summary.imported_blobs as u64 != header.blob_count
            {
                return Err(Error::Recovery);
            }
            kit
        };
        {
            let mut app = config.open()?;
            app.login(login)?.verify_records(header.record_count)?;
        }
        for entry in fs::read_dir(dir)? {
            if entry?.path() != temp.0 {
                return Err(Error::AlreadyProvisioned);
            }
        }
        fs::hard_link(&temp.0, target)?;
        drop(protection);
        Ok((header.record_count, kit))
    }
}

#[test]
fn archive_reader_checks_the_boundary_even_without_metadata() -> Result<(), Error> {
    assert_eq!(read_bounded(&b"abcd"[..], 4)?, b"abcd");
    assert!(matches!(
        read_bounded(&b"abcde"[..], 4),
        Err(Error::ArchiveTooLarge)
    ));
    Ok(())
}
