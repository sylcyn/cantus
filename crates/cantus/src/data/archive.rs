//! Record archives. Never transfer identity, broker access, protection or relay credentials.
use super::{DataAccess, Records};
use crate::{Error, OctaveId, OpusId};
use cantus_cadence::{
    ArchiveExportOptions, ArchiveHeader, ArchiveKey, ArchiveKeyMode, CadenceStore, ImportMode,
    OctaveArchive,
};
use cantus_fermata::Argon2Params;
use cantus_tonic::SecretBytes;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// A private file that is removed unless it was published under its final name.
pub(crate) struct Staging(pub PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
impl Staging {
    /// A no-replace link also rejects a competing creator that won the race.
    pub fn publish(&self, path: &Path) -> Result<(), Error> {
        fs::hard_link(&self.0, path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::AlreadyProvisioned
            } else {
                e.into()
            }
        })
    }
}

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

impl DataAccess<'_> {
    pub fn backup(&self, destination: &Path, protection: Protection) -> Result<u64, Error> {
        let (bytes, header) = read_engine!(
            self,
            e,
            e.export_octave_archive(
                self.key,
                ArchiveExportOptions::full_replicable(),
                &protection.key(),
                self.now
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

    pub fn import(&self, archive: &Path, protection: Protection) -> Result<u64, Error> {
        #[cfg_attr(not(feature = "identity"), allow(irrefutable_let_patterns))]
        let Records::Sqlite(engine) = &self.records else {
            return Err(Error::UnsupportedOperation);
        };
        let scope = {
            let engine = engine.borrow();
            (engine.opus_id(), engine.octave_id())
        };
        let (bytes, _) = open(scope, archive)?;
        let summary = engine
            .borrow_mut()
            .import_octave_archive_at(
                &bytes,
                &protection.key(),
                self.key,
                ImportMode::Merge,
                self.now,
            )
            .map_err(|e| match e {
                // Another process wrote meanwhile. The archive is fine and nothing was stored.
                cantus_cadence::CadenceError::StaleRevision => Error::StaleRevision,
                _ => Error::Recovery,
            })?;
        drop(protection);
        Ok(summary.imported_records as u64)
    }

    /// Fill a new store and check every count against the archive.
    pub fn fill(
        &self,
        (bytes, header): &(Vec<u8>, ArchiveHeader),
        protection: &Protection,
    ) -> Result<(), Error> {
        let summary = write_engine!(
            self,
            engine,
            engine.import_octave_archive_at(
                bytes,
                &protection.key(),
                self.key,
                ImportMode::RequireEmpty,
                self.now,
            )
        )
        .map_err(|_| Error::Recovery)?;
        if summary.imported_records as u64 != header.record_count
            || summary.imported_ops as u64 != header.op_count
            || summary.imported_blobs as u64 != header.blob_count
        {
            return Err(Error::Recovery);
        }
        Ok(())
    }

    pub fn verify_records(&self, count: u64) -> Result<(), Error> {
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
                engine.open_snapshot_row(row, self.key)?;
            }
        });
        Ok(())
    }
}

/// Read an archive and reject a foreign scope or unexpected protection before any key work.
pub(crate) fn open(
    (opus, octave): (OpusId, OctaveId),
    archive: &Path,
) -> Result<(Vec<u8>, ArchiveHeader), Error> {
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
    ) || header.opus_id != opus
        || header.octave_id != octave
    {
        return Err(Error::Recovery);
    }
    Ok((bytes, header))
}

/// The folder of a store about to be restored. It must exist and be empty.
pub(crate) fn empty_folder(target: &Path) -> Result<&Path, Error> {
    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(Error::InvalidScope)?;
    if fs::read_dir(dir)?.next().transpose()?.is_some() {
        return Err(Error::AlreadyProvisioned);
    }
    Ok(dir)
}

/// Publish a restored store that is still alone in its folder.
pub(crate) fn publish_alone(temp: &Staging, dir: &Path, target: &Path) -> Result<(), Error> {
    for entry in fs::read_dir(dir)? {
        if entry?.path() != temp.0 {
            return Err(Error::AlreadyProvisioned);
        }
    }
    temp.publish(target)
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
