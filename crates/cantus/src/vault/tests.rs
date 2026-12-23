//! Boundaries that no public call can stop at.
use super::*;

struct Plain;
impl KeyProtector for Plain {
    fn protect(&self, key: &SecretBytes) -> Result<Vec<u8>, Error> {
        Ok(key.as_slice().to_vec())
    }
    fn release(&self, blob: &[u8]) -> Result<SecretBytes, Error> {
        Ok(SecretBytes::from_vec(blob.to_vec()))
    }
}

fn read(path: &Path) -> Result<VaultKit, Error> {
    VaultKit::parse(std::fs::read_to_string(path)?)
}

#[test]
fn an_interrupted_replacement_keeps_one_working_kit() -> Result<(), Error> {
    let dir = std::env::temp_dir().join(format!("cantus-settle-{}", crate::new_record_id()?));
    std::fs::create_dir(&dir)?;
    let config = Cantus::vault("org.example.settle")
        .sqlite(dir.join("v.sqlite"))
        .device_protected(Plain);
    let (first, second) = (dir.join("first"), dir.join("second"));
    config
        .create(VaultRecovery::WithKit(VaultKitFile::create(&first)?))?
        .lock();
    let (old_kit, db) = (read(&first)?, config.connect()?);
    let old = config.row(&db)?;
    let next = config.seal(
        &old.unlock(&old_kit.key()?)?,
        old.scope.clone(),
        old.generation + 1,
        Some(VaultKitFile::create(&second)?),
    )?;
    let failed = || Err(rusqlite::Error::InvalidQuery);

    // Stopped after the kit was saved but before the vault changed.
    assert!(config.settle(failed(), &old, &next).is_err());
    config.verify_kit(&old_kit)?;
    let new_kit = read(&second)?;
    assert!(matches!(
        config.verify_kit(&new_kit),
        Err(Error::AuthenticationFailed)
    ));

    // Stored, but the answer was lost.
    db.execute(
        "UPDATE cantus_vault SET generation=?1,salt=?2,blob=?3,sealed=?4",
        params![
            next.generation.cast_signed(),
            next.salt,
            next.blob,
            next.sealed
        ],
    )?;
    config.settle(failed(), &old, &next)?;
    config.verify_kit(&new_kit)?;
    config.open()?.lock();

    // An open handle never changes another vault moved to its path.
    let output = VaultKitFile::create(dir.join("third"))?;
    assert!(matches!(
        config.reprotect(None, Some("another vault"), output),
        Err(Error::ScopeMismatch)
    ));

    // Another writer got there, or the file cannot be read.
    db.execute("UPDATE cantus_vault SET generation=9", [])?;
    assert!(matches!(
        config.settle(failed(), &old, &next),
        Err(Error::StaleRevision)
    ));
    drop(db);
    std::fs::remove_file(dir.join("v.sqlite"))?;
    assert!(matches!(
        config.settle(failed(), &old, &next),
        Err(Error::OutcomeUnknown)
    ));
    std::fs::remove_dir_all(dir)?;
    Ok(())
}
