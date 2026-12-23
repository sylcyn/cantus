//! Vaults under the real Windows sign-in, and a refusal everywhere else.
#![cfg(feature = "windows-protection")]
use cantus::{
    Cantus, Error, RecordId, VaultConfig, VaultKitFile, VaultRecovery, WindowsKeyProtector,
    cantus_entity, new_record_id,
};
use std::path::Path;

struct Note {
    id: RecordId,
    title: String,
}
cantus_entity! { Note, collection = "notes", id = id { title: String } }

fn config(dir: &Path) -> VaultConfig {
    Cantus::vault("org.example.windows")
        .sqlite(dir.join("vault.sqlite"))
        .device_protected(WindowsKeyProtector::current_user())
}

#[test]
#[cfg(not(windows))]
fn other_systems_refuse_before_writing() -> Result<(), Error> {
    let dir = std::env::temp_dir().join(format!("cantus-refuse-{}", new_record_id()?));
    std::fs::create_dir(&dir)?;
    let kit = VaultKitFile::create(dir.join("kit"))?;
    for recovery in [VaultRecovery::WithKit(kit), VaultRecovery::DeviceOnly] {
        assert!(matches!(
            config(&dir).create(recovery),
            Err(Error::UnsupportedFeature)
        ));
    }
    assert_eq!(std::fs::read_dir(&dir)?.count(), 0);
    let _unused = |id, title| Note { id, title };
    std::fs::remove_dir(dir)?;
    Ok(())
}

#[test]
#[cfg(windows)]
fn another_process_of_the_same_user_opens_the_vault() -> Result<(), Error> {
    let dir = std::env::temp_dir().join(format!("cantus-windows-{}", new_record_id()?));
    std::fs::create_dir(&dir)?;
    let kit = VaultKitFile::create(dir.join("kit"))?;
    let mut vault = config(&dir).create(VaultRecovery::WithKit(kit))?;
    let id = new_record_id()?;
    vault.save(&Note {
        id,
        title: "sealed by Windows".into(),
    })?;
    vault.lock();
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "opened_in_another_process", "--ignored"])
        .env("CANTUS_VAULT_DIR", &dir)
        .env("CANTUS_VAULT_NOTE", id.to_string())
        .stdin(std::process::Stdio::null())
        .status()?;
    assert!(child.success());

    let db = rusqlite::Connection::open(dir.join("vault.sqlite"))?;
    db.execute(
        "UPDATE cantus_vault SET blob=substr(blob,1,length(blob)-1)",
        [],
    )?;
    drop(db);
    assert!(matches!(
        config(&dir).open(),
        Err(Error::ProtectorUnavailable)
    ));
    let kit = cantus::VaultKit::parse(std::fs::read_to_string(dir.join("kit"))?)?;
    let vault = config(&dir).recover(&kit, VaultKitFile::create(dir.join("next"))?)?;
    assert!(vault.find::<Note>(id)?.is_some());
    vault.lock();
    std::fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
#[cfg(windows)]
#[ignore = "run by another_process_of_the_same_user_opens_the_vault"]
fn opened_in_another_process() -> Result<(), Error> {
    let (Ok(dir), Ok(id)) = (
        std::env::var("CANTUS_VAULT_DIR"),
        std::env::var("CANTUS_VAULT_NOTE"),
    ) else {
        return Ok(());
    };
    let id = RecordId::from_hex(&id).map_err(|_| Error::NotFound)?;
    let vault = config(dir.as_ref()).open()?;
    let note = vault.find::<Note>(id)?.ok_or(Error::NotFound)?;
    assert_eq!(note.title, "sealed by Windows");
    Ok(())
}
