//! Tasks with no account. The user's Windows sign-in opens the vault, so nothing asks for a password.
use crate::{
    cli::{self, Failure},
    commands::{self, Command},
    echo::outside,
    task::Task,
};
use cantus::{
    Cantus, Protection, Vault, VaultConfig, VaultKit, VaultKitFile, VaultRecovery,
    WindowsKeyProtector,
};
use std::path::{Path, PathBuf};

/// No kit path means `--device-only`.
pub(crate) enum Action {
    Init(Option<PathBuf>),
    ReplaceKit(PathBuf),
    Recover(PathBuf),
    CheckKit,
    Backup(PathBuf),
    Import(PathBuf),
    Restore(PathBuf, Option<PathBuf>),
    Run(Command),
}

pub(crate) fn run(directory: &Path, action: Action) -> Result<(), Failure> {
    let config = Cantus::vault("org.example.tasks")
        .sqlite(directory.join("tasks.sqlite"))
        .device_protected(WindowsKeyProtector::current_user());
    let output = |path: &Path| {
        outside(directory, path)?;
        VaultKitFile::create(path).map_err(|_| Failure::KitDestination)
    };
    let recovery = |path: Option<PathBuf>| {
        path.map_or(Ok(VaultRecovery::DeviceOnly), |path| {
            output(&path).map(VaultRecovery::WithKit)
        })
    };
    match action {
        Action::Init(kit) => {
            created(&config.create(recovery(kit)?)?);
        }
        Action::Restore(archive, kit) => {
            let recovery = recovery(kit)?;
            let vault = config.restore_into_empty(&archive, passphrase()?, recovery)?;
            created(&vault);
        }
        Action::ReplaceKit(path) => {
            open(&config)?.replace_kit(output(&path)?)?;
            println!("The previous kit no longer works.");
        }
        Action::Recover(path) => {
            let output = output(&path)?;
            config.recover(&kit()?, output)?.lock();
            println!("Vault recovered. The previous kit no longer works.");
        }
        Action::CheckKit => {
            config.verify_kit(&kit()?)?;
            println!("This kit opens the vault.");
        }
        Action::Backup(path) => {
            let count = open(&config)?.backup(&path, passphrase()?)?;
            println!("Backed up {count} records.");
        }
        Action::Import(path) => {
            let count = open(&config)?.import_backup(&path, passphrase()?)?;
            println!("Imported {count} records.");
        }
        Action::Run(command) => {
            let status = matches!(command, Command::Status);
            let mut vault = open(&config)?;
            commands::execute(&mut vault, command)?;
            if status {
                let kit = if vault.has_kit() { "Saved" } else { "None" };
                println!("Vault kit: {kit}");
            }
            vault.lock();
        }
    }
    Ok(())
}

fn open(config: &VaultConfig) -> Result<Vault, Failure> {
    let mut vault = config.open()?;
    vault.register_schema(Task::schema()?)?;
    Ok(vault)
}

fn created(vault: &Vault) {
    println!("Vault created, protected by your Windows sign-in.");
    if !vault.has_kit() {
        println!("No kit. If Windows loses the key, only a backup can bring the tasks back.");
    }
}

fn kit() -> Result<VaultKit, Failure> {
    Ok(VaultKit::parse(cli::secret()?)?)
}

fn passphrase() -> Result<Protection, Failure> {
    Ok(Protection::new(cli::secret()?)?)
}
