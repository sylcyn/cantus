use crate::{
    cli::{self, Failure, Request},
    commands::{self, Command},
    echo::reserve,
    task::Task,
};
use cantus::{Approval, Cantus, Config, Credentials, Error, Protection, RecoveryKitFile, Session};
use std::path::Path;

/// Commands that take either sign-in method. The rest need the password.
pub(crate) fn execute(
    config: Config,
    directory: &Path,
    approval: Approval<'_>,
    request: Request,
) -> Result<(), Failure> {
    match request {
        Request::Connect(target) => crate::echo::connect(config, target, approval),
        Request::Sync(target) => crate::echo::sync(config, target, approval),
        Request::EchoPasskeys(target) => crate::echo::passkeys(config, target, approval),
        Request::AddEchoPasskey(label, target) => crate::echo::add_passkey(
            config,
            target,
            approval,
            &label,
            crate::passkeys::platform()?,
        ),
        Request::RemoveEchoPasskey(label, target) => {
            crate::echo::remove_passkey(config, target, approval, &label)
        }
        other @ (Request::Run(_) | Request::Backup(_) | Request::Import(_))
            if config.is_replica()? =>
        {
            let mut replica = config.replica()?;
            replica.register_schema(Task::schema()?)?;
            local(
                match approval {
                    Approval::Password(login) => replica.login_offline(login)?,
                    Approval::Passkey(prompt) => replica.login_offline_with_passkey(prompt)?,
                },
                other,
            )
        }
        other => match approval {
            Approval::Password(login) => with_password(config, directory, login, other),
            Approval::Passkey(_) => Err(Error::UnsupportedOperation.into()),
        },
    }
}

fn with_password(
    config: Config,
    directory: &Path,
    login: Credentials,
    request: Request,
) -> Result<(), Failure> {
    match request {
        Request::AddPasskey(label) => crate::passkeys::add(&config, login, &label)?,
        Request::RemovePasskey(label) => {
            config.open()?.remove_passkey(login, &label)?;
            println!(
                "Local enrolment removed. Delete the matching provider credential separately."
            );
        }
        Request::Help => return Err(Failure::Usage),
        Request::Init(out) => {
            let file = RecoveryKitFile::create(&out).map_err(|_| Failure::KitDestination)?;
            let (_, kit) = config.create(login)?;
            file.save(&kit).map_err(|_| Failure::KitWrite)?;
            println!("Workspace created.");
        }
        Request::ConfirmKit => {
            let mut app = config.open()?;
            app.login(login)?.lock();
            app.confirm_recovery_kit(&cli::kit()?)?;
            println!("Recovery kit confirmed.");
        }
        Request::ReplaceKit(out) => {
            let file = RecoveryKitFile::create(&out).map_err(|_| Failure::KitDestination)?;
            let kit = config.open()?.replace_recovery_kit(login)?;
            file.save(&kit).map_err(|_| Failure::KitWrite)?;
            println!("The previous kit no longer works.");
        }
        Request::ResetPassword(out) => {
            let file = RecoveryKitFile::create(&out).map_err(|_| Failure::KitDestination)?;
            let kit = config.open()?.recover(&cli::kit()?, login)?;
            file.save(&kit).map_err(|_| Failure::KitWrite)?;
            println!("Password changed. The previous kit and all passkeys no longer work.");
        }
        Request::Recover(path, out) => {
            let file = RecoveryKitFile::create(&out).map_err(|_| Failure::KitDestination)?;
            let (count, kit) =
                Cantus::restore_into_empty(config, &path, Protection::new(cli::secret()?)?, login)?;
            file.save(&kit).map_err(|_| Failure::KitWrite)?;
            println!("Restored {count} records.");
        }
        Request::Enroll(target, out) => {
            crate::echo::enroll(config, target, login, reserve(directory, &out)?)?;
        }
        Request::RecoverEcho(target, out) => {
            crate::echo::recover(config, target, login, reserve(directory, &out)?)?;
        }
        other => {
            let mut app = config.open()?;
            app.register_schema(Task::schema()?)?;
            let status = matches!(other, Request::Run(Command::Status));
            local(app.login(login)?, other)?;
            if status {
                let confirmed = app.recovery_kit_confirmed()?;
                println!(
                    "Recovery kit: {}",
                    if confirmed {
                        "Confirmed"
                    } else {
                        "Not confirmed"
                    }
                );
            }
        }
    }
    Ok(())
}

fn local(mut session: Session<'_>, request: Request) -> Result<(), Failure> {
    match request {
        Request::Run(command) => commands::execute(&mut session, command)?,
        Request::Backup(path) => {
            let count = session.backup(&path, Protection::new(cli::secret()?)?)?;
            println!("Backed up {count} records.");
        }
        Request::Import(path) => {
            let count = session.import_backup(&path, Protection::new(cli::secret()?)?)?;
            println!("Imported {count} records.");
        }
        _ => return Err(Failure::Usage),
    }
    session.lock();
    Ok(())
}
