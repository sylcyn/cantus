use crate::{
    cli::{self, Failure, Request},
    commands::{self, Command},
    task::Task,
};
use cantus::{Cantus, Config, Error, Protection, RecoveryKitFile, Session};

pub(crate) fn execute(config: Config, user: &str, request: Request) -> Result<(), Failure> {
    if let Request::WithPasskey(label, command) = request {
        return crate::passkeys::run(&config, &label, command);
    }
    let login = cli::credentials(user)?;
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
            println!("Password changed. The previous kit no longer works.");
        }
        Request::Recover(path, out) => {
            let file = RecoveryKitFile::create(&out).map_err(|_| Failure::KitDestination)?;
            let (count, kit) =
                Cantus::restore_into_empty(config, &path, Protection::new(cli::secret()?)?, login)?;
            file.save(&kit).map_err(|_| Failure::KitWrite)?;
            println!("Restored {count} records.");
        }
        Request::Connect(target, register) => {
            let mut replica = config.replica()?;
            let session = if register {
                replica.enroll(target, login, cli::hex(&cli::secret()?)?)?
            } else {
                replica.login_remote(target, login)?
            };
            session.lock();
            println!("Connected.");
        }
        Request::Sync(target) => {
            if !config.is_replica()? {
                return Err(Error::UnsupportedOperation.into());
            }
            let mut replica = config.replica()?;
            let mut session = replica.login_remote(target, login)?;
            let summary = session.sync()?;
            println!(
                "pushed={} applied={} skipped={} rejected={} quarantined={} retry_failures={} more_pending={}",
                summary.pushed_ops,
                summary.applied_remote_ops,
                summary.skipped_push_ops,
                summary.rejected_ops,
                summary.quarantined_ops,
                summary.failed_quarantine_retries,
                summary.more_pending
            );
        }
        other => {
            if config.is_replica()? {
                let mut replica = config.replica()?;
                replica.register_schema(Task::schema()?)?;
                local(replica.login_offline(login)?, other)?;
            } else {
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
