use crate::{
    cli::{self, Failure, Request},
    commands::{self, Command},
    task::Task,
};
use cantus::{Cantus, Config, Credentials, Error, Protection, RecoveryKit, Session};

pub(crate) fn execute(config: Config, login: Credentials, request: Request) -> Result<(), Failure> {
    match request {
        Request::Help => return Err(Failure::Usage),
        Request::Init => {
            let (_, kit) = config.create(login)?;
            println!("Workspace created.");
            show(&kit);
        }
        Request::ConfirmKit => {
            let mut app = config.open()?;
            app.login(login)?.lock();
            app.confirm_recovery_kit(&cli::kit()?)?;
            println!("Recovery kit confirmed.");
        }
        Request::ReplaceKit => {
            let kit = config.open()?.replace_recovery_kit(login)?;
            println!("The previous kit no longer works.");
            show(&kit);
        }
        Request::ResetPassword => {
            let kit = config.open()?.recover(&cli::kit()?, login)?;
            println!("Password changed. The previous kit no longer works.");
            show(&kit);
        }
        Request::Recover(path) => {
            let (count, kit) =
                Cantus::restore_into_empty(config, &path, Protection::new(cli::secret()?)?, login)?;
            println!("Restored {count} records.");
            show(&kit);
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

/// The only time the kit is shown. Tasks keeps no copy.
fn show(kit: &RecoveryKit) {
    println!("Save this recovery kit away from this computer, then run confirm-kit:");
    println!("{}", kit.to_printable());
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
