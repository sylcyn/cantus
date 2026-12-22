use crate::{
    cli::{self, Failure, Request},
    commands,
    task::Task,
};
use cantus::{Cantus, Config, Credentials, Error, Protection, Session};

pub(crate) fn execute(config: Config, login: Credentials, request: Request) -> Result<(), Failure> {
    match request {
        Request::Help => return Err(Failure::Usage),
        Request::Init => {
            config.create(login)?;
            println!("Workspace created.");
        }
        Request::Recover(path) => {
            let count =
                Cantus::restore_into_empty(config, &path, Protection::new(cli::secret()?)?, login)?;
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
                local(app.login(login)?, other)?;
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
