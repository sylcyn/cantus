use crate::task::Task;
use cantus::{Error, Metric, RecordId, Session, Status, SyncAttempt};

pub(crate) enum Command {
    Passkeys,
    Watch,
    Status,
    Add(Task),
    List(View),
    Describe(RecordId, String),
    Complete(RecordId),
    Trash(RecordId),
    Restore(RecordId),
    Delete(RecordId),
}

#[derive(Clone, Copy)]
pub(crate) enum View {
    Open,
    All,
    Trash,
}

pub(crate) fn execute(session: &mut Session<'_>, command: Command) -> Result<(), Error> {
    match command {
        Command::Passkeys => {
            for method in session.sign_in_methods()? {
                match method {
                    cantus::SignInMethod::Password => println!("Password"),
                    cantus::SignInMethod::Passkey(label) => println!("Passkey: {label}"),
                }
            }
        }
        Command::Watch => crate::watch::run(session)?,
        Command::Status => render_status(session.status()?),
        Command::Add(task) => {
            session.save(&task)?;
            println!("{}", task.id);
        }
        Command::List(view) => list(session, view)?,
        Command::Describe(id, text) => {
            let mut task = session.find::<Task>(id)?.ok_or(Error::NotFound)?;
            task.description = text;
            session.save(&task)?;
        }
        Command::Complete(id) => {
            let mut task = session.find::<Task>(id)?.ok_or(Error::NotFound)?;
            task.done = true;
            session.save(&task)?;
        }
        Command::Trash(id) => {
            session.soft_delete::<Task>(id)?;
        }
        Command::Restore(id) => {
            session.restore::<Task>(id)?;
        }
        Command::Delete(id) => {
            session.shred::<Task>(id)?;
        }
    }
    Ok(())
}

fn list(session: &Session<'_>, view: View) -> Result<(), Error> {
    let query = session.query::<Task>().order_by_desc("priority");
    let tasks = match view {
        View::Open => query.where_eq("done", false),
        View::All => query,
        View::Trash => query.only_trashed(),
    }
    .to_vec()?;
    render(&tasks);
    Ok(())
}

pub(crate) fn render(tasks: &[Task]) {
    if tasks.is_empty() {
        println!("No tasks.");
    }
    for task in tasks {
        let status = if task.done { "done" } else { "open" };
        println!(
            "{}\t{}\t{status}\t{}\t{}\t{}",
            task.id,
            task.priority,
            task.due.as_deref().unwrap_or("-"),
            task.title,
            task.description
        );
    }
}

fn render_status(status: Status) {
    fn count(metric: Metric<usize>) -> String {
        match metric {
            Metric::Disabled => "Disabled".into(),
            Metric::Unavailable => "Unavailable".into(),
            Metric::Value(n) => n.to_string(),
        }
    }
    let sync = match status.last_sync {
        Metric::Disabled => "Disabled".into(),
        Metric::Unavailable => "Unavailable".into(),
        Metric::Value(SyncAttempt::Failed) => "Failed".into(),
        Metric::Value(SyncAttempt::Completed(summary)) => format!(
            "{} pushed, {} applied, more pending {}",
            summary.pushed_ops, summary.applied_remote_ops, summary.more_pending
        ),
    };
    println!("Visible conflicts: {}", status.visible_conflicts);
    println!("Audit backlog: {}", count(status.audit_backlog));
    println!("Last sync: {sync}");
    println!("Quarantine: {}", count(status.quarantine));
    println!("Pending purges: {}", count(status.pending_purges));
    println!("Pending local: {}", count(status.pending_local));
}
