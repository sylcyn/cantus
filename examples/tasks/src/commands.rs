use crate::task::Task;
use cantus::{Error, RecordId, Session};

pub(crate) enum Command {
    Add(Task),
    List(View),
    Complete(RecordId),
    Trash(RecordId),
    Restore(RecordId),
}

#[derive(Clone, Copy)]
pub(crate) enum View {
    Open,
    All,
    Trash,
}

pub(crate) fn execute(session: &mut Session<'_>, command: Command) -> Result<(), Error> {
    match command {
        Command::Add(task) => {
            session.save(&task)?;
            println!("{}", task.id);
        }
        Command::List(view) => list(session, view)?,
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
            task.name,
            task.description
        );
    }
    Ok(())
}
