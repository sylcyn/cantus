use crate::task::Task;
use cantus::{
    CommitReceipt, Error, Metric, Query, RecordId, Session, SignInMethod, Status, SyncAttempt,
    Vault, Watch, WatchPlan, WatchUpdate,
};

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

/// What the commands need from an account session or a vault.
pub(crate) trait Store {
    fn sign_in_methods(&self) -> Result<Vec<SignInMethod>, Error>;
    fn status(&self) -> Result<Status, Error>;
    fn tasks(&self) -> Query<'_, '_, Task>;
    fn load(&self, id: RecordId) -> Result<Task, Error>;
    fn save(&mut self, task: &Task) -> Result<CommitReceipt, Error>;
    fn trash(&mut self, id: RecordId) -> Result<CommitReceipt, Error>;
    fn restore(&mut self, id: RecordId) -> Result<CommitReceipt, Error>;
    fn delete(&mut self, id: RecordId) -> Result<CommitReceipt, Error>;
    fn subscribe(
        &mut self,
        plan: WatchPlan<Task>,
    ) -> Result<(WatchUpdate<Task>, Watch<Task>), Error>;
    fn poll(&mut self, watch: &mut Watch<Task>) -> Result<Option<WatchUpdate<Task>>, Error>;
    fn refresh(&mut self, watch: &mut Watch<Task>) -> Result<WatchUpdate<Task>, Error>;
}
macro_rules! store {
    ($ty:ty, |$this:ident| $methods:expr) => {
        impl Store for $ty {
            fn sign_in_methods(&self) -> Result<Vec<SignInMethod>, Error> {
                let $this = self;
                $methods
            }
            fn status(&self) -> Result<Status, Error> {
                self.status()
            }
            fn tasks(&self) -> Query<'_, '_, Task> {
                self.query()
            }
            fn load(&self, id: RecordId) -> Result<Task, Error> {
                self.find(id)?.ok_or(Error::NotFound)
            }
            fn save(&mut self, task: &Task) -> Result<CommitReceipt, Error> {
                self.save(task)
            }
            fn trash(&mut self, id: RecordId) -> Result<CommitReceipt, Error> {
                self.soft_delete::<Task>(id)
            }
            fn restore(&mut self, id: RecordId) -> Result<CommitReceipt, Error> {
                self.restore::<Task>(id)
            }
            fn delete(&mut self, id: RecordId) -> Result<CommitReceipt, Error> {
                self.shred::<Task>(id)
            }
            fn subscribe(
                &mut self,
                plan: WatchPlan<Task>,
            ) -> Result<(WatchUpdate<Task>, Watch<Task>), Error> {
                self.subscribe(plan)
            }
            fn poll(
                &mut self,
                watch: &mut Watch<Task>,
            ) -> Result<Option<WatchUpdate<Task>>, Error> {
                self.poll(watch)
            }
            fn refresh(&mut self, watch: &mut Watch<Task>) -> Result<WatchUpdate<Task>, Error> {
                self.refresh(watch)
            }
        }
    };
}
store!(Session<'_>, |s| s.sign_in_methods());
store!(Vault, |_v| Err(Error::UnsupportedOperation));

pub(crate) fn execute(store: &mut impl Store, command: Command) -> Result<(), Error> {
    match command {
        Command::Passkeys => {
            for method in store.sign_in_methods()? {
                match method {
                    SignInMethod::Password => println!("Password"),
                    SignInMethod::Passkey(label) => println!("Passkey: {label}"),
                }
            }
        }
        Command::Watch => crate::watch::run(store)?,
        Command::Status => render_status(store.status()?),
        Command::Add(task) => {
            store.save(&task)?;
            println!("{}", task.id);
        }
        Command::List(view) => list(store, view)?,
        Command::Describe(id, text) => {
            let mut task = store.load(id)?;
            task.description = text;
            store.save(&task)?;
        }
        Command::Complete(id) => {
            let mut task = store.load(id)?;
            task.done = true;
            store.save(&task)?;
        }
        Command::Trash(id) => {
            store.trash(id)?;
        }
        Command::Restore(id) => {
            store.restore(id)?;
        }
        Command::Delete(id) => {
            store.delete(id)?;
        }
    }
    Ok(())
}

fn list(store: &impl Store, view: View) -> Result<(), Error> {
    let query = store.tasks().order_by_desc("priority");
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
