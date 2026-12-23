use crate::{cli, commands, task::Task};
use cantus::{Error, Session, WatchUpdate};
use std::{
    io::{self, BufRead, Write},
    sync::mpsc::{self, RecvTimeoutError},
    time::Duration,
};

#[derive(Default)]
struct Page {
    generation: u64,
    rows: Vec<Task>,
}

impl Page {
    fn apply(&mut self, change: WatchUpdate<Task>) -> bool {
        match change {
            WatchUpdate::Reset { generation, rows } => {
                self.rows = rows;
                self.generation = generation;
            }
            WatchUpdate::Delta {
                from,
                to,
                removed_ids,
                upserts,
                ordered_ids,
            } => {
                if from != self.generation {
                    return false;
                }
                self.rows.retain(|row| {
                    !removed_ids.contains(&row.id) && !upserts.iter().any(|new| new.id == row.id)
                });
                self.rows.extend(upserts);
                self.rows
                    .sort_by_key(|row| ordered_ids.iter().position(|id| *id == row.id));
                self.generation = to;
            }
        }
        println!("Open tasks (page {})", self.generation);
        commands::render(&self.rows);
        true
    }
}

pub(crate) fn run(session: &mut Session<'_>) -> Result<(), Error> {
    let plan = session
        .query::<Task>()
        .where_eq("done", false)
        .order_by_desc("priority")
        .take(20)
        .into_watch_plan()?;
    let (initial, mut watch) = session.subscribe(plan)?;
    let mut page = Page::default();
    page.apply(initial);
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    loop {
        io::stdout().flush()?;
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(line) => match line?.trim() {
                "quit" => break,
                "refresh" => {
                    page.apply(session.refresh(&mut watch)?);
                    continue;
                }
                line => match cli::watch_command(line) {
                    Ok(command) => commands::execute(session, command)?,
                    Err(_) => {
                        eprintln!(
                            "Expected add NAME, complete ID, trash ID, restore ID, delete ID, list, status, refresh or quit."
                        );
                    }
                },
            },
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if let Some(change) = session.poll(&mut watch)?
            && !page.apply(change)
        {
            page.apply(session.refresh(&mut watch)?);
        }
    }
    watch.close();
    Ok(())
}
