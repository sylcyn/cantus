//! A single-user task list built entirely on the Cantus facade.
mod cli;
mod commands;
mod task;
mod watch;

use cantus::Cantus;
use cli::{Failure, Request};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => error.report(),
    }
}

fn run() -> Result<(), Failure> {
    let (directory, request) = cli::request()?;
    let workspace =
        || Cantus::local("org.example.tasks").local_sqlite(directory.join("tasks.sqlite"));

    match request {
        Request::Help => println!("{}", cli::HELP),
        Request::Init => {
            workspace()?.create(cli::credentials()?)?;
            println!("Workspace created.");
        }
        Request::Run(command) => {
            let mut app = workspace()?.open()?;
            app.register_schema(task::Task::schema()?)?;
            let mut session = app.login(cli::credentials()?)?;
            commands::execute(&mut session, command)?;
            session.lock();
        }
    }
    Ok(())
}
