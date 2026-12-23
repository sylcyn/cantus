//! A personal task list built entirely on the Cantus facade.
mod cli;
mod commands;
mod echo;
mod passkeys;
mod task;
mod watch;
mod workspace;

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
    let (directory, user, request) = cli::request()?;
    if matches!(request, Request::Help) {
        println!("{}", cli::HELP);
        return Ok(());
    }
    let config = Cantus::local("org.example.tasks").local_sqlite(directory.join("tasks.sqlite"))?;
    workspace::execute(
        config.passkey_domain("cantus-tasks.test")?,
        &directory,
        &user,
        request,
    )
}
