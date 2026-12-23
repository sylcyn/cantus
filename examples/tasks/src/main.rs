//! A personal task list built entirely on the Cantus facade.
mod cli;
mod commands;
mod echo;
mod passkeys;
mod task;
mod vault;
mod watch;
mod workspace;

use cantus::{Approval, Cantus};
use cli::{Failure, Invocation, Request};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => error.report(),
    }
}

fn run() -> Result<(), Failure> {
    let call = cli::invocation()?;
    if matches!(call.request, Request::Help) {
        println!("{}", cli::HELP);
        return Ok(());
    }
    // A vault has no account, so nothing below this line applies to it.
    if let Request::Vault(action) = call.request {
        return vault::run(&call.directory, action);
    }
    let config =
        Cantus::local("org.example.tasks").local_sqlite(call.directory.join("tasks.sqlite"))?;
    let config = config.passkey_domain("cantus-tasks.test")?;
    let Invocation {
        directory,
        user,
        echo_passkey,
        request,
    } = call;
    match request {
        Request::WithPasskey(_, _) if echo_passkey => Err(Failure::Usage),
        Request::WithPasskey(label, command) => passkeys::run(&config, &label, command),
        Request::ReconcileEcho(target) => echo::reconcile(config, target),
        request => {
            let approval = if echo_passkey {
                Approval::Passkey(passkeys::platform()?)
            } else {
                Approval::Password(cli::credentials(&user)?)
            };
            workspace::execute(config, &directory, approval, request)
        }
    }
}
