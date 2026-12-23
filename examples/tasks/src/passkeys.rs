use crate::{cli::Failure, commands::Command};
use cantus::{Config, Credentials, Error, PasskeyPrompt};

#[cfg(test)]
mod tests;

#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn platform() -> Result<&'static dyn PasskeyPrompt, Failure> {
    Ok(&cantus::WindowsPasskeys)
}

#[cfg(not(windows))]
pub(crate) fn platform() -> Result<&'static dyn PasskeyPrompt, Failure> {
    Err(Error::UnsupportedFeature.into())
}

pub(crate) fn add(config: &Config, login: Credentials, label: &str) -> Result<(), Failure> {
    let mut app = config.open()?;
    let prompt = platform()?;
    eprintln!("Create one passkey, then approve two checks on the same device.");
    if let Err(err) = app.add_passkey(login, label, prompt) {
        eprintln!(
            "If your provider created a new credential, remove only that unused entry before retrying."
        );
        return Err(err.into());
    }
    println!("Passkey verified and saved.");
    Ok(())
}

pub(crate) fn run(config: &Config, label: &str, command: Command) -> Result<(), Failure> {
    run_with(config, label, command, platform()?).map_err(Into::into)
}

fn run_with(
    config: &Config,
    label: &str,
    command: Command,
    prompt: &dyn PasskeyPrompt,
) -> Result<(), Error> {
    if config.is_replica()? {
        return Err(Error::UnsupportedOperation);
    }
    let mut app = config.open()?;
    app.register_schema(crate::task::Task::schema()?)?;
    let mut session = app.login_with_passkey(label, prompt)?;
    crate::commands::execute(&mut session, command)
}
