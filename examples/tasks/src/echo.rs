//! Echo accounts: create, sign in, sync, recover and settle an unknown outcome.
use crate::{
    cli::{self, Failure},
    commands::{self, Command},
};
use cantus::{
    Approval, Config, Credentials, EchoKitFile, EchoRecoveryKit, EchoTarget, Error, PasskeyPrompt,
    RecoveryPurpose, RecoveryStatus, Replica, Session,
};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Losing the device must not lose the file too, so it can't go inside the workspace.
pub(crate) fn outside(workspace: &Path, out: &Path) -> Result<(), Failure> {
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let real = |p: &Path| p.canonicalize().map_err(|_| Failure::KitDestination);
    if real(parent)?.starts_with(real(workspace)?) {
        return Err(Failure::KitDestination);
    }
    Ok(())
}

pub(crate) fn reserve(workspace: &Path, out: &Path) -> Result<EchoKitFile, Failure> {
    outside(workspace, out)?;
    EchoKitFile::reserve(out).map_err(|_| Failure::KitDestination)
}

fn sign_in<'a>(
    replica: &'a mut Replica,
    target: EchoTarget,
    approval: Approval<'_>,
) -> Result<Session<'a>, Failure> {
    let session = match approval {
        Approval::Password(login) => replica.login_remote(target, login)?,
        Approval::Passkey(prompt) => replica.login_remote_with_passkey(target, prompt)?,
    };
    notice(&session)?;
    Ok(session)
}

pub(crate) fn connect(
    config: Config,
    target: EchoTarget,
    approval: Approval<'_>,
) -> Result<(), Failure> {
    let mut replica = config.replica()?;
    sign_in(&mut replica, target, approval)?.lock();
    println!("Connected.");
    Ok(())
}

pub(crate) fn passkeys(
    config: Config,
    target: EchoTarget,
    approval: Approval<'_>,
) -> Result<(), Failure> {
    let mut replica = config.replica()?;
    let mut session = sign_in(&mut replica, target, approval)?;
    Ok(commands::execute(&mut session, Command::Passkeys)?)
}

pub(crate) fn add_passkey(
    config: Config,
    target: EchoTarget,
    approval: Approval<'_>,
    label: &str,
    prompt: &dyn PasskeyPrompt,
) -> Result<(), Failure> {
    eprintln!("Create one passkey, then approve two checks on the same device.");
    if let Err(error) = config
        .replica()?
        .add_passkey(target, approval, label, prompt)
    {
        eprintln!("If your provider created a new credential, check passkeys before removing it.");
        return Err(error.into());
    }
    println!("Passkey verified and saved. Sign in with it once online to use it offline.");
    Ok(())
}

pub(crate) fn remove_passkey(
    config: Config,
    target: EchoTarget,
    approval: Approval<'_>,
    label: &str,
) -> Result<(), Failure> {
    config.replica()?.remove_passkey(target, approval, label)?;
    println!("Passkey removed and all online sessions ended. Delete it at its provider too.");
    println!("Another device that used it can still work offline until its access expires.");
    Ok(())
}

pub(crate) fn sync(
    config: Config,
    target: EchoTarget,
    approval: Approval<'_>,
) -> Result<(), Failure> {
    if !config.is_replica()? {
        return Err(Error::UnsupportedOperation.into());
    }
    let mut replica = config.replica()?;
    let mut session = sign_in(&mut replica, target, approval)?;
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
    Ok(())
}

/// The path comes from standard input, so it stays out of shell history and process lists.
fn saved_file() -> Result<EchoRecoveryKit, Failure> {
    EchoRecoveryKit::read_private(cli::secret()?).map_err(|_| Failure::KitUnreadable)
}

pub(crate) fn enroll(
    config: Config,
    target: EchoTarget,
    login: Credentials,
    mut out: EchoKitFile,
) -> Result<(), Failure> {
    let invite = cli::hex(&cli::secret()?)?;
    let mut replica = config.replica()?;
    replica
        .enroll(target, login, invite, &mut out)?
        .session
        .lock();
    println!("Account created and connected. Keep the recovery file safe and private.");
    Ok(())
}

pub(crate) fn recover(
    config: Config,
    target: EchoTarget,
    login: Credentials,
    mut out: EchoKitFile,
) -> Result<(), Failure> {
    let current = saved_file()?;
    config
        .replica()?
        .recover_with_kit(target, &current, login, &mut out)?;
    println!("Password changed. Only the new recovery file works now. Run connect to sign in.");
    Ok(())
}

pub(crate) fn reconcile(config: Config, target: EchoTarget) -> Result<(), Failure> {
    let candidate = saved_file()?;
    let status = config.replica()?.reconcile_recovery(target, &candidate)?;
    println!(
        "{}",
        match status {
            RecoveryStatus::Committed { active: true, .. } =>
                "Completed. Keep this file and run connect to sign in.",
            RecoveryStatus::Committed { active: false, .. } =>
                "Completed, but a later recovery replaced this file.",
            _ =>
                "Not completed, or replaced over 30 days ago. It can't complete later. Use the file from before, or start again.",
        }
    );
    Ok(())
}

/// Tell the owner about a recent recovery. It may not have been theirs.
fn notice(session: &Session<'_>) -> Result<(), Failure> {
    let events = session.security_events()?;
    let last = events
        .iter()
        .rfind(|e| e.purpose == RecoveryPurpose::Recover);
    if let Some(event) = last {
        let age = SystemTime::now()
            .duration_since(UNIX_EPOCH + Duration::from_millis(event.at_ms))
            .unwrap_or_default();
        let days = age.as_secs() / (24 * 60 * 60);
        if days < 30 {
            println!("Notice: the password was reset with a recovery file {days} days ago.");
        }
    }
    Ok(())
}
