use crate::{
    commands::{Command, View},
    task::Task,
    vault::Action,
};
use cantus::{Credentials, EchoTarget, Error, RecordId, RecoveryKit, VerifyingKey, new_record_id};
use std::{
    env,
    io::{self, IsTerminal},
    path::PathBuf,
    process::ExitCode,
};

pub(crate) const HELP: &str = "Usage: cantus-tasks [--workspace DIR] [--user NAME] COMMAND

  passkey-add LABEL [ADDR PIN]      Register and test a passkey, on this device or on Echo
  passkey-remove LABEL [ADDR PIN]   Remove a passkey from this device or from Echo
  passkeys [ADDR PIN]               List sign-in methods
  --passkey LABEL COMMAND   Run a local task command or passkeys without a password
  --echo-passkey COMMAND    Use any Echo passkey in place of the password, for connect, sync,
                            passkeys, passkey-add, passkey-remove and offline commands

  --vault COMMAND           Use a vault with no account, protected by your Windows sign-in:
      init --kit-out PATH | --device-only
                            Without a kit, losing the Windows key loses the tasks for good
      replace-kit --kit-out PATH, recover --kit-out PATH (reads the kit), check-kit (reads the kit)
      backup FILE, import-backup FILE, restore-backup FILE --kit-out PATH | --device-only
      watch, status, add, describe, list, complete, trash, restore and delete, as below

  connect ADDR PIN          Sign in to pinned Echo
  connect ADDR PIN --register --kit-out NEW_FILE
                            Create an Echo account. Reads the password, then the invite
  recover-echo ADDR PIN --kit-out NEW_FILE
                            Reads the new password, then the path of the current recovery file
  reconcile-echo ADDR PIN   Settle an unknown outcome. Reads only the path of the new file
  sync ADDR PIN             Sign in and exchange one batch
  describe ID TEXT          Edit collaborative description
  backup FILE               Export with a separate passphrase
  restore-backup FILE --kit-out PATH   Restore to a fresh empty directory
  import-backup FILE        Merge into the current workspace

  watch                     Follow up to 20 open tasks, then read commands from stdin
  status                    Show local diagnostics
  init --kit-out PATH       Create a workspace and save the recovery kit
  confirm-kit               Check the kit you saved, read after the password
  replace-kit --kit-out PATH   Cancel the kit and save a new one
  recover --kit-out PATH    Read the new password and old kit, save a new kit
  add NAME                  Print the saved ID
      [--priority N] [--due YYYY-MM-DD] [--description TEXT]
  list [--all | --trash]    Show open, all active or trashed tasks
  complete ID               Mark a task done
  trash ID                  Move a task to the trash
  restore ID                Restore a trashed task
  delete ID                 Permanently delete a trashed task

Unless using a passkey or a vault, pipe one password line on standard input. The directory defaults to the current directory.
Keep recovery files outside the workspace. Anyone with an Echo recovery file can take over the account.";

pub(crate) enum Request {
    Help,
    Vault(Action),
    AddPasskey(String),
    RemovePasskey(String),
    AddEchoPasskey(String, EchoTarget),
    RemoveEchoPasskey(String, EchoTarget),
    EchoPasskeys(EchoTarget),
    WithPasskey(String, Command),
    Init(PathBuf),
    ConfirmKit,
    ReplaceKit(PathBuf),
    ResetPassword(PathBuf),
    Run(Command),
    Connect(EchoTarget),
    Enroll(EchoTarget, PathBuf),
    RecoverEcho(EchoTarget, PathBuf),
    ReconcileEcho(EchoTarget),
    Sync(EchoTarget),
    Backup(PathBuf),
    Recover(PathBuf, PathBuf),
    Import(PathBuf),
}

pub(crate) enum Failure {
    Usage,
    Password,
    KitDestination,
    KitUnreadable,
    KitWrite,
    Workspace(Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Workspace(error)
    }
}

fn valid_date(date: &str) -> bool {
    let [y, m, d] = date.split('-').collect::<Vec<_>>()[..] else {
        return false;
    };
    if (y.len(), m.len(), d.len()) != (4, 2, 2)
        || ![y, m, d]
            .iter()
            .all(|s| s.bytes().all(|c| c.is_ascii_digit()))
    {
        return false;
    }
    let Ok(year) = y.parse::<u32>() else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match m {
        "02" if leap => 29,
        "02" => 28,
        "04" | "06" | "09" | "11" => 30,
        "01" | "03" | "05" | "07" | "08" | "10" | "12" => 31,
        _ => return false,
    };
    year > 0 && d.parse::<u32>().is_ok_and(|day| (1..=days).contains(&day))
}

fn add(name: &str, mut options: &[String]) -> Result<Command, Failure> {
    if name.trim().is_empty() || name.contains(char::is_control) {
        return Err(Failure::Usage);
    }
    let mut priority = None;
    let mut due = None;
    let mut description = None;
    while let [flag, value, rest @ ..] = options {
        match flag.as_str() {
            "--priority" if priority.is_none() => {
                priority = Some(value.parse().map_err(|_| Failure::Usage)?);
            }
            "--description" if description.is_none() && !value.contains(char::is_control) => {
                description = Some(value.clone());
            }
            "--due" if due.is_none() && valid_date(value) => due = Some(value.clone()),
            _ => return Err(Failure::Usage),
        }
        options = rest;
    }
    if !options.is_empty() {
        return Err(Failure::Usage);
    }
    Ok(Command::Add(Task {
        id: new_record_id()?,
        title: name.into(),
        done: false,
        priority: priority.unwrap_or_default(),
        description: description.unwrap_or_default(),
        due,
    }))
}

fn parse(args: &[String]) -> Result<Command, Failure> {
    let Some((verb, tail)) = args.split_first() else {
        return Err(Failure::Usage);
    };
    let id = |s: &str| RecordId::from_hex(s).map_err(|_| Failure::Usage);
    Ok(match (verb.as_str(), tail) {
        ("add", [name, options @ ..]) => return add(name, options),
        ("describe", [value, text]) if !text.contains(char::is_control) => {
            Command::Describe(id(value)?, text.clone())
        }
        ("watch", []) => Command::Watch,
        ("passkeys", []) => Command::Passkeys,
        ("status", []) => Command::Status,
        ("list", []) => Command::List(View::Open),
        ("list", [flag]) if flag == "--all" => Command::List(View::All),
        ("list", [flag]) if flag == "--trash" => Command::List(View::Trash),
        ("complete", [value]) => Command::Complete(id(value)?),
        ("trash", [value]) => Command::Trash(id(value)?),
        ("delete", [value]) => Command::Delete(id(value)?),
        ("restore", [value]) => Command::Restore(id(value)?),
        _ => return Err(Failure::Usage),
    })
}

pub(crate) fn watch_command(line: &str) -> Result<Command, Failure> {
    if let Some(name) = line.strip_prefix("add ") {
        return add(name, &[]);
    }
    let args = line
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    match parse(&args)? {
        Command::Watch => Err(Failure::Usage),
        other => Ok(other),
    }
}

pub(crate) fn secret() -> Result<String, Failure> {
    // Accept a pipe from a password provider. Never echo a terminal or parse a password flag.
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err(Failure::Password);
    }
    let mut password = String::new();
    stdin
        .read_line(&mut password)
        .map_err(|_| Failure::Password)?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    if password.is_empty() {
        return Err(Failure::Password);
    }
    Ok(password)
}

pub(crate) fn credentials(user: &str) -> Result<Credentials, Failure> {
    Ok(Credentials::new(user, secret()?)?)
}

pub(crate) fn hex(value: &str) -> Result<[u8; 32], Failure> {
    if value.len() != 64 || !value.is_ascii() {
        return Err(Failure::Usage);
    }
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| Failure::Usage)?;
    }
    Ok(bytes)
}

pub(crate) fn kit() -> Result<RecoveryKit, Failure> {
    Ok(RecoveryKit::parse(secret()?)?)
}

fn target(address: &str, pin: &str) -> Result<EchoTarget, Failure> {
    Ok(EchoTarget {
        address: address.parse().map_err(|_| Failure::Usage)?,
        node: VerifyingKey::from_bytes(hex(pin)?),
    })
}

fn vault(args: &[String]) -> Result<Action, Failure> {
    Ok(match args {
        [v, flag, out] if v == "init" && flag == "--kit-out" => Action::Init(Some(out.into())),
        [v, flag] if v == "init" && flag == "--device-only" => Action::Init(None),
        [v, flag, out] if v == "replace-kit" && flag == "--kit-out" => {
            Action::ReplaceKit(out.into())
        }
        [v, flag, out] if v == "recover" && flag == "--kit-out" => Action::Recover(out.into()),
        [v] if v == "check-kit" => Action::CheckKit,
        [v, path] if v == "backup" => Action::Backup(path.into()),
        [v, path] if v == "import-backup" => Action::Import(path.into()),
        [v, path, flag, out] if v == "restore-backup" && flag == "--kit-out" => {
            Action::Restore(path.into(), Some(out.into()))
        }
        [v, path, flag] if v == "restore-backup" && flag == "--device-only" => {
            Action::Restore(path.into(), None)
        }
        other => match parse(other)? {
            Command::Passkeys => return Err(Failure::Usage),
            command => Action::Run(command),
        },
    })
}

/// The command line. `echo_passkey` replaces the password line.
pub(crate) struct Invocation {
    pub directory: PathBuf,
    pub user: String,
    pub echo_passkey: bool,
    pub request: Request,
}

pub(crate) fn invocation() -> Result<Invocation, Failure> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let (directory, args) = match args.as_slice() {
        [flag, path, rest @ ..] if flag == "--workspace" => (PathBuf::from(path), rest),
        rest => (PathBuf::from("."), rest),
    };
    let args = args
        .iter()
        .map(|v| v.to_str().map(str::to_owned).ok_or(Failure::Usage))
        .collect::<Result<Vec<_>, _>>()?;
    if let [flag, rest @ ..] = args.as_slice()
        && flag == "--vault"
    {
        return Ok(Invocation {
            directory,
            user: String::new(),
            echo_passkey: false,
            request: Request::Vault(vault(rest)?),
        });
    }
    let (user, args) = match args.as_slice() {
        [flag, user, rest @ ..] if flag == "--user" => (user.clone(), rest),
        other => ("local".to_owned(), other),
    };
    let (echo_passkey, args) = match args {
        [flag, rest @ ..] if flag == "--echo-passkey" => (true, rest),
        rest => (false, rest),
    };
    let request = match args {
        [v, label, addr, pin] if v == "passkey-add" => {
            Request::AddEchoPasskey(label.clone(), target(addr, pin)?)
        }
        [v, label, addr, pin] if v == "passkey-remove" => {
            Request::RemoveEchoPasskey(label.clone(), target(addr, pin)?)
        }
        [v, addr, pin] if v == "passkeys" => Request::EchoPasskeys(target(addr, pin)?),
        [v, label] if v == "passkey-add" => Request::AddPasskey(label.clone()),
        [v, label] if v == "passkey-remove" => Request::RemovePasskey(label.clone()),
        [v, label, rest @ ..] if v == "--passkey" => {
            Request::WithPasskey(label.clone(), parse(rest)?)
        }
        [v] if v == "--help" || v == "-h" => Request::Help,
        [v, flag, out] if v == "init" && flag == "--kit-out" => Request::Init(out.into()),
        [v] if v == "confirm-kit" => Request::ConfirmKit,
        [v, flag, out] if v == "replace-kit" && flag == "--kit-out" => {
            Request::ReplaceKit(out.into())
        }
        [v, flag, out] if v == "recover" && flag == "--kit-out" => {
            Request::ResetPassword(out.into())
        }
        [v, path] if v == "backup" => Request::Backup(path.into()),
        [v, path, flag, out] if v == "restore-backup" && flag == "--kit-out" => {
            Request::Recover(path.into(), out.into())
        }
        [v, path] if v == "import-backup" => Request::Import(path.into()),
        [v, addr, pin] if v == "connect" => Request::Connect(target(addr, pin)?),
        [v, addr, pin, new, flag, out]
            if v == "connect" && new == "--register" && flag == "--kit-out" =>
        {
            Request::Enroll(target(addr, pin)?, out.into())
        }
        [v, addr, pin, flag, out] if v == "recover-echo" && flag == "--kit-out" => {
            Request::RecoverEcho(target(addr, pin)?, out.into())
        }
        [v, addr, pin] if v == "reconcile-echo" => Request::ReconcileEcho(target(addr, pin)?),
        [v, addr, pin] if v == "sync" => Request::Sync(target(addr, pin)?),
        other => Request::Run(parse(other)?),
    };
    Ok(Invocation {
        directory,
        user,
        echo_passkey,
        request,
    })
}

impl Failure {
    pub(crate) fn report(self) -> ExitCode {
        let code = match self {
            Self::Usage => {
                eprintln!("{HELP}");
                2
            }
            Self::KitDestination => {
                eprintln!("Choose a new kit file in a trusted directory outside the workspace.");
                1
            }
            Self::KitUnreadable => {
                eprintln!("The recovery file is missing, damaged or not an Echo recovery file.");
                2
            }
            Self::KitWrite => {
                eprintln!(
                    "Account changed, but kit storage failed. Use the current password with replace-kit --kit-out NEW_FILE."
                );
                1
            }
            Self::Password => {
                eprintln!("Pipe the password, passphrase or kit on standard input.");
                2
            }
            Self::Workspace(error) => {
                eprintln!("{error}");
                match error {
                    Error::InvalidRecoveryKit => 2,
                    Error::NotFound => 3,
                    Error::AuthenticationFailed => 4,
                    Error::OutcomeUnknown => 5,
                    _ => 1,
                }
            }
        };
        ExitCode::from(code)
    }
}
