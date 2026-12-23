//! Two devices share one Echo account by passkey. The relay runs here, and the second device's
//! restart is a real child process that gets no password.
use super::{DOMAIN, PASSWORD, Prompt, Scratch, Test, disk, login};
use crate::{
    cli::{Failure, Request},
    commands::{Command, View},
    echo::{add_passkey, remove_passkey},
    task::Task,
    workspace::execute,
};
use cantus::{Approval, EchoKitFile, EchoTarget, Error, OctaveId, OpusId, SignInMethod};
use cantus_echo::EchoServer;
use std::{
    env,
    path::Path,
    process::{Command as Process, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const CHILD: &str = "CANTUS_M6_TEST_DIRECTORY";
const TITLE: &str = "Written on the first device";

fn done(result: Result<(), Failure>) -> Test {
    result.map_err(|failure| match failure {
        Failure::Workspace(error) => error.into(),
        _ => "command failed".into(),
    })
}

fn by(prompt: &Prompt) -> Approval<'_> {
    Approval::Passkey(prompt)
}

fn refused(result: Result<(), Failure>) -> Option<Error> {
    match result {
        Err(Failure::Workspace(error)) => Some(error),
        _ => None,
    }
}

fn task() -> Result<Task, Error> {
    Ok(Task {
        id: cantus::new_record_id()?,
        title: TITLE.to_owned(),
        description: String::new(),
        done: false,
        priority: 1,
        due: None,
    })
}

#[test]
fn two_devices_share_an_account_by_passkey() -> Test {
    if let Some(path) = env::var_os(CHILD) {
        let path = Path::new(&path);
        let list = Request::Run(Command::List(View::Open));
        return done(execute(disk(path)?, path, by(&Prompt::new(2)), list));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let server = EchoServer::builder().with_passkey_domain(DOMAIN).start()?;
    server.clef().bootstrap_default_workspace(now.try_into()?)?;
    let target = EchoTarget {
        address: server.local_addr(),
        node: server.node_verifying_key(),
    };
    let (a, b, kits) = (Scratch::new()?, Scratch::new()?, Scratch::new()?);
    let invite = server.issue_registration_invite(OpusId::DEFAULT, OctaveId::DEFAULT, 60_000)?;
    let mut kit = EchoKitFile::reserve(kits.0.join("recovery"))?;
    disk(&a.0)?
        .replica()?
        .enroll(target, login()?, invite, &mut kit)?
        .session
        .lock();

    // The first device adds a phone, writes a task and syncs it.
    let (phone, hello) = (Prompt::new(2), Prompt::new(1));
    let password = || Ok::<_, Error>(Approval::Password(login()?));
    done(add_passkey(
        disk(&a.0)?,
        target,
        password()?,
        "phone",
        &phone,
    ))?;
    let add = Request::Run(Command::Add(task()?));
    done(execute(disk(&a.0)?, &a.0, password()?, add))?;
    done(execute(
        disk(&a.0)?,
        &a.0,
        password()?,
        Request::Sync(target),
    ))?;

    // The second device signs in with the phone, reads the task and adds its own passkey.
    done(execute(
        disk(&b.0)?,
        &b.0,
        by(&phone),
        Request::Connect(target),
    ))?;
    done(execute(
        disk(&b.0)?,
        &b.0,
        by(&phone),
        Request::Sync(target),
    ))?;
    done(add_passkey(
        disk(&b.0)?,
        target,
        by(&phone),
        "hello",
        &hello,
    ))?;
    done(execute(
        disk(&b.0)?,
        &b.0,
        by(&hello),
        Request::EchoPasskeys(target),
    ))?;

    // A new process reads it offline.
    let child = || {
        Process::new(env::current_exe()?)
            .args([
                "--exact",
                "passkeys::tests::echo::two_devices_share_an_account_by_passkey",
                "--nocapture",
            ])
            .env(CHILD, &b.0)
            .stdin(Stdio::null())
            .output()
    };
    let output = child()?;
    let shown = String::from_utf8(output.stdout)?;
    assert!(output.status.success() && shown.contains(TITLE), "{shown}");
    assert!(!shown.contains(PASSWORD));

    // Removing the phone from the second device stops it everywhere online.
    done(remove_passkey(disk(&b.0)?, target, by(&hello), "phone"))?;
    let connect = |path: &Path| execute(disk(path)?, path, by(&phone), Request::Connect(target));
    for path in [&a.0, &b.0] {
        let error = refused(connect(path));
        assert!(matches!(error, Some(Error::AuthenticationFailed)));
    }
    assert!(!child()?.status.success());
    let mut replica = disk(&b.0)?.replica()?;
    let session = replica.login_remote_with_passkey(target, &hello)?;
    let hello = SignInMethod::Passkey("hello".into());
    assert_eq!(session.sign_in_methods()?, [SignInMethod::Password, hello]);

    // A passkey can't stand in for the password where the password itself is changed.
    let out = kits.0.join("other");
    let recover = Request::RecoverEcho(target, out.clone());
    let error = refused(execute(disk(&b.0)?, &b.0, by(&phone), recover));
    assert!(matches!(error, Some(Error::UnsupportedOperation)) && !out.exists());
    Ok(())
}
