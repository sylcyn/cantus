//! Every CLI invocation owns a separate process and reopens its device database.
#[path = "support/relay.rs"]
mod relay;
mod support;
#[path = "../src/task.rs"]
mod task;
use cantus::{Cantus, Credentials, EchoTarget, Error, Metric};
use cantus_cadence::{EncryptedOpEnvelope, SyncTransport};
use cantus_clef::{ClefStore, Username};
use cantus_echo::EchoServer;
use relay::{directory, enrol, hex, now, setup, start, sync};
use std::{
    cell::Cell,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    rc::Rc,
    thread,
};
use support::{Result, Workspace};

#[test]
fn independent_devices() -> Result<()> {
    let (dir, a, b) = (directory()?, directory()?, directory()?);
    let mut server = start(&dir.0)?;
    let pin = setup(&server, &a, &b)?;
    let addr = server.local_addr().to_string();
    let id = a.run(&["add", "private title", "--description", "base"], 0)?;
    sync(&a, &addr, &pin)?;
    sync(&b, &addr, &pin)?;
    assert_eq!(a.run(&["list"], 0)?, b.run(&["list"], 0)?);
    for (first, second, first_text, second_text) in
        [(&a, &b, "left", "right"), (&b, &a, "before", "after")]
    {
        let old = server.local_addr().to_string();
        server.shutdown();
        let current = first.run(&["list"], 0)?;
        let description = current.rsplit_once('\t').ok_or("missing description")?.1;
        first.run(
            &["describe", &id, &format!("{first_text} {description}")],
            0,
        )?;
        second.run(
            &["describe", &id, &format!("{description} {second_text}")],
            0,
        )?;
        first.run(&["sync", &old, &pin], 1)?;
        assert!(first.run(&["list"], 0)?.contains(first_text));
        server = start(&dir.0)?;
        let addr = server.local_addr().to_string();
        assert_eq!(hex(server.node_verifying_key().as_bytes()), pin);
        first.run(&["sync", &addr, &"00".repeat(32)], 1)?;
        for w in [first, second, first, second] {
            sync(w, &addr, &pin)?;
        }
        let page = a.run(&["list"], 0)?;
        assert_eq!(page, b.run(&["list"], 0)?);
        assert_eq!(page.lines().count(), 1);
        assert!(
            page.starts_with(&id) && page.contains(first_text) && page.contains(second_text),
            "{page}"
        );
        let status = a.run(&["status"], 0)?;
        assert!(
            !status.contains(&id) && !status.contains("private") && !status.contains(first_text)
        );
    }
    delete_reaches_the_other_device(&server, &pin, [&a, &b], &id)?;
    verify_expiry_and_revocation(&server, &a)?;
    Ok(())
}

/// A late edit made elsewhere cannot bring a permanently deleted task back.
fn delete_reaches_the_other_device(
    server: &EchoServer,
    pin: &str,
    [a, b]: [&Workspace; 2],
    id: &str,
) -> Result<()> {
    let addr = server.local_addr().to_string();
    a.run(&["trash", id], 0)?;
    a.run(&["delete", id], 0)?;
    b.run(&["describe", id, "late edit"], 0)?;
    for w in [a, b, a, b] {
        sync(w, &addr, pin)?;
    }
    for w in [a, b] {
        assert_eq!(w.run(&["list", "--all"], 0)?, "No tasks.");
        assert_eq!(w.run(&["list", "--trash"], 0)?, "No tasks.");
        assert!(w.run(&["status"], 0)?.contains("Pending purges: 0"));
    }
    Ok(())
}

fn verify_expiry_and_revocation(server: &EchoServer, a: &Workspace) -> Result<()> {
    let offset = Rc::new(Cell::new(0));
    let config = Cantus::local("org.example.tasks")
        .local_sqlite(a.0.join("tasks.sqlite"))?
        .with_clock({
            let offset = offset.clone();
            move || now().unwrap_or_default() + offset.get()
        });
    let mut app = config.clone().replica()?;
    app.register_schema(task::Task::schema()?)?;
    let target = EchoTarget {
        address: server.local_addr(),
        node: server.node_verifying_key(),
    };
    let login = || Credentials::new("local", "Synthetic!Tasks57");
    {
        let mut session = app.login_remote(target, login()?)?;
        assert_eq!(session.profile(), cantus::SessionProfile::EchoOnline);
        assert_eq!(session.status()?.last_sync, Metric::Unavailable);
        assert_eq!(session.status()?.pending_local, Metric::Unavailable);
        session.sync()?;
        assert!(matches!(session.status()?.last_sync, Metric::Value(_)));
        assert_eq!(session.status()?.pending_local, Metric::Unavailable);
        let plan = session.query::<task::Task>().take(5).into_watch_plan()?;
        let (_, mut watch) = session.subscribe(plan)?;
        session.poll(&mut watch)?;
        offset.set(session.expires_at_ms() - now()?);
        assert!(matches!(session.poll(&mut watch), Err(Error::Expired)));
        assert!(matches!(session.sync(), Err(Error::Expired)));
    }
    // The cached offline grant ends with the session it came from.
    assert!(matches!(app.login_offline(login()?), Err(Error::Expired)));
    offset.set(0);
    let mut session = app.login_remote(target, login()?)?;
    let plan = session.query::<task::Task>().take(5).into_watch_plan()?;
    let (_, mut watch) = session.subscribe(plan)?;
    server
        .clef()
        .revoke_user_sessions(session.user_id()?, now()? + 1)?;
    assert!(session.poll(&mut watch).is_err());
    assert!(session.sync().is_err());
    let expires = session.expires_at_ms();
    session.lock();
    drop(app);
    let mut reopened = config.replica()?;
    let offline = reopened.login_offline(login()?)?;
    assert_eq!(offline.profile(), cantus::SessionProfile::EchoOffline);
    assert_eq!(offline.expires_at_ms(), expires);
    assert_eq!(offline.status()?.last_sync, Metric::Unavailable);
    assert_eq!(offline.status()?.pending_local, Metric::Unavailable);
    offline.lock();
    offset.set(expires - now()?);
    assert!(matches!(
        reopened.login_offline(login()?),
        Err(Error::Expired)
    ));
    Ok(())
}

#[test]
fn recovery_round_trip() -> Result<()> {
    let (source, target) = (directory()?, directory()?);
    source.issue(&["init"], 0, "")?;
    source.run(
        &["add", "private title", "--description", "private notes"],
        0,
    )?;
    // Permanent deletions stay in the archive as tombstones, invisible to lists.
    let deleted = source.run(&["add", "discarded"], 0)?;
    source.run(&["trash", &deleted], 0)?;
    source.run(&["delete", &deleted], 0)?;
    let original = source.run(&["list"], 0)?;
    let archive = source.0.join("backup.cantus");
    let path = archive.to_str().ok_or("path")?;
    let recovery = "Synthetic!Archive72\n";
    assert_eq!(
        source.script(&["backup", path], 0, recovery)?,
        "Backed up 2 records."
    );
    assert!(!fs::read(&archive)?.windows(7).any(|s| s == b"private"));
    target.issue(&["restore-backup", path], 1, "Incorrect!Recovery88\n")?;
    assert_eq!(fs::read_dir(&target.0)?.count(), 0);
    let (restored, kit) = target.issue(&["restore-backup", path], 0, recovery)?;
    assert_eq!(restored, "Restored 2 records.");
    target.script(&["confirm-kit"], 0, &kit)?;
    target.issue(&["restore-backup", path], 1, recovery)?;
    assert_eq!(target.run(&["list"], 0)?, original);
    assert_eq!(target.run(&["list", "--trash"], 0)?, "No tasks.");
    assert_eq!(source.run(&["list"], 0)?, original);
    Ok(())
}

/// A local workspace, and later a connected one, moves to an account through an archive.
#[test]
fn import_into_connected_devices() -> Result<()> {
    const ARCHIVE: &str = "Synthetic!Archive72\n";
    let (local, relay, a, b) = (directory()?, directory()?, directory()?, directory()?);
    local.issue(&["init"], 0, "")?;
    local.run(
        &["add", "private title", "--description", "private notes"],
        0,
    )?;
    let original = local.run(&["list"], 0)?;
    let export = |from: &Workspace| -> Result<String> {
        let path = from.0.join("backup.cantus");
        let path = path.to_str().ok_or("path")?.to_owned();
        assert_eq!(
            from.script(&["backup", &path], 0, ARCHIVE)?,
            "Backed up 1 records."
        );
        Ok(path)
    };
    let archive = export(&local)?;

    let server = start(&relay.0)?;
    let pin = setup(&server, &a, &b)?;
    let addr = server.local_addr().to_string();
    // The local store keeps its own identity and is never converted in place.
    local.run(&["connect", &addr, &pin], 1)?;
    a.script(&["import-backup", &archive], 1, "Incorrect!Archive88\n")?;
    assert_eq!(a.run(&["list"], 0)?, "No tasks.");
    for _ in 0..2 {
        assert_eq!(
            a.script(&["import-backup", &archive], 0, ARCHIVE)?,
            "Imported 1 records."
        );
        sync(&a, &addr, &pin)?;
    }
    sync(&b, &addr, &pin)?;
    for client in [&a, &b, &local] {
        assert_eq!(client.run(&["list"], 0)?, original);
    }

    // A replaced server is refused. Resolve it with a fresh directory and an archive.
    let archive = export(&b)?;
    let (next, c, d) = (directory()?, directory()?, directory()?);
    let server = start(&next.0)?;
    let pin = setup(&server, &c, &d)?;
    let addr = server.local_addr().to_string();
    b.run(&["connect", &addr, &pin], 1)?;
    c.script(&["import-backup", &archive], 0, ARCHIVE)?;
    sync(&c, &addr, &pin)?;
    sync(&d, &addr, &pin)?;
    assert_eq!(d.run(&["list"], 0)?, original);
    assert_eq!(b.run(&["list"], 0)?, original);
    Ok(())
}

#[test]
fn oversized_archive_does_not_publish() -> Result<()> {
    let source = directory()?;
    let target = directory()?;
    let path = source.0.join("large");
    fs::File::create_new(&path)?.set_len(cantus::MAX_ARCHIVE_BYTES + 1)?;
    let config = Cantus::local("org.example.tasks").local_sqlite(target.0.join("tasks.sqlite"))?;
    let result = Cantus::restore_into_empty(
        config,
        &path,
        cantus::Protection::new("Synthetic!Archive72".into())?,
        Credentials::new("local", "Synthetic!Tasks57")?,
    );
    assert!(matches!(result, Err(Error::ArchiveTooLarge)));
    assert_eq!(fs::read_dir(&target.0)?.count(), 0);
    Ok(())
}

const RESET: &str = "Replaced!Tasks86";

fn text(path: &Path) -> Result<&str> {
    Ok(path.to_str().ok_or("path")?)
}

/// Encrypted history the relay holds for the account, in order.
fn history(server: &EchoServer) -> Result<Vec<EncryptedOpEnvelope>> {
    let (opus, octave) = (cantus::OpusId::DEFAULT, cantus::OctaveId::DEFAULT);
    let name = Username::parse("local")?.lookup_hash(opus);
    let user = server
        .clef()
        .store()
        .find_user_by_lookup_hash(opus, &name)?;
    let owner = user.ok_or("account")?.user_id;
    let relay = server.relay();
    Ok(relay.log(Some(owner)).pull_ops(opus, octave, 0, 1_000)?)
}

/// Device A and the password are lost. Only the recovery file reaches the empty device B.
#[test]
fn a_lost_device_and_password_are_recovered() -> Result<()> {
    let (relay, safe, a, b) = (directory()?, directory()?, directory()?, directory()?);
    let first = safe.0.join("first");
    let second = safe.0.join("second");
    let mut server = start(&relay.0)?;
    let pin = enrol(&server, &a, &first)?;
    let id = a.run(&["add", "private title", "--description", "base"], 0)?;
    let old = a.run(&["add", "finished"], 0)?;
    a.run(&["complete", &old], 0)?;
    a.run(&["describe", &id, "base and more"], 0)?;
    sync(&a, &server.local_addr().to_string(), &pin)?;
    let before = a.run(&["list", "--all"], 0)?;
    let ops = history(&server)?;

    // The relay moves to another address but keeps its keys.
    let old_address = server.local_addr();
    server.shutdown();
    let occupied = TcpListener::bind(old_address);
    server = start(&relay.0)?;
    drop(occupied);
    assert_ne!(server.local_addr(), old_address);
    let addr = server.local_addr().to_string();

    let recover = ["recover-echo", &addr, &pin, "--kit-out", text(&second)?];
    let current = format!("{}\n", text(&first)?);
    // Refused without touching the account: bad pin, file inside the workspace, wrong file.
    let mut bad = recover;
    let zero = "00".repeat(32);
    bad[2] = &zero;
    b.script_as(RESET, &bad, 1, &current)?;
    let inside = b.0.join("kit");
    bad = recover;
    bad[4] = text(&inside)?;
    b.script_as(RESET, &bad, 1, &current)?;
    b.script_as(
        RESET,
        &recover,
        2,
        &format!("{}\n", text(&relay.0.join("echo.keys"))?),
    )?;
    b.script_as("short", &recover, 1, &current)?;
    assert!(!second.exists());
    assert_eq!(fs::read_dir(&b.0)?.count(), 0);

    let out = b.script_as(RESET, &recover, 0, &current)?;
    assert!(out.starts_with("Password changed."));
    // Recovery is not a login. The old password is gone and the old file is spent.
    assert_eq!(fs::read_dir(&b.0)?.count(), 0);
    b.script_as("Synthetic!Tasks57", &["connect", &addr, &pin], 4, "")?;
    let third = safe.0.join("third");
    let again = ["recover-echo", &addr, &pin, "--kit-out", text(&third)?];
    b.script_as(RESET, &again, 1, &current)?;
    assert!(!third.exists());

    let on_b = |args: &[&str]| b.script_as(RESET, args, 0, "");
    let notice = on_b(&["connect", &addr, &pin])?;
    assert!(notice.contains("reset with a recovery file 0 days ago"));
    on_b(&["sync", &addr, &pin])?;
    assert_eq!(on_b(&["list", "--all"])?, before);
    assert_eq!(history(&server)?, ops);
    on_b(&["describe", &id, "edited on B"])?;
    on_b(&["sync", &addr, &pin])?;

    // A still has its cached lease, but nothing online until it knows the new password.
    assert_eq!(a.run(&["list", "--all"], 0)?, before);
    a.script_as("Synthetic!Tasks57", &["sync", &addr, &pin], 4, "")?;
    a.run(&["add", "written while signed out"], 0)?;
    let on_a = |args: &[&str]| a.script_as(RESET, args, 0, "");
    assert!(on_a(&["sync", &addr, &pin])?.contains("Notice:"));
    let page = on_a(&["list", "--all"])?;
    assert!(page.contains(&id) && page.contains("edited on B"), "{page}");
    assert!(page.contains("written while signed out"));
    a.script_as("Synthetic!Tasks57", &["list"], 4, "")?;

    let status = |file: &Path| b.script_as(text(file)?, &["reconcile-echo", &addr, &pin], 0, "");
    assert!(status(&second)?.starts_with("Completed. Keep"));
    assert!(status(&first)?.contains("a later recovery replaced this file"));

    // The replacement file recovers in turn.
    let current = format!("{}\n", text(&second)?);
    b.script_as("Another!Tasks29", &again, 0, &current)?;
    Ok(())
}

/// Forward one connection. The reply to client frame `cut` is dropped.
fn lossy(upstream: SocketAddr, cut: usize) -> Result<SocketAddr> {
    fn frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
        let mut bytes = vec![0; 4];
        stream.read_exact(&mut bytes)?;
        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        bytes.resize(4 + len as usize, 0);
        stream.read_exact(&mut bytes[4..])?;
        Ok(bytes)
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    thread::spawn(move || -> std::io::Result<()> {
        let (mut client, _) = listener.accept()?;
        let mut relay = TcpStream::connect(upstream)?;
        for n in 1.. {
            relay.write_all(&frame(&mut client)?)?;
            // The second frame ends the handshake and has no reply.
            if n != 2 {
                let reply = frame(&mut relay)?;
                if n == cut {
                    break;
                }
                client.write_all(&reply)?;
            }
        }
        Ok(())
    });
    Ok(address)
}

/// Every command here is a fresh process, so only the saved file carries the operation.
#[test]
fn a_lost_reply_is_settled_after_both_sides_restart() -> Result<()> {
    let (relay, safe, a) = (directory()?, directory()?, directory()?);
    let mut server = start(&relay.0)?;
    server.clef().bootstrap_default_workspace(now()?)?;
    let pin = hex(server.node_verifying_key().as_bytes());
    let invite = server.issue_registration_invite(
        cantus::OpusId::DEFAULT,
        cantus::OctaveId::DEFAULT,
        120_000,
    )?;
    let invite = format!("{}\n", hex(&invite));
    // The path takes the place of the password on standard input.
    let reconcile = |server: &EchoServer, file: &Path| {
        a.script_as(
            text(file)?,
            &["reconcile-echo", &server.local_addr().to_string(), &pin],
            0,
            "",
        )
    };
    let connect = |address: SocketAddr, file: &Path, code| -> Result<String> {
        let address = address.to_string();
        let args = [
            "connect",
            &address,
            &pin,
            "--register",
            "--kit-out",
            text(file)?,
        ];
        a.script(&args, code, &invite)
    };
    // Client frames: 1 and 2 handshake, 3 relay details, 4 begin, 5 finish.
    let begun = safe.0.join("begun");
    connect(lossy(server.local_addr(), 4)?, &begun, 1)?;
    assert!(!begun.exists());
    let first = safe.0.join("first");
    connect(lossy(server.local_addr(), 5)?, &first, 5)?;
    server.shutdown();
    server = start(&relay.0)?;
    assert!(reconcile(&server, &first)?.starts_with("Completed. Keep"));
    // The invite was used exactly once, for that account.
    connect(server.local_addr(), &safe.0.join("other"), 1)?;
    a.run(&["connect", &server.local_addr().to_string(), &pin], 0)?;

    // Recovery: 4 proof, 5 authorise, 6 stage, 7 commit.
    let recover = |address: SocketAddr, file: &Path, code| -> Result<String> {
        let address = address.to_string();
        let args = ["recover-echo", &address, &pin, "--kit-out", text(file)?];
        a.script_as(RESET, &args, code, &format!("{}\n", text(&first)?))
    };
    let staged = safe.0.join("staged");
    recover(lossy(server.local_addr(), 6)?, &staged, 1)?;
    server.shutdown();
    server = start(&relay.0)?;
    assert!(reconcile(&server, &staged)?.starts_with("Not completed"));
    a.run(&["connect", &server.local_addr().to_string(), &pin], 0)?;
    let second = safe.0.join("second");
    recover(lossy(server.local_addr(), 7)?, &second, 5)?;
    server.shutdown();
    server = start(&relay.0)?;
    assert!(reconcile(&server, &second)?.starts_with("Completed. Keep"));
    let addr = server.local_addr().to_string();
    a.script_as("Synthetic!Tasks57", &["connect", &addr, &pin], 4, "")?;
    a.script_as(RESET, &["connect", &addr, &pin], 0, "")?;
    Ok(())
}
