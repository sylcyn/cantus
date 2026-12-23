//! Every CLI invocation owns a separate process and reopens its device database.
#[path = "support/relay.rs"]
mod relay;
mod support;
#[path = "../src/task.rs"]
mod task;
use cantus::{Cantus, Credentials, EchoTarget, Error, Metric};
use cantus_echo::EchoServer;
use relay::{directory, hex, now, setup, start, sync};
use std::{cell::Cell, fs, rc::Rc};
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
