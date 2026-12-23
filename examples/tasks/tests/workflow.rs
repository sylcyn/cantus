//! The offline command line, one process per operation.
mod support;
use std::fs;
use support::{Result, Workspace};

#[test]
fn offline_lifecycle() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("tasks {}", cantus::new_record_id()?));
    fs::create_dir(&dir)?;
    let w = Workspace(dir);
    assert!(w.run(&["--help"], 0)?.contains("restore ID"));
    assert_eq!(fs::read_dir(&w.0)?.count(), 0);
    w.run(&["list"], 1)?;
    w.issue(&["init"], 0, "")?;
    assert_eq!(w.run(&["list"], 0)?, "No tasks.");
    let a = w.run(&["add", "First"], 0)?;
    let b = w.run(
        &[
            "add",
            "Second",
            "--priority",
            "7",
            "--due",
            "2028-02-29",
            "--description",
            "Check",
        ],
        0,
    )?;
    assert_ne!(
        cantus::RecordId::from_hex(&a)?,
        cantus::RecordId::from_hex(&b)?
    );
    let first = format!("{a}\t0\topen\t-\tFirst\t");
    let second = format!("{b}\t7\topen\t2028-02-29\tSecond\tCheck");
    w.issue(&["init"], 1, "")?;
    w.run(&["add", "Invalid", "--due", "2027-02-29"], 2)?;
    w.run(&["add", "Rejected"], 4)?;
    w.run(&["trash", &cantus::new_record_id()?.to_string()], 3)?;
    assert_eq!(w.run(&["list"], 0)?, format!("{second}\n{first}"));
    w.run(&["complete", &b], 0)?;
    assert_eq!(w.run(&["list"], 0)?, first);
    assert_eq!(
        w.run(&["list", "--all"], 0)?,
        format!("{}\n{first}", second.replace("open", "done"))
    );
    w.run(&["trash", &a], 0)?;
    assert_eq!(w.run(&["list"], 0)?, "No tasks.");
    assert_eq!(w.run(&["list", "--trash"], 0)?, first);
    w.run(&["restore", &a], 0)?;
    assert_eq!(w.run(&["list"], 0)?, first);
    assert_eq!(w.run(&["list", "--trash"], 0)?, "No tasks.");
    w.run(&["delete", &a], 3)?;
    assert_eq!(w.run(&["list"], 0)?, first);
    w.run(&["trash", &a], 0)?;
    w.run(&["delete", &a], 0)?;
    assert_eq!(w.run(&["list", "--trash"], 0)?, "No tasks.");
    w.run(&["restore", &a], 3)?;
    Ok(())
}

/// Forget the password, then get back in with the saved kit.
#[test]
fn recovery_kit() -> Result<()> {
    const NEXT: &str = "Moonlit!Archives68";
    let dir = std::env::temp_dir().join(format!("kit {}", cantus::new_record_id()?));
    fs::create_dir(&dir)?;
    let w = Workspace(dir);
    w.run(&["init"], 2)?;
    let (_, first) = w.issue(&["init"], 0, "")?;
    let existing = w.0.join("existing");
    fs::write(&existing, "keep")?;
    w.run(
        &["replace-kit", "--kit-out", existing.to_str().ok_or("path")?],
        1,
    )?;
    assert_eq!(fs::read_to_string(existing)?, "keep");
    w.run(&["add", "First"], 0)?;
    let tasks = w.run(&["list"], 0)?;
    assert!(w.run(&["status"], 0)?.contains("kit: Not confirmed"));
    w.script(&["confirm-kit"], 2, "ABCD-1234\n")?;
    w.script(&["confirm-kit"], 4, &first)?;
    w.script(&["confirm-kit"], 0, &first)?;
    assert!(w.run(&["status"], 0)?.contains("kit: Confirmed"));

    w.issue_as("Abc1!", &["recover"], 1, &first)?;
    let (_, second) = w.issue_as(NEXT, &["recover"], 0, &first)?;
    w.script_as(NEXT, &["confirm-kit"], 0, &second)?;
    assert_ne!(first, second);
    assert_eq!(w.script_as(NEXT, &["list"], 0, "")?, tasks);
    w.issue(&["recover"], 4, &first)?;
    let (_, third) = w.issue_as(NEXT, &["replace-kit"], 0, "")?;
    w.script_as(NEXT, &["confirm-kit"], 0, &third)?;
    w.issue(&["recover"], 4, &second)?;
    w.issue(&["recover"], 0, &third)?;
    assert_eq!(w.run(&["list"], 0)?, tasks);
    Ok(())
}

#[test]
fn live_tasks_and_status() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("watch {}", cantus::new_record_id()?));
    fs::create_dir(&dir)?;
    let w = Workspace(dir);
    w.issue(&["init"], 0, "")?;
    let id = w.run(&["add", "First"], 0)?;
    let commands = format!("complete {id}\nadd Second task\nstatus\nrefresh\nquit\n");
    let out = w.script(&["watch"], 0, &commands)?;
    assert_eq!(out.matches("Open tasks (page ").count(), 4);
    assert_eq!(out.matches("First").count(), 1);
    assert!(out.contains("No tasks."));
    assert_eq!(out.matches("Second task").count(), 2);
    assert!(out.contains("Audit backlog: Disabled"));
    let status = w.run(&["status"], 0)?;
    assert!(status.contains("Last sync: Disabled"));
    assert!(status.contains("Quarantine: 0"));
    assert!(!status.contains(&id) && !status.contains("Second task"));
    Ok(())
}
