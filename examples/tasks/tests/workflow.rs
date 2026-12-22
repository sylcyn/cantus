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
    w.run(&["init"], 0)?;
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
    w.run(&["init"], 1)?;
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

#[test]
fn live_tasks_and_status() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("watch {}", cantus::new_record_id()?));
    fs::create_dir(&dir)?;
    let w = Workspace(dir);
    w.run(&["init"], 0)?;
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
