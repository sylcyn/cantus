//! Exercise the installed command boundary in a new process for every operation.
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "Synthetic!Tasks57";

struct Workspace(PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Workspace {
    fn run(&self, args: &[&str], code: i32) -> Result<String> {
        self.script(args, code, "")
    }
    fn script(&self, args: &[&str], code: i32, commands: &str) -> Result<String> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cantus-tasks"))
            .arg("--workspace")
            .arg(&self.0)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let password = if code == 4 { "Incorrect!53" } else { PASSWORD };
        write!(
            child.stdin.take().ok_or("no stdin")?,
            "{password}\n{commands}"
        )?;
        let result = child.wait_with_output()?;
        let out = String::from_utf8(result.stdout)?;
        let err = String::from_utf8(result.stderr)?;
        for secret in [password, PASSWORD] {
            assert!(!out.contains(secret) && !err.contains(secret));
        }
        assert_eq!(result.status.code(), Some(code), "{args:?} {err}");
        assert_eq!(err.is_empty(), code == 0);
        if code != 0 {
            assert_eq!(out, "");
        }
        Ok(out.trim_end_matches(['\r', '\n']).to_owned())
    }
}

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
