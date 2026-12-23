//! Every command runs in its own process with standard input closed unless it reads a kit or
//! passphrase. Windows opens the vault, so no password appears anywhere.
use std::{
    error::Error,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn tasks(dir: &Path, args: &[&str], code: i32, input: Option<&str>) -> Result<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cantus-tasks"))
        .arg("--workspace")
        .arg(dir)
        .arg("--vault")
        .args(args)
        .stdin(input.map_or_else(Stdio::null, |_| Stdio::piped()))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
        // Some commands finish without reading their input.
        let _ = writeln!(stdin, "{input}");
    }
    let result = child.wait_with_output()?;
    let (out, err) = (
        String::from_utf8(result.stdout)?,
        String::from_utf8(result.stderr)?,
    );
    assert_eq!(result.status.code(), Some(code), "{args:?} {err}");
    if let Some(input) = input {
        assert!(!out.contains(input) && !err.contains(input));
    }
    Ok(out.trim_end().to_owned())
}

struct Folder(PathBuf);
impl Folder {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("tasks vault {}", cantus::new_record_id()?));
        for name in ["one", "two", "three"] {
            fs::create_dir_all(dir.join(name))?;
        }
        Ok(Self(dir))
    }
    fn path(&self, name: &str) -> Result<String> {
        Ok(self.0.join(name).to_str().ok_or("path")?.to_owned())
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn options_that_conflict_change_nothing() -> Result<()> {
    let folder = Folder::new()?;
    let (one, kit) = (folder.0.join("one"), folder.path("kit")?);
    for args in [
        vec!["init"],
        vec!["init", "--device-only", "--kit-out", &kit],
        vec!["init", "--kit-out", &kit, "--device-only"],
        vec!["passkeys"],
        vec!["--user", "alice", "list"],
        vec!["connect", "127.0.0.1:1", "00"],
        vec!["confirm-kit"],
    ] {
        tasks(&one, &args, 2, None)?;
    }
    let inside = folder.path("one/kit")?;
    tasks(&one, &["init", "--kit-out", &inside], 1, None)?;
    #[cfg(not(windows))]
    tasks(&one, &["init", "--device-only"], 1, None)?;
    assert_eq!(fs::read_dir(&one)?.count(), 0);
    assert!(!folder.0.join("kit").exists());
    Ok(())
}

#[test]
#[cfg(windows)]
fn tasks_without_an_account() -> Result<()> {
    const PASSPHRASE: &str = "synthetic archive passphrase";
    let folder = Folder::new()?;
    let (one, two, three) = (
        folder.0.join("one"),
        folder.0.join("two"),
        folder.0.join("three"),
    );
    let run = |args: &[&str]| tasks(&one, args, 0, None);
    let (first, second) = (folder.path("first")?, folder.path("second")?);
    run(&["init", "--kit-out", &first])?;
    let id = run(&["add", "Private note", "--priority", "3"])?;
    let list = run(&["list"])?;
    assert!(list.contains(&id) && list.contains("Private note"));
    run(&["describe", &id, "Nobody signs in"])?;
    run(&["complete", &id])?;
    assert_eq!(run(&["list"])?, "No tasks.");
    run(&["trash", &id])?;
    run(&["restore", &id])?;
    assert!(run(&["status"])?.contains("Vault kit: Saved"));
    tasks(&one, &["init", "--device-only"], 1, None)?;
    let watched = tasks(&one, &["watch"], 0, Some("add Watched"))?;
    assert!(watched.contains("Watched"));

    let old = fs::read_to_string(&first)?.trim().to_owned();
    tasks(&one, &["check-kit"], 0, Some(&old))?;
    run(&["replace-kit", "--kit-out", &second])?;
    tasks(&one, &["check-kit"], 4, Some(&old))?;
    let current = fs::read_to_string(&second)?.trim().to_owned();
    let third = folder.path("third")?;
    tasks(&one, &["recover", "--kit-out", &third], 2, None)?;
    tasks(&one, &["recover", "--kit-out", &third], 4, Some(&old))?;
    tasks(&one, &["recover", "--kit-out", &third], 0, Some(&current))?;
    let all = run(&["list", "--all"])?;
    assert!(all.contains("Nobody signs in") && all.contains("Watched"));

    let archive = folder.path("archive")?;
    tasks(&one, &["backup", &archive], 0, Some(PASSPHRASE))?;
    let restore = ["restore-backup", &archive, "--device-only"];
    tasks(&two, &restore, 0, Some(PASSPHRASE))?;
    assert_eq!(tasks(&two, &["list", "--all"], 0, None)?, all);
    assert!(tasks(&two, &["status"], 0, None)?.contains("Vault kit: None"));
    tasks(&three, &["init", "--device-only"], 0, None)?;
    tasks(&three, &["import-backup", &archive], 0, Some(PASSPHRASE))?;
    assert_eq!(tasks(&three, &["list", "--all"], 0, None)?, all);
    Ok(())
}
