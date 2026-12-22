//! Exercise the installed command boundary in a new process for every operation.
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "Synthetic!Tasks57";

pub struct Workspace(pub PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Workspace {
    pub fn run(&self, args: &[&str], code: i32) -> Result<String> {
        self.script(args, code, "")
    }
    pub fn script(&self, args: &[&str], code: i32, commands: &str) -> Result<String> {
        let password = if code == 4 { "Incorrect!53" } else { PASSWORD };
        self.script_as(password, args, code, commands)
    }
    pub fn script_as(
        &self,
        password: &str,
        args: &[&str],
        code: i32,
        commands: &str,
    ) -> Result<String> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_cantus-tasks"))
            .arg("--workspace")
            .arg(&self.0)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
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
