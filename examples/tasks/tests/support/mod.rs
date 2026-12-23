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
    /// Save a kit outside the workspace and verify neither stream contains it.
    pub fn issue(&self, args: &[&str], code: i32, input: &str) -> Result<(String, String)> {
        self.issue_as(PASSWORD, args, code, input)
    }
    pub fn issue_as(
        &self,
        password: &str,
        args: &[&str],
        code: i32,
        input: &str,
    ) -> Result<(String, String)> {
        let path = self
            .0
            .with_file_name(format!("kit-{}", cantus::new_record_id()?));
        let mut command = args.to_vec();
        command.extend(["--kit-out", path.to_str().ok_or("invalid path")?]);
        let out = self.script_as(password, &command, code, input)?;
        let kit = fs::read_to_string(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        }
        fs::remove_file(&path)?;
        if code == 0 {
            let _validated = cantus::RecoveryKit::parse(kit.trim())?;
            assert!(!out.contains(kit.trim()));
        } else {
            assert_eq!(kit.len(), 0);
        }
        Ok((out, kit))
    }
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
        let sent = child
            .stdin
            .take()
            .ok_or("no stdin")?
            .write_all(format!("{password}\n{commands}").as_bytes());
        // Some commands finish without reading their input.
        if let Err(e) = sent
            && e.kind() != std::io::ErrorKind::BrokenPipe
        {
            return Err(e.into());
        }
        let result = child.wait_with_output()?;
        let out = String::from_utf8(result.stdout)?;
        let err = String::from_utf8(result.stderr)?;
        for secret in [password, PASSWORD] {
            assert!(!out.contains(secret) && !err.contains(secret));
        }
        if matches!(args.first(), Some(&"recover" | &"confirm-kit")) && !commands.trim().is_empty()
        {
            assert!(!out.contains(commands.trim()) && !err.contains(commands.trim()));
        }
        assert_eq!(result.status.code(), Some(code), "{args:?} {err}");
        assert_eq!(err.is_empty(), code == 0);
        if code != 0 {
            assert_eq!(out, "");
        }
        Ok(out.trim_end_matches(['\r', '\n']).to_owned())
    }
}
