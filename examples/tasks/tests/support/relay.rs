//! A disposable invite-only relay and two devices signed in to it.
use crate::support::{Result, Workspace};
use cantus::{OctaveId, OpusId};
use cantus_echo::{EchoConfig, EchoKeyBundle, EchoServer, RegistrationPolicy};
use cantus_fermata::Argon2Params;
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn directory() -> Result<Workspace> {
    let path = std::env::temp_dir().join(format!("devices-{}", cantus::new_record_id()?));
    fs::create_dir(&path)?;
    Ok(Workspace(path))
}
pub fn start(dir: &Path) -> Result<EchoServer> {
    let path = dir.join("echo.keys");
    let keys = EchoKeyBundle::load_or_create_sealed(
        &path,
        b"Synthetic!Server74",
        Argon2Params::MIN_PRODUCTION,
    )?;
    let cfg = EchoConfig {
        bind: "127.0.0.1:0".into(),
        db_path: Some(dir.join("relay.sqlite")),
        key_file: Some(path),
        allow_plaintext_dev: false,
        registration_policy: RegistrationPolicy::InviteOnly,
        ..EchoConfig::default()
    };
    Ok(EchoServer::builder()
        .with_config(&cfg)
        .with_key_bundle(keys)
        .with_argon2_params(Argon2Params::MIN_PRODUCTION)
        .start()?)
}
pub fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}
pub fn setup(server: &EchoServer, a: &Workspace, b: &Workspace) -> Result<String> {
    let kit = directory()?;
    let pin = enrol(server, a, &kit.0.join("recovery"))?;
    b.run(&["connect", &server.local_addr().to_string(), &pin], 0)?;
    Ok(pin)
}
/// Create the account from one device and save its recovery file at `kit`.
pub fn enrol(server: &EchoServer, a: &Workspace, kit: &Path) -> Result<String> {
    server.clef().bootstrap_default_workspace(now()?)?;
    let invite = server.issue_registration_invite(OpusId::DEFAULT, OctaveId::DEFAULT, 120_000)?;
    let addr = server.local_addr().to_string();
    let pin = hex(server.node_verifying_key().as_bytes());
    let output = a.script(
        &[
            "connect",
            &addr,
            &pin,
            "--register",
            "--kit-out",
            kit.to_str().ok_or("path")?,
        ],
        0,
        &format!("{}\n", hex(&invite)),
    )?;
    assert!(!output.contains(&hex(&invite)));
    Ok(pin)
}
pub fn sync(client: &Workspace, addr: &str, pin: &str) -> Result<()> {
    let out = client.run(&["sync", addr, pin], 0)?;
    assert!(
        out.contains("skipped=0 rejected=0 quarantined=0 retry_failures=0 more_pending=false"),
        "{out}"
    );
    assert!(!out.contains("private"));
    Ok(())
}
