//! `cantus-echo` CLI — Standalone blind identity node and encrypted sync relay executable.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cantus_clef::adapters::migrations::{MIGRATION_COMPONENT, MIGRATIONS};
use cantus_clef::adapters::sqlite::migrations::inspect_component_migrations;
use cantus_echo::{
    ECHO_MIGRATION_COMPONENT, ECHO_MIGRATIONS, EchoConfig, EchoKeyBundle, EchoRelayStore,
    EchoServer,
};
use cantus_fermata::Argon2Params;
use cantus_tonic::{OctaveId, OpusId};

const DEFAULT_INVITE_TTL_SECS: u64 = 24 * 60 * 60;

fn print_usage() {
    let info = cantus_tonic::version_info();
    println!(
        "cantus-echo {info}\n\n\
         USAGE:\n  \
           cantus-echo --version | -V\n  \
           cantus-echo init-config [--out cantus-echo.toml]\n  \
           cantus-echo serve [--config <toml>] [--bind 127.0.0.1:7443] [--db <path>] [--keys <path>] [--key-passphrase-env <VAR>] [--passkey-domain <domain>] [--allow-plaintext-dev]\n  \
           cantus-echo mint-invite --db <path> [--opus <hex>] [--octave <hex>] [--ttl-secs 86400]\n  \
           cantus-echo migrate-status --db <path>"
    );
}

fn next_flag_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx + 1)
        .cloned()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn cmd_init_config(args: &[String]) -> Result<(), String> {
    let mut out_path = PathBuf::from("cantus-echo.toml");
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out_path = PathBuf::from(next_flag_value(args, i, "--out")?);
                i += 2;
            }
            other => return Err(format!("unknown flag for init-config: {other}")),
        }
    }
    let toml = EchoConfig::default().to_toml_string();
    std::fs::write(&out_path, toml)
        .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
    println!("Wrote starter configuration to {}", out_path.display());
    Ok(())
}

/// Without a key file the authority key, TOTP seal key and `OPAQUE` setup are regenerated on
/// every start, which would silently break every login stored in a persistent database.
fn require_key_file_for_persistent_db(cfg: &EchoConfig) -> Result<(), String> {
    if let (Some(db), None) = (&cfg.db_path, &cfg.key_file) {
        return Err(format!(
            "the persistent database {} needs a persistent key file: pass --keys <path> (or set \
             key_file in the config); without one every password, TOTP and recovery code login \
             stops working after a restart",
            db.display()
        ));
    }
    Ok(())
}

fn load_keys(path: &Path, passphrase_env: Option<&str>) -> Result<EchoKeyBundle, String> {
    let Some(name) = passphrase_env else {
        eprintln!(
            "warning: loading unsealed echo key bundle from {} (protected only by OS file permissions); \
             pass --key-passphrase-env <VAR> to encrypt keys at rest with Argon2id + Fermata",
            path.display()
        );
        return EchoKeyBundle::load_or_create_unsealed(path).map_err(|e| e.to_string());
    };
    let pass =
        std::env::var(name).map_err(|_| format!("passphrase env var '{name}' is not set"))?;
    EchoKeyBundle::load_or_create_sealed(path, pass.as_bytes(), Argon2Params::INTERACTIVE)
        .map_err(|e| e.to_string())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut config_path: Option<PathBuf> = None;
    let mut bind_override: Option<String> = None;
    let mut db_override: Option<PathBuf> = None;
    let mut keys_override: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut allow_plaintext_dev: Option<bool> = None;
    let mut passkey_domain: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                config_path = Some(PathBuf::from(next_flag_value(args, i, "--config")?));
                i += 2;
            }
            "--bind" => {
                bind_override = Some(next_flag_value(args, i, "--bind")?);
                i += 2;
            }
            "--db" => {
                db_override = Some(PathBuf::from(next_flag_value(args, i, "--db")?));
                i += 2;
            }
            "--keys" => {
                keys_override = Some(PathBuf::from(next_flag_value(args, i, "--keys")?));
                i += 2;
            }
            "--key-passphrase-env" => {
                passphrase_env = Some(next_flag_value(args, i, "--key-passphrase-env")?);
                i += 2;
            }
            "--passkey-domain" => {
                passkey_domain = Some(next_flag_value(args, i, "--passkey-domain")?);
                i += 2;
            }
            "--allow-plaintext-dev" => {
                allow_plaintext_dev = Some(true);
                i += 1;
            }
            other => return Err(format!("unknown flag for serve: {other}")),
        }
    }

    let mut cfg = if let Some(ref path) = config_path {
        EchoConfig::from_toml_file(path).map_err(|e| e.to_string())?
    } else {
        EchoConfig {
            db_path: None,
            key_file: None,
            ..EchoConfig::default()
        }
    };

    if let Some(bind) = bind_override {
        cfg.bind = bind;
    }
    if let Some(db) = db_override {
        cfg.db_path = Some(db);
    }
    if let Some(keys) = keys_override {
        cfg.key_file = Some(keys);
    }
    if passkey_domain.is_some() {
        cfg.passkey_domain = passkey_domain;
    }
    if let Some(plain) = allow_plaintext_dev {
        cfg.allow_plaintext_dev = plain;
    }
    require_key_file_for_persistent_db(&cfg)?;

    let mut builder = EchoServer::builder().with_config(&cfg);
    if let Some(ref key_path) = cfg.key_file {
        builder = builder.with_key_bundle(load_keys(key_path, passphrase_env.as_deref())?);
    }

    let server = builder.start().map_err(|e| e.to_string())?;
    let info = cantus_tonic::version_info();
    println!(
        "cantus-echo {info} listening on {} (security={:?}, node_key={}, authority_key={})",
        server.local_addr(),
        server.security(),
        server.node_verifying_key().key_id(),
        server.authority_verifying_key().key_id(),
    );
    // Clients pin the whole public key. The fingerprint above cannot stand in for it.
    println!(
        "client pin: {}",
        hex(server.node_verifying_key().as_bytes())
    );
    let handle = server.shutdown_handle();
    while !handle.is_triggered() {
        if server.accept_loop_finished() {
            return Err("accept loop terminated unexpectedly".to_owned());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Mints a single-use registration invite straight into the echo database and prints it once.
/// A running server sharing that database accepts it immediately; an invite for an `Opus` or
/// `Octave` that does not exist yet creates it when the invited user registers.
fn cmd_mint_invite(args: &[String]) -> Result<(), String> {
    let mut db_path: Option<PathBuf> = None;
    let mut opus_id = OpusId::DEFAULT;
    let mut octave_id = OctaveId::DEFAULT;
    let mut ttl_secs = DEFAULT_INVITE_TTL_SECS;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => {
                db_path = Some(PathBuf::from(next_flag_value(args, i, "--db")?));
                i += 2;
            }
            "--opus" => {
                opus_id = OpusId::from_hex(&next_flag_value(args, i, "--opus")?)
                    .map_err(|_| "--opus expects 32 hex characters".to_owned())?;
                i += 2;
            }
            "--octave" => {
                octave_id = OctaveId::from_hex(&next_flag_value(args, i, "--octave")?)
                    .map_err(|_| "--octave expects 32 hex characters".to_owned())?;
                i += 2;
            }
            "--ttl-secs" => {
                ttl_secs = next_flag_value(args, i, "--ttl-secs")?
                    .parse::<u64>()
                    .ok()
                    .filter(|secs| *secs > 0)
                    .ok_or_else(|| "--ttl-secs expects a positive integer".to_owned())?;
                i += 2;
            }
            other => return Err(format!("unknown flag for mint-invite: {other}")),
        }
    }
    let path = db_path.ok_or_else(|| "mint-invite requires --db <path>".to_owned())?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or_else(|| "system clock is before the Unix epoch".to_owned())?;

    let shared = EchoRelayStore::open_file_connection(&path).map_err(|e| e.to_string())?;
    let clef_store =
        cantus_clef::SqliteClefStore::from_shared(shared).map_err(|e| e.to_string())?;
    let relay = EchoRelayStore::attach(&clef_store).map_err(|e| e.to_string())?;
    let token = relay
        .mint_registration_invite(opus_id, octave_id, now_ms, ttl_secs.saturating_mul(1_000))
        .map_err(|e| e.to_string())?;
    println!("{}", hex(&token));
    eprintln!(
        "single-use invite for opus {opus_id} octave {octave_id}, valid {ttl_secs}s; it is not stored and cannot be shown again"
    );
    Ok(())
}

fn cmd_migrate_status(args: &[String]) -> Result<(), String> {
    let mut db_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => {
                db_path = Some(PathBuf::from(next_flag_value(args, i, "--db")?));
                i += 2;
            }
            other => return Err(format!("unknown flag for migrate-status: {other}")),
        }
    }
    let path = db_path.ok_or_else(|| "migrate-status requires --db <path>".to_owned())?;
    let shared = EchoRelayStore::open_file_connection(&path).map_err(|e| e.to_string())?;
    let conn = shared
        .lock()
        .map_err(|_| "sqlite lock poisoned".to_owned())?;
    for report in inspect_component_migrations(&conn, MIGRATION_COMPONENT, MIGRATIONS)
        .map_err(|e| e.to_string())?
    {
        println!("{report}");
    }
    for report in inspect_component_migrations(&conn, ECHO_MIGRATION_COMPONENT, ECHO_MIGRATIONS)
        .map_err(|e| e.to_string())?
    {
        println!("{report}");
    }
    drop(conn);
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("cantus-echo {}", cantus_tonic::version_info());
        return ExitCode::SUCCESS;
    }

    let result = match args[0].as_str() {
        "init-config" => cmd_init_config(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "mint-invite" => cmd_mint_invite(&args[1..]),
        "migrate-status" => cmd_migrate_status(&args[1..]),
        other => Err(format!("unknown command '{other}' (run with --help)")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
