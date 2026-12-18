//! `cantus-broker` CLI — Standalone blind identity node and encrypted sync relay executable.

use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use cantus_broker::{
    BROKER_MIGRATION_COMPONENT, BROKER_MIGRATIONS, BrokerConfig, BrokerKeyBundle, BrokerRelayStore,
    BrokerServer,
};
use cantus_clef::adapters::migrations::{MIGRATION_COMPONENT, MIGRATIONS};
use cantus_clef::adapters::sqlite::migrations::inspect_component_migrations;
use cantus_fermata::Argon2Params;

fn print_usage() {
    let info = cantus_core::version_info();
    println!(
        "cantus-broker {info}\n\n\
         USAGE:\n  \
           cantus-broker --version | -V\n  \
           cantus-broker init-config [--out cantus-broker.toml]\n  \
           cantus-broker serve [--config <toml>] [--bind 127.0.0.1:7443] [--db <path>] [--keys <path>] [--key-passphrase-env <VAR>] [--allow-plaintext-dev]\n  \
           cantus-broker migrate-status --db <path>"
    );
}

fn next_flag_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx + 1)
        .cloned()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn cmd_init_config(args: &[String]) -> Result<(), String> {
    let mut out_path = PathBuf::from("cantus-broker.toml");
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
    let toml = BrokerConfig::default().to_toml_string();
    std::fs::write(&out_path, toml)
        .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
    println!("Wrote starter configuration to {}", out_path.display());
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut config_path: Option<PathBuf> = None;
    let mut bind_override: Option<String> = None;
    let mut db_override: Option<PathBuf> = None;
    let mut keys_override: Option<PathBuf> = None;
    let mut passphrase_env: Option<String> = None;
    let mut allow_plaintext_dev: Option<bool> = None;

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
            "--allow-plaintext-dev" => {
                allow_plaintext_dev = Some(true);
                i += 1;
            }
            other => return Err(format!("unknown flag for serve: {other}")),
        }
    }

    let mut cfg = if let Some(ref path) = config_path {
        BrokerConfig::from_toml_file(path).map_err(|e| e.to_string())?
    } else {
        BrokerConfig {
            db_path: None,
            key_file: None,
            ..BrokerConfig::default()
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
    if let Some(plain) = allow_plaintext_dev {
        cfg.allow_plaintext_dev = plain;
    }

    let mut builder = BrokerServer::builder().with_config(&cfg);
    if let Some(ref key_path) = cfg.key_file {
        let bundle = if let Some(ref env_name) = passphrase_env {
            let pass = std::env::var(env_name)
                .map_err(|_| format!("passphrase env var '{env_name}' is not set"))?;
            BrokerKeyBundle::load_or_create_sealed(
                key_path,
                pass.as_bytes(),
                Argon2Params::INTERACTIVE,
            )
            .map_err(|e| e.to_string())?
        } else {
            eprintln!(
                "warning: loading unsealed broker key bundle from {} (protected only by OS file permissions); \
                 pass --key-passphrase-env <VAR> to encrypt keys at rest with Argon2id + Fermata",
                key_path.display()
            );
            BrokerKeyBundle::load_or_create_unsealed(key_path).map_err(|e| e.to_string())?
        };
        builder = builder.with_key_bundle(bundle);
    }

    let server = builder.start().map_err(|e| e.to_string())?;
    let info = cantus_core::version_info();
    println!(
        "cantus-broker {info} listening on {} (security={:?}, node_key={}, authority_key={})",
        server.local_addr(),
        server.security(),
        server.node_verifying_key().key_id(),
        server.authority_verifying_key().key_id(),
    );
    let handle = server.shutdown_handle();
    while !handle.is_triggered() {
        thread::sleep(Duration::from_millis(250));
    }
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
    let shared = BrokerRelayStore::open_file_connection(&path).map_err(|e| e.to_string())?;
    let conn = shared
        .lock()
        .map_err(|_| "sqlite lock poisoned".to_owned())?;
    for report in inspect_component_migrations(&conn, MIGRATION_COMPONENT, MIGRATIONS)
        .map_err(|e| e.to_string())?
    {
        println!("{report}");
    }
    for report in inspect_component_migrations(&conn, BROKER_MIGRATION_COMPONENT, BROKER_MIGRATIONS)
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
        println!("cantus-broker {}", cantus_core::version_info());
        return ExitCode::SUCCESS;
    }

    let result = match args[0].as_str() {
        "init-config" => cmd_init_config(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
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
