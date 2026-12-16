//! `cantus-broker` CLI — Standalone blind identity node and encrypted sync relay executable.

use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use cantus_broker::{
    BROKER_MIGRATION_COMPONENT, BROKER_MIGRATIONS, BrokerRelayStore, BrokerServer,
};
use cantus_clef::adapters::migrations::{MIGRATION_COMPONENT, MIGRATIONS};
use cantus_clef::adapters::sqlite::migrations::inspect_component_migrations;

fn print_usage() {
    let info = cantus_core::version_info();
    println!(
        "cantus-broker {info}\n\n\
         USAGE:\n  \
           cantus-broker --version | -V\n  \
           cantus-broker serve [--bind 127.0.0.1:7443] [--db <path>] [--allow-plaintext-dev]\n  \
           cantus-broker migrate-status --db <path>"
    );
}

fn next_flag_value(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx + 1)
        .cloned()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut bind_addr = "127.0.0.1:7443".to_owned();
    let mut db_path: Option<PathBuf> = None;
    let mut allow_plaintext_dev = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                bind_addr = next_flag_value(args, i, "--bind")?;
                i += 2;
            }
            "--db" => {
                db_path = Some(PathBuf::from(next_flag_value(args, i, "--db")?));
                i += 2;
            }
            "--allow-plaintext-dev" => {
                allow_plaintext_dev = true;
                i += 1;
            }
            other => return Err(format!("unknown flag for serve: {other}")),
        }
    }

    let mut builder = BrokerServer::builder()
        .bind(bind_addr)
        .allow_plaintext_dev(allow_plaintext_dev);
    if let Some(path) = db_path {
        builder = builder.with_sqlite_file(path);
    } else {
        builder = builder.with_sqlite_in_memory();
    }

    let server = builder.start().map_err(|e| e.to_string())?;
    let info = cantus_core::version_info();
    println!(
        "cantus-broker {info} listening on {} (security={:?})",
        server.local_addr(),
        server.security()
    );
    loop {
        thread::sleep(Duration::from_secs(3_600));
    }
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
