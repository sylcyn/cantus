//! Run with `cargo run --locked -p cantus --example local_workspace`.
//! Supply an unused path and enable `sqlite` for a disposable local database.
//! All identifiers and credentials in this example are synthetic.
use cantus::{
    Cantus, ConflictPolicy, Credentials, DeviceId, Error, FieldValue, RecordId, RecoveryKit,
};

fn credentials() -> Result<Credentials, Error> {
    Credentials::new("alice", "Synthetic!Tasks57")
}

fn main() -> Result<(), Error> {
    let config = Cantus::local("org.example.tasks").device(DeviceId::from_bytes([1; 16]));
    let config = match std::env::args_os().nth(1) {
        Some(path) => config.sqlite(path),
        None => config,
    };
    let id = RecordId::from_bytes([2; 16]);
    let (mut app, kit) = config.create(credentials()?)?;
    // A real app shows this text once, then asks the user to type it back.
    let typed = kit.to_printable();
    app.confirm_recovery_kit(&RecoveryKit::parse(typed)?)?;
    let mut session = app.login(credentials()?)?;
    let task = FieldValue::Text("Reopen this task".into());
    session.set_field(
        id,
        "tasks",
        "name",
        task.clone(),
        ConflictPolicy::LastWriteWins,
    )?;
    session.lock();
    drop(app);

    let mut reopened = config.open()?;
    let session = reopened.login(credentials()?)?;
    assert_eq!(session.field(id, "name")?, Some(task));
    session.lock();
    println!("Task survived lock and reopen.");
    Ok(())
}
