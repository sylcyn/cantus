//! A vault-only app must not contain the account crates. Checked from a project of its own, because
//! this workspace turns every feature on.
#![cfg(feature = "vault")]
use std::{error::Error, fs, path::Path, process::Command};

fn packages(features: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let facade = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = std::env::temp_dir().join(format!("cantus-tree-{}", cantus::new_record_id()?));
    fs::create_dir_all(dir.join("src"))?;
    fs::write(dir.join("src/lib.rs"), "")?;
    fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"vault-consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [workspace]\n[dependencies]\n\
             cantus = {{ path = {:?}, default-features = false, features = [{features}] }}\n",
            facade.display().to_string()
        ),
    )?;
    fs::copy(facade.join("../../Cargo.lock"), dir.join("Cargo.lock"))?;
    let tree = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "-e",
            "normal,build",
            "--prefix",
            "none",
        ])
        .current_dir(&dir)
        .output()?;
    fs::remove_dir_all(dir)?;
    if !tree.status.success() {
        return Err(String::from_utf8_lossy(&tree.stderr).into());
    }
    let tree = String::from_utf8(tree.stdout)?;
    let name = |line: &str| line.split(' ').next().unwrap_or_default().to_owned();
    Ok(tree.lines().map(name).collect())
}

#[test]
fn vault_apps_do_not_contain_account_crates() -> Result<(), Box<dyn Error>> {
    const ACCOUNTS: [&str; 5] = [
        "cantus-clef",
        "cantus-echo",
        "cantus-keysig",
        "cantus-score",
        "passkey-auth",
    ];
    for features in ["\"vault\"", "\"windows-protection\""] {
        let found = packages(features)?;
        for needed in ["cantus", "cantus-tonic", "cantus-fermata", "cantus-cadence"] {
            assert!(found.iter().any(|name| name == needed), "{needed}");
        }
        for name in &found {
            assert!(!ACCOUNTS.contains(&&**name), "{features} pulls in {name}");
            assert!(
                !name.contains("webauthn") && !name.contains("passkey"),
                "{name}"
            );
        }
    }
    // Shows that the check can fail.
    let control = packages("\"vault\", \"identity\"")?;
    assert!(control.iter().any(|name| name == "cantus-clef"));
    Ok(())
}
