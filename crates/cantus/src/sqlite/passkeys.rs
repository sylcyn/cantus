use super::{Authority, Disk, Write, locked, wrapping_key};
use crate::{
    Config, Credentials, Error,
    app::{
        passkeys::{Change, Entry, Material, Registry, check_owner},
        unlock,
    },
};
use cantus_clef::ClefStore;
use cantus_tonic::SecretBytes;
use rusqlite::params;

impl Disk {
    pub(crate) fn methods(&self) -> Result<Registry, Error> {
        let shared = self.clef.shared_connection();
        let conn = locked(&shared)?;
        let revision = conn.query_row(
            "SELECT method_revision FROM cantus_local WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        let mut query = conn
            .prepare("SELECT label,credential,domain,salt,sealed FROM cantus_passkeys LIMIT 33")?;
        let entries = query
            .query_map([], |r| {
                Ok(Entry {
                    label: r.get(0)?,
                    id: r.get(1)?,
                    domain: r.get(2)?,
                    salt: r.get(3)?,
                    sealed: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if entries.len() > 32
            || entries.iter().any(|e| {
                e.id.is_empty()
                    || e.id.len() > 1023
                    || e.label.len() > 64
                    || e.label.chars().any(char::is_control)
            })
        {
            return Err(Error::UnsupportedLayout);
        }
        Ok(Registry { revision, entries })
    }

    // Serialize only the final write. Never keep the database locked during
    // user interaction. The same revision is advanced on authority resealing.
    pub(crate) fn commit_methods(&self, revision: i64, change: &Change) -> Result<(), Error> {
        let write = Write::begin(self.clef.shared_connection())?;
        {
            let db = locked(&write.0)?;
            let updated = db.execute(
                "UPDATE cantus_local SET method_revision=method_revision+1
                 WHERE singleton=1 AND method_revision=?1",
                [revision],
            )?;
            if updated != 1 {
                return Err(Error::StaleRevision);
            }
            let changed = match change {
                Change::Add(e) => db.execute(
                    "INSERT INTO cantus_passkeys(label,credential,domain,salt,sealed)
                     VALUES (?1,?2,?3,?4,?5)",
                    params![e.label, e.id, e.domain, e.salt, e.sealed],
                )?,
                Change::Remove(id) => {
                    db.execute("DELETE FROM cantus_passkeys WHERE credential=?1", [id])?
                }
                Change::Refresh(id, sealed) => db.execute(
                    "UPDATE cantus_passkeys SET sealed=?2 WHERE credential=?1",
                    params![id, sealed],
                )?,
            };
            if changed != 1 {
                return Err(Error::StaleRevision);
            }
        }
        write.commit()
    }

    pub(crate) fn reauthenticate(
        &self,
        c: &Config,
        login: &Credentials,
        now: u64,
    ) -> Result<Material, Error> {
        let row = self.row(c)?;
        let (_, key) = wrapping_key(c, login, row.salt)?;
        let authority = Authority::open(c, &row, &key)?;
        let service = authority.service(c, &login.user, self.clef.clone())?;
        let (master, claims) = unlock(c, &service, login, now)?;
        Ok(Material {
            master,
            user: claims.user_id,
            authority: authority.0,
        })
    }

    pub(crate) fn validate_material(
        &self,
        c: &Config,
        m: &Material,
        now: u64,
    ) -> Result<(), Error> {
        let user = self
            .clef
            .get_user(m.user)?
            .ok_or(Error::AuthenticationFailed)?;
        let authority = Authority(SecretBytes::from_vec(m.authority.as_slice().to_vec()));
        let service =
            authority.service_for_hash(c, user.username_lookup_hash, self.clef.clone())?;
        check_owner(c, &service, m.user, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Cantus,
        sqlite::{Staging, create},
    };

    #[test]
    fn stale_removal_and_interrupted_activation_are_atomic() -> Result<(), Error> {
        let path = std::env::temp_dir().join(format!("passkeys-{}.db", crate::new_record_id()?));
        let _cleanup = Staging(path.clone());
        let c = Cantus::local("org.test").local_sqlite(&path)?;
        let login = Credentials::new("alice", "Synthetic!Recovery91")?;
        let _kit = create(&path, &c, &login)?;
        let first = Disk::load(&path, &c)?;
        let second = Disk::load(&path, &c)?;
        let pending = second.methods()?.revision;
        let add = |n: u8| {
            Change::Add(Entry {
                label: format!("test-{n}"),
                domain: "tasks.test".into(),
                id: vec![n],
                salt: [0; 32],
                sealed: vec![n],
            })
        };
        first.commit_methods(pending, &add(1))?;
        assert!(matches!(
            second.commit_methods(pending, &Change::Remove(vec![1])),
            Err(Error::StaleRevision)
        ));

        let before = first.methods()?.revision;
        locked(&first.clef.shared_connection())?.execute_batch(
            "CREATE TEMP TRIGGER interrupt_activation BEFORE INSERT ON cantus_passkeys
             BEGIN SELECT RAISE(ABORT, 'test interruption'); END;",
        )?;
        assert!(first.commit_methods(before, &add(2)).is_err());
        let persisted = second.methods()?;
        assert_eq!(persisted.revision, before);
        assert_eq!(persisted.entries.len(), 1);
        assert_eq!(persisted.entries[0].id, [1]);
        second.login(&c, &login, (c.clock)()?)?;
        second.commit_methods(before, &Change::Remove(vec![1]))?;
        assert!(matches!(
            first.commit_methods(before, &Change::Refresh(vec![1], vec![9])),
            Err(Error::StaleRevision)
        ));
        assert!(first.methods()?.entries.is_empty());
        Ok(())
    }

    #[test]
    fn recovery_removes_passkeys_with_the_password_or_not_at_all() -> Result<(), Error> {
        let dir = std::env::temp_dir().join(format!("recover-{}", crate::new_record_id()?));
        std::fs::create_dir(&dir)?;
        let _cleanup = Dir(dir.clone());
        let path = dir.join("a.db");
        let c = Cantus::local("org.test").local_sqlite(&path)?;
        let old = Credentials::new("alice", "Synthetic!Recovery91")?;
        let new = Credentials::new("alice", "Replacement!Recovery47")?;
        let kit = create(&path, &c, &old)?;
        let disk = Disk::load(&path, &c)?;
        // A second open app, so closing one does not tidy the files.
        let other = Disk::load(&path, &c)?;
        let sealed = [0xa7; 64];
        let entry = Entry {
            label: "stolen".into(),
            domain: "tasks.test".into(),
            id: vec![1],
            salt: [0; 32],
            sealed: sealed.to_vec(),
        };
        disk.commit_methods(disk.methods()?.revision, &Change::Add(entry))?;
        let stored = || -> Result<bool, Error> {
            let mut hit = false;
            for file in std::fs::read_dir(&dir)? {
                let path = file?.path();
                // The shared-memory index holds no content and stays locked on Windows.
                if !path.to_string_lossy().ends_with("-shm") {
                    hit |= std::fs::read(path)?.windows(64).any(|w| w == sealed);
                }
            }
            Ok(hit)
        };
        assert!(stored()?);

        let sql = |text: &str| -> Result<(), Error> {
            Ok(locked(&disk.clef.shared_connection())?.execute_batch(text)?)
        };
        sql("CREATE TEMP TRIGGER interrupt BEFORE UPDATE ON cantus_local
             BEGIN SELECT RAISE(ABORT, 'test interruption'); END;")?;
        assert!(disk.recover(&c, &kit, &new).is_err());
        assert_eq!(other.methods()?.entries.len(), 1);
        disk.login(&c, &old, (c.clock)()?)?;
        sql("DROP TRIGGER interrupt;")?;

        // A sign-in that started before the recovery can't finish or bring the passkey back.
        let started = other.methods()?;
        let _next = disk.recover(&c, &kit, &new)?;
        assert!(other.methods()?.entries.is_empty());
        assert!(matches!(
            other.commit_methods(started.revision, &Change::Refresh(vec![1], vec![9])),
            Err(Error::StaleRevision)
        ));
        assert!(!stored()?);
        Ok(())
    }

    struct Dir(std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
