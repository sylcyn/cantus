//! Restore an archive into a new local account.
use crate::{
    Cantus, Config, Credentials, Error, Protection, RecoveryKit,
    config::Adapter,
    data::archive::{Staging, empty_folder, open, publish_alone},
};
use cantus_tonic::SecretBytes;
use std::path::Path;

impl Cantus {
    /// Restore into an existing empty directory with a fresh device and new local login.
    /// Publish the closed database only after reopening and decrypting its records.
    /// This creates a new account, so it returns that account's kit with the record count.
    pub fn restore_into_empty(
        mut config: Config,
        archive: &Path,
        protection: Protection,
        login: Credentials,
    ) -> Result<(u64, RecoveryKit), Error> {
        let Adapter::Sqlite(path) = &config.adapter else {
            return Err(Error::UnsupportedOperation);
        };
        let target = path.clone();
        let dir = empty_folder(&target)?;
        let archive = open((config.opus, config.octave), archive)?;
        let count = archive.1.record_count;
        let temp = Staging(dir.join(format!(".restore-{}", crate::new_record_id()?)));
        config = config.local_sqlite(&temp.0)?;
        let copy = || Credentials {
            user: login.user.clone(),
            password: SecretBytes::from_vec(login.password.as_slice().to_vec()),
        };
        let kit = {
            let (mut app, kit) = config.create(copy())?;
            app.login(copy())?.data()?.fill(&archive, &protection)?;
            kit
        };
        config.open()?.login(login)?.data()?.verify_records(count)?;
        publish_alone(&temp, dir, &target)?;
        drop(protection);
        Ok((count, kit))
    }
}
