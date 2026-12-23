use super::{Binding, Replica};
use crate::{Config, Error, LocalIpcDescriptor, Session, VerifyingKey, app::Grant};
use cantus_clef::{IpcTokenScope, LocalIpcClient};
use std::time::Duration;

pub(crate) struct Broker {
    descriptor: LocalIpcDescriptor,
    authority: VerifyingKey,
}
impl Broker {
    fn grant(&self, c: &Config, now: u64) -> Result<Grant, Error> {
        if !matches!(&self.descriptor.scope,IpcTokenScope::App(name) if name==&c.namespace) {
            return Err(Error::Denied);
        }
        let client = LocalIpcClient::connect(&self.descriptor, Duration::from_secs(5))?;
        let grant = client.request_app_session(&c.namespace)?;
        grant
            .token
            .verify_for_scope(&self.authority, c.opus, c.octave, now)?;
        let claims = &grant.token.claims;
        if now >= claims.expires_at_ms {
            return Err(Error::Expired);
        }
        Ok(Grant {
            user: claims.user_id,
            expires: claims.expires_at_ms,
            key: grant.app_key.as_epoch_key()?,
        })
    }
    pub(crate) fn check(&self, c: &Config, expected: &Grant, now: u64) -> Result<(), Error> {
        let current = self.grant(c, now)?;
        if current.user != expected.user || current.key.key_id() != expected.key.key_id() {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
impl Replica {
    /// Attach with a single-app descriptor and trusted Clef authority. Check
    /// the broker again on each operation so lock and revocation take effect.
    pub fn attach_ipc(
        &mut self,
        descriptor: LocalIpcDescriptor,
        authority: VerifyingKey,
    ) -> Result<Session<'_>, Error> {
        let broker = Broker {
            descriptor,
            authority,
        };
        let grant = broker.grant(&self.config, (self.config.clock)()?)?;
        let previous = self.binding(3)?;
        let identity = [
            authority.as_bytes().as_slice(),
            grant.user.as_bytes(),
            grant.key.key_id().as_bytes(),
        ]
        .concat();
        self.bind(
            &Binding {
                version: 3,
                identity,
                salt: [0; 16],
                sealed: vec![],
            },
            previous.as_ref(),
        )?;
        let mut session = Session::new(&self.config, grant, self.records()?);
        session.profile = crate::SessionProfile::Ipc;
        session.broker = Some(broker);
        Ok(session)
    }
}
