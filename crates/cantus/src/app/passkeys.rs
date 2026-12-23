//! Local, password-authorized passkey management. Prompts never run under a store lock.
use super::{App, Grant, Records, unlock};
use crate::{Config, Credentials, Error, RecordId, Session, UserId, config::Adapter};
use cantus_clef::{
    ClefService, ClefStore, derive_passkey_prf_kek,
    webauthn::{Assertion, CREATE_TTL_MS, Credential, RelyingParty, TTL_MS, client_data},
};
use cantus_fermata::{
    EnvelopeContext, PaddingProfile, UserMasterKey, VaultEnvelope, VaultRecipient, kdf_derive_key,
    random_array,
};
use cantus_tonic::SecretBytes;

/// Enrolled methods, independent of the session profile and build capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInMethod {
    /// The account password.
    Password,
    /// A passkey identified by its user-facing label.
    Passkey(String),
}

/// The credential ID and unmodified CBOR returned by a registration prompt.
pub struct PasskeyCreation {
    /// Authenticator-assigned credential ID.
    pub id: Vec<u8>,
    /// Complete attestation object.
    pub attestation: Vec<u8>,
}

/// A signed assertion and its local secret. Never log or forward this response.
pub struct PasskeyResponse {
    /// Selected ID.
    pub id: Vec<u8>,
    /// Account handle returned by the provider.
    pub user: Vec<u8>,
    /// Full authenticator data, including signed extensions.
    pub data: Vec<u8>,
    /// DER signature.
    pub signature: Vec<u8>,
    /// Single 32-byte PRF result in zeroizing memory.
    pub prf: SecretBytes,
}

impl PasskeyResponse {
    pub(crate) fn secret(&self) -> Result<&[u8; 32], Error> {
        self.prf
            .as_slice()
            .try_into()
            .ok()
            .filter(|prf| *prf != &[0; 32])
            .ok_or(Error::MissingPrf)
    }
}

/// Trusted local platform boundary. Require resident ES256 credentials, user
/// verification, no identifying attestation and PRF support. Respect exclusions.
pub trait PasskeyPrompt {
    /// Register a new credential. Never replace an existing credential.
    fn create(
        &self,
        domain: &str,
        user: &[u8; 16],
        label: &str,
        json: &[u8],
        exclude: &[&[u8]],
    ) -> Result<PasskeyCreation, Error>;
    /// Sign the challenge and evaluate the PRF with the supplied input. Offer only the credentials
    /// in `allow`. When it is empty, let the user pick any passkey they have for `domain`.
    fn get(
        &self,
        domain: &str,
        allow: &[&[u8]],
        json: &[u8],
        salt: &[u8; 32],
    ) -> Result<PasskeyResponse, Error>;
}

#[derive(Default, Clone)]
pub(crate) struct Registry {
    pub revision: i64,
    pub entries: Vec<Entry>,
}

#[derive(Clone)]
pub(crate) struct Entry {
    pub label: String,
    pub domain: String,
    pub id: Vec<u8>,
    pub salt: [u8; 32],
    pub sealed: Vec<u8>,
}

pub(crate) enum Change {
    Add(Entry),
    Remove(Vec<u8>),
    Refresh(Vec<u8>, Vec<u8>),
}

pub(crate) struct Material {
    pub master: UserMasterKey,
    pub user: UserId,
    pub authority: SecretBytes,
}

impl Config {
    /// Set the stable domain that this app's passkeys belong to. For Echo accounts the relay must be
    /// configured with the same one.
    pub fn passkey_domain(mut self, domain: &str) -> Result<Self, Error> {
        RelyingParty::new(domain).map_err(|_| Error::InvalidScope)?;
        self.domain = Some(domain.to_owned());
        Ok(self)
    }

    pub(crate) fn rp(&self) -> Result<(&str, RelyingParty), Error> {
        let domain = self.domain.as_deref().ok_or(Error::InvalidScope)?;
        Ok((domain, RelyingParty::new(domain)?))
    }
}

impl Entry {
    fn context(&self, c: &Config) -> EnvelopeContext {
        let mut binding = Vec::new();
        for field in [
            c.scope().as_bytes(),
            self.domain.as_bytes(),
            self.label.as_bytes(),
            &self.id,
            &self.salt,
        ] {
            binding.extend_from_slice(&(field.len() as u64).to_be_bytes());
            binding.extend_from_slice(field);
        }
        let digest = kdf_derive_key("cantus.local.passkey.binding.v1", &binding);
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        EnvelopeContext {
            opus_id: c.opus,
            octave_id: c.octave,
            record_id: RecordId::from_bytes(id),
            version: 1,
        }
    }

    fn request(
        &self,
        c: &Config,
        rp: &RelyingParty,
        prompt: &dyn PasskeyPrompt,
        existing: Option<(Credential, Material)>,
    ) -> Result<(Vec<u8>, Material), Error> {
        let asked = (c.clock)()?;
        let pending = rp.authenticate(None, asked)?;
        let json = client_data("get", &self.domain, pending.challenge());
        let response = prompt.get(&self.domain, &[&self.id], json.as_bytes(), &self.salt)?;
        let answered = in_time(asked, (c.clock)()?, TTL_MS)?;
        let key = derive_passkey_prf_kek(response.secret()?)?;
        let ctx = self.context(c);
        // The registration binds the first assertion. A later assertion must
        // independently decrypt the same verification state and payload.
        let (mut credential, material) = if let Some(pair) = existing {
            pair
        } else {
            let raw = SecretBytes::from_vec(
                VaultEnvelope::open_with_epoch(&ctx, &self.sealed, &key)
                    .map_err(|_| Error::AuthenticationFailed)?,
            );
            let b = raw.as_slice();
            if b.len() < 130 {
                return Err(Error::AuthenticationFailed);
            }
            let owner = UserId::from_bytes(
                b[..16]
                    .try_into()
                    .map_err(|_| Error::AuthenticationFailed)?,
            );
            (
                rp.restore(
                    owner,
                    &self.id,
                    b[16..98]
                        .try_into()
                        .map_err(|_| Error::AuthenticationFailed)?,
                )?,
                Material {
                    user: owner,
                    master: UserMasterKey::from_bytes(SecretBytes::from_vec(b[98..130].to_vec()))?,
                    authority: SecretBytes::from_vec(b[130..].to_vec()),
                },
            )
        };
        pending
            .finish(
                &mut credential,
                &Assertion {
                    id: &response.id,
                    user_handle: &response.user,
                    client_data_json: json.as_bytes(),
                    authenticator_data: &response.data,
                    signature: &response.signature,
                },
                answered,
            )
            .map_err(|_| Error::AuthenticationFailed)?;
        let mut raw = SecretBytes::zeroed(130 + material.authority.len());
        let b = raw.as_mut_slice();
        b[..16].copy_from_slice(material.user.as_bytes());
        b[16..98].copy_from_slice(&credential.verification_state());
        b[98..130].copy_from_slice(material.master.as_bytes());
        b[130..].copy_from_slice(material.authority.as_slice());
        let sealed = VaultEnvelope::seal(
            &ctx,
            raw.as_slice(),
            &[VaultRecipient::Epoch(&key)],
            PaddingProfile::Bucket256,
        )?;
        Ok((sealed, material))
    }
}

pub(crate) fn check_owner<S: ClefStore>(
    c: &Config,
    service: &ClefService<S>,
    owner: UserId,
    now: u64,
) -> Result<(), Error> {
    let u = service
        .store()
        .get_user(owner)?
        .ok_or(Error::AuthenticationFailed)?;
    let opus = service
        .store()
        .get_opus(c.opus)?
        .ok_or(Error::AuthenticationFailed)?;
    if u.disabled
        || u.opus_id != c.opus
        || u.octave_id != c.octave
        || now < u.min_token_issued_at_ms
        || service.store().get_totp_credential(owner)?.is_some()
        || opus.authority_verifying_key != service.authority_verifying_key()
    {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

impl App {
    fn registry(&self) -> Result<Registry, Error> {
        match &self.config.adapter {
            Adapter::Memory(store) => Ok(store
                .0
                .get()
                .ok_or(Error::MissingStore)?
                .methods
                .borrow()
                .clone()),
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => self.disk.as_ref().ok_or(Error::MissingStore)?.methods(),
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        }
    }

    fn commit_methods(&self, revision: i64, change: Change) -> Result<(), Error> {
        match &self.config.adapter {
            Adapter::Memory(store) => {
                let mut current = store
                    .0
                    .get()
                    .ok_or(Error::MissingStore)?
                    .methods
                    .borrow_mut();
                if current.revision != revision {
                    return Err(Error::StaleRevision);
                }
                match change {
                    Change::Add(entry) => current.entries.push(entry),
                    Change::Remove(id) => current.entries.retain(|entry| entry.id != id),
                    Change::Refresh(id, sealed) => {
                        current
                            .entries
                            .iter_mut()
                            .find(|entry| entry.id == id)
                            .ok_or(Error::StaleRevision)?
                            .sealed = sealed;
                    }
                }
                current.revision += 1;
                Ok(())
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => self
                .disk
                .as_ref()
                .ok_or(Error::MissingStore)?
                .commit_methods(revision, &change),
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        }
    }

    fn reauthenticate(&self, login: &Credentials, now: u64) -> Result<Material, Error> {
        match &self.config.adapter {
            Adapter::Memory(store) => {
                let memory = store.0.get().ok_or(Error::MissingStore)?;
                let (master, claims) = unlock(&self.config, &memory.clef, login, now)?;
                Ok(Material {
                    master,
                    user: claims.user_id,
                    authority: SecretBytes::zeroed(0),
                })
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => self
                .disk
                .as_ref()
                .ok_or(Error::MissingStore)?
                .reauthenticate(&self.config, login, now),
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        }
    }

    fn validate_material(&self, m: &Material, now: u64) -> Result<Records<'_>, Error> {
        match &self.config.adapter {
            Adapter::Memory(store) => {
                let memory = store.0.get().ok_or(Error::MissingStore)?;
                if memory.user != m.user || !m.authority.is_empty() {
                    return Err(Error::AuthenticationFailed);
                }
                check_owner(&self.config, &memory.clef, m.user, now)?;
                Ok(Records::Memory(&memory.engine))
            }
            #[cfg(feature = "sqlite")]
            Adapter::Sqlite(_) => {
                let disk = self.disk.as_ref().ok_or(Error::MissingStore)?;
                disk.validate_material(&self.config, m, now)?;
                Ok(Records::Sqlite(&disk.engine))
            }
            #[cfg(not(feature = "sqlite"))]
            Adapter::Sqlite(_) => Err(Error::UnsupportedFeature),
        }
    }

    /// Reauthenticate with the password, create a credential and prove a second
    /// assertion can reopen the workspace before activating it. Labels are public.
    pub fn add_passkey(
        &mut self,
        login: Credentials,
        label: &str,
        prompt: &dyn PasskeyPrompt,
    ) -> Result<(), Error> {
        let c = &self.config;
        let (domain, rp) = c.rp()?;
        if !valid_label(label) {
            return Err(Error::InvalidField);
        }
        let registry = self.registry()?;
        let start = (c.clock)()?;
        let material = self.reauthenticate(&login, start)?;
        drop(login);
        if registry.entries.len() >= 32 || registry.entries.iter().any(|e| e.label == label) {
            return Err(Error::AlreadyProvisioned);
        }
        let exclude: Vec<_> = registry
            .entries
            .iter()
            .filter(|e| e.domain == domain)
            .map(|e| e.id.as_slice())
            .collect();
        let asked = (c.clock)()?;
        let pending = rp.register(material.user, asked)?;
        let json = client_data("create", domain, pending.challenge());
        let created = prompt.create(
            domain,
            material.user.as_bytes(),
            label,
            json.as_bytes(),
            &exclude,
        )?;
        if registry.entries.iter().any(|e| e.id == created.id) {
            return Err(Error::AlreadyProvisioned);
        }
        let credential = pending.finish(
            &created.id,
            json.as_bytes(),
            &created.attestation,
            in_time(asked, (c.clock)()?, CREATE_TTL_MS)?,
        )?;
        let mut entry = Entry {
            label: label.to_owned(),
            domain: domain.to_owned(),
            id: created.id,
            salt: random_array()?,
            sealed: Vec::new(),
        };
        entry.sealed = entry
            .request(c, &rp, prompt, Some((credential, material)))?
            .0;
        let (sealed, trial) = entry.request(c, &rp, prompt, None)?;
        // Exercise the same app-key derivation used after restart.
        trial
            .master
            .derive_app_key(c.opus, c.octave, &c.namespace)?
            .as_epoch_key()?;
        let now = (c.clock)()?;
        fresh(start, now)?;
        self.validate_material(&trial, now)?;
        entry.sealed = sealed;
        self.commit_methods(registry.revision, Change::Add(entry))
    }

    /// Reauthenticate and remove just this workspace's enrolment. The platform
    /// credential can be deleted separately in its provider.
    pub fn remove_passkey(&mut self, login: Credentials, label: &str) -> Result<(), Error> {
        let registry = self.registry()?;
        let start = (self.config.clock)()?;
        self.reauthenticate(&login, start)?;
        drop(login);
        let entry = registry
            .entries
            .into_iter()
            .find(|e| e.label == label)
            .ok_or(Error::NotFound)?;
        fresh(start, (self.config.clock)()?)?;
        self.commit_methods(registry.revision, Change::Remove(entry.id))
    }

    /// Verify the selected passkey and reopen its independent local envelope.
    /// A conflicting removal, recovery or counter update requires a fresh prompt.
    pub fn login_with_passkey(
        &mut self,
        label: &str,
        prompt: &dyn PasskeyPrompt,
    ) -> Result<Session<'_>, Error> {
        let c = &self.config;
        let (domain, rp) = c.rp()?;
        let registry = self.registry()?;
        let entry = registry
            .entries
            .into_iter()
            .find(|e| e.label == label && e.domain == domain)
            .ok_or(Error::AuthenticationFailed)?;
        let (sealed, m) = entry.request(c, &rp, prompt, None)?;
        let now = (c.clock)()?;
        let records = self.validate_material(&m, now)?;
        let key = m
            .master
            .derive_app_key(c.opus, c.octave, &c.namespace)?
            .as_epoch_key()?;
        self.commit_methods(registry.revision, Change::Refresh(entry.id, sealed))?;
        Ok(Session::local(
            self,
            Grant {
                key,
                user: m.user,
                expires: now.saturating_add(3_600_000),
            },
            records,
        ))
    }
}

pub(crate) fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.trim() == label
        && label.len() <= 64
        && !label.chars().any(char::is_control)
}

/// The answer time. Says when a prompt took too long, which the verifier refuses without a reason.
fn in_time(asked: u64, now: u64, limit: u64) -> Result<u64, Error> {
    if now.checked_sub(asked).is_some_and(|age| age < limit) {
        Ok(now)
    } else {
        Err(Error::PasskeyTimeout)
    }
}

fn fresh(start: u64, now: u64) -> Result<(), Error> {
    if now.checked_sub(start).is_some_and(|age| age < 300_000) {
        Ok(())
    } else {
        Err(Error::Expired)
    }
}

impl Session<'_> {
    /// List the ways to sign in to this account. An Echo session asks the relay, so it must be
    /// online.
    pub fn sign_in_methods(&self) -> Result<Vec<SignInMethod>, Error> {
        self.now()?;
        #[cfg(feature = "echo")]
        if let Some(online) = &self.online {
            return online.sign_in_methods();
        }
        let app = self.local_app.ok_or(Error::UnsupportedOperation)?;
        let mut entries = app.registry()?.entries;
        entries.sort_by(|a, b| a.label.cmp(&b.label));
        Ok(std::iter::once(SignInMethod::Password)
            .chain(entries.into_iter().map(|e| SignInMethod::Passkey(e.label)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reauthentication_expires_at_five_minutes() {
        assert!(super::fresh(100, 300_099).is_ok());
        assert!(super::fresh(100, 300_100).is_err());
        assert!(super::fresh(100, 99).is_err());
    }
}
