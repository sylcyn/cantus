//! Passkeys for Echo accounts.
//!
//! The relay checks signatures and stores the master key sealed under each passkey's PRF output.
//! That output never leaves this module, so the relay can't open what it stores.
use super::{Account, EchoTarget, Online, dial_authority, lease, login_error, open_lease};
use super::{relay_error, zeroize_slice};
use crate::app::passkeys::valid_label;
use crate::replica::Binding;
use crate::{
    Config, Credentials, Error, PasskeyPrompt, Replica, Session, SignInMethod, VerifyingKey,
};
use cantus_clef::{
    IdentityClaims, MAX_PASSKEYS_PER_USER, PasskeyRegistration, derive_passkey_prf_kek,
    webauthn::client_data,
};
use cantus_echo::{EchoClient, PasskeyProof};
use cantus_fermata::{
    EnvelopeContext, EpochKey, KeyId, PaddingProfile, UserMasterKey, VaultEnvelope, VaultRecipient,
    kdf_derive_key, random_array,
};
use cantus_tonic::{OctaveId, OpusId, RecordId, SecretBytes};
use std::collections::BTreeMap;

/// How the owner approves a change to their passkeys. Either way they sign in again online.
pub enum Approval<'a> {
    /// The account password.
    Password(Credentials),
    /// Any passkey already on the account.
    Passkey(&'a dyn PasskeyPrompt),
}

/// The account and relay that sealed values belong to.
struct Place {
    opus: OpusId,
    octave: OctaveId,
    account: Vec<u8>,
}

impl Place {
    fn new(node: &VerifyingKey, authority: &VerifyingKey, claims: &IdentityClaims) -> Self {
        Self {
            opus: claims.opus_id,
            octave: claims.octave_id,
            account: [
                node.as_bytes().as_slice(),
                authority.as_bytes(),
                claims.user_id.as_bytes(),
            ]
            .concat(),
        }
    }

    fn of(account: &Account) -> Self {
        Self::new(&account.node, &account.authority, &account.token.claims)
    }

    fn context(&self, purpose: &str, domain: &str, credential: &[u8]) -> EnvelopeContext {
        let mut binding = Vec::new();
        for field in [
            purpose.as_bytes(),
            domain.as_bytes(),
            &self.account,
            credential,
        ] {
            binding.extend_from_slice(&(field.len() as u64).to_be_bytes());
            binding.extend_from_slice(field);
        }
        let digest = kdf_derive_key("cantus.echo.v1.passkey-binding", &binding);
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        EnvelopeContext {
            opus_id: self.opus,
            octave_id: self.octave,
            record_id: RecordId::from_bytes(id),
            version: 1,
        }
    }

    /// The master key, as the relay stores it.
    fn master(&self, domain: &str, credential: &[u8]) -> EnvelopeContext {
        self.context("master key", domain, credential)
    }
}

fn seal(context: &EnvelopeContext, key: &EpochKey, plain: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(VaultEnvelope::seal(
        context,
        plain,
        &[VaultRecipient::Epoch(key)],
        PaddingProfile::Bucket256,
    )?)
}

fn open(context: &EnvelopeContext, key: &EpochKey, sealed: &[u8]) -> Result<SecretBytes, Error> {
    VaultEnvelope::open_with_epoch(context, sealed, key)
        .map(SecretBytes::from_vec)
        .map_err(|_| Error::AuthenticationFailed)
}

fn open_master(
    context: &EnvelopeContext,
    key: &EpochKey,
    sealed: &[u8],
) -> Result<UserMasterKey, Error> {
    Ok(UserMasterKey::from_bytes(open(context, key, sealed)?)?)
}

/// Opens passkey labels and nothing else, so a session may keep it.
pub(crate) struct Labels {
    key: EpochKey,
    place: Place,
}

impl Labels {
    pub(super) fn new(account: &Account) -> Result<Self, Error> {
        let mut key = kdf_derive_key(
            "cantus.echo.v1.passkey-label-key",
            account.master.as_bytes(),
        );
        let secret = SecretBytes::from_vec(key.to_vec());
        zeroize_slice(&mut key);
        Ok(Self {
            key: EpochKey::from_bytes(KeyId::from_bytes(*b"echo passkey tag"), 0, secret)?,
            place: Place::of(account),
        })
    }

    fn seal(&self, credential: &[u8], label: &str) -> Result<Vec<u8>, Error> {
        let context = self.place.context("label", "", credential);
        seal(&context, &self.key, label.as_bytes())
    }

    fn open(&self, credential: &[u8], sealed: &[u8]) -> Option<String> {
        let context = self.place.context("label", "", credential);
        let label = open(&context, &self.key, sealed).ok()?;
        let label = std::str::from_utf8(label.as_slice()).ok()?;
        valid_label(label).then(|| label.to_owned())
    }

    /// Every passkey under a label that names only it. An unreadable or repeated label gets a tag
    /// from the credential, so that nothing on the account can stay hidden or unremovable.
    fn list(&self, client: &EchoClient) -> Result<BTreeMap<String, Vec<u8>>, Error> {
        let mut named = BTreeMap::new();
        for passkey in client.list_passkeys().map_err(relay_error)? {
            let id = passkey.credential_id;
            let digest = kdf_derive_key("cantus.echo.v1.passkey-tag", &id);
            let mut tag = [0; 16];
            tag.copy_from_slice(&digest[..16]);
            let tag = RecordId::from_bytes(tag);
            let mut label = self
                .open(&id, &passkey.sealed_label)
                .unwrap_or_else(|| format!("unreadable ({tag})"));
            while named.contains_key(&label) {
                label = format!("{label} ({tag})");
            }
            named.insert(label, id);
        }
        Ok(named)
    }
}

impl Online {
    pub(crate) fn sign_in_methods(&self) -> Result<Vec<SignInMethod>, Error> {
        let passkeys = self.labels.list(&self.client)?;
        Ok(std::iter::once(SignInMethod::Password)
            .chain(passkeys.into_keys().map(SignInMethod::Passkey))
            .collect())
    }
}

/// Keys derived from one PRF output.
struct Keys {
    master: EpochKey,
    lease: EpochKey,
}

/// Ask for one assertion. Refuses an answer without a PRF output before anyone else sees it.
fn ask(
    domain: &str,
    prompt: &dyn PasskeyPrompt,
    allow: &[&[u8]],
    challenge: &[u8; 32],
) -> Result<(PasskeyProof, Keys), Error> {
    let client_data = client_data("get", domain, challenge).into_bytes();
    // Fixed, because it is needed before anyone knows which passkey the user will pick. The output
    // still differs for every credential.
    let input = kdf_derive_key("cantus.echo.v1.passkey-prf-input", domain.as_bytes());
    let response = prompt.get(domain, allow, &client_data, &input)?;
    if !allow.is_empty() && !allow.contains(&response.id.as_slice()) {
        return Err(Error::AuthenticationFailed);
    }
    let secret = response.secret()?;
    let mut lease = kdf_derive_key("cantus.echo.v1.passkey-lease", secret);
    let keys = Keys {
        master: derive_passkey_prf_kek(secret)?,
        lease: derive_passkey_prf_kek(&lease)?,
    };
    zeroize_slice(&mut lease);
    let proof = PasskeyProof {
        credential_id: response.id,
        user_handle: response.user,
        client_data,
        authenticator_data: response.data,
        signature: response.signature,
    };
    Ok((proof, keys))
}

/// What a passkey's lease on this device is for.
fn lease_account(config: &Config, identity: &[u8]) -> Vec<u8> {
    [
        b"echo.passkey.v1".as_slice(),
        identity,
        config.scope().as_bytes(),
    ]
    .concat()
}

fn lease_context(config: &Config, identity: &[u8], domain: &str, id: &[u8]) -> EnvelopeContext {
    let place = Place {
        opus: config.opus,
        octave: config.octave,
        account: identity.to_vec(),
    };
    place.context("offline lease", domain, id)
}

impl Config {
    /// Sign in with whichever passkey the user picks.
    fn passkey_account(
        &self,
        target: EchoTarget,
        prompt: &dyn PasskeyPrompt,
    ) -> Result<(Account, Vec<u8>, Keys), Error> {
        let (domain, _) = self.rp()?;
        let (client, authority) = dial_authority(target)?;
        let challenge = client.begin_passkey_login().map_err(relay_error)?;
        let (proof, keys) = ask(domain, prompt, &[], &challenge)?;
        let (id, user) = (proof.credential_id.clone(), proof.user_handle.clone());
        let session = client
            .finish_passkey_login(proof)
            .map_err(|e| login_error(&e))?;
        self.verify_token(&session.token, &authority)?;
        let owner = session.token.claims.user_id;
        if user != owner.as_bytes() {
            return Err(Error::AuthenticationFailed);
        }
        let sealed = session.encrypted_umk.ok_or(Error::AuthenticationFailed)?;
        let place = Place::new(&target.node, &authority, &session.token.claims);
        let account = Account {
            master: open_master(&place.master(domain, &id), &keys.master, &sealed)?,
            client,
            token: session.token,
            node: target.node,
            authority,
        };
        Ok((account, id, keys))
    }
}

impl Replica {
    /// Sign in to the relay with whichever passkey the user picks. No username is needed, and it
    /// works on a device that has never signed in. Refreshes this passkey's offline access and
    /// leaves the password's alone.
    pub fn login_remote_with_passkey(
        &mut self,
        target: EchoTarget,
        prompt: &dyn PasskeyPrompt,
    ) -> Result<Session<'_>, Error> {
        let (domain, _) = self.config.rp()?;
        let domain = domain.to_owned();
        let previous = self.pinned(target)?;
        let (account, id, keys) = self.config.passkey_account(target, prompt)?;
        let (grant, online, identity) = account.into_parts(&self.config)?;
        if previous.is_some() {
            self.reopen(&identity)?;
        } else {
            let binding = Binding {
                version: 2,
                identity: identity.clone(),
                salt: [0; 16],
                sealed: Vec::new(),
            };
            self.bind(&binding, None)?;
        }
        let sealed = seal(
            &lease_context(&self.config, &identity, &domain, &id),
            &keys.lease,
            lease(&grant, &lease_account(&self.config, &identity)).as_slice(),
        )?;
        self.set_lease(&id, Some(&sealed))?;
        self.online_session(grant, online)
    }

    /// Unlock with a passkey that has signed in online on this device. Uses no network. The access
    /// ends when that sign-in would have, and nothing done offline extends it.
    ///
    /// Removing the passkey elsewhere doesn't cancel access this device already has.
    pub fn login_offline_with_passkey(
        &mut self,
        prompt: &dyn PasskeyPrompt,
    ) -> Result<Session<'_>, Error> {
        let (domain, _) = self.config.rp()?;
        let binding = self.binding(2)?.ok_or(Error::MissingStore)?;
        let leases = self.leases()?;
        if leases.is_empty() {
            return Err(Error::NoOfflineAccess);
        }
        let allow: Vec<_> = leases.iter().map(|lease| lease.0.as_slice()).collect();
        // The relay checks signatures. Here the lease itself is the proof, because nobody can open
        // it without the PRF output, and anyone who has that doesn't need this code. It is sealed
        // for this account and credential, so the user handle would add nothing.
        let (proof, keys) = ask(domain, prompt, &allow, &random_array()?)?;
        let verified = proof.authenticator_data.get(32).is_some_and(|f| f & 5 == 5);
        if !verified {
            return Err(Error::AuthenticationFailed);
        }
        let lease = leases
            .iter()
            .find(|lease| lease.0 == proof.credential_id)
            .ok_or(Error::AuthenticationFailed)?;
        let context = lease_context(&self.config, &binding.identity, domain, &lease.0);
        let raw = open(&context, &keys.lease, &lease.1)?;
        let account = lease_account(&self.config, &binding.identity);
        let grant = open_lease(&self.config, raw.as_slice(), &binding.identity, &account)?;
        self.reopen(&binding.identity)?;
        // The prompt can take minutes. Someone may have removed or replaced the lease meanwhile.
        if !self.leases()?.contains(lease) {
            return Err(Error::ScopeMismatch);
        }
        self.offline_session(grant)
    }

    /// Sign in again, and check that it is the account already on this device.
    fn approve(&self, target: EchoTarget, approval: Approval<'_>) -> Result<Account, Error> {
        let previous = self.pinned(target)?;
        let account = match approval {
            Approval::Password(login) => self.config.password_account(target, &login)?,
            Approval::Passkey(prompt) => self.config.passkey_account(target, prompt)?.0,
        };
        let identity = account.identity(&self.config.app_key(&account.master)?);
        match previous {
            Some(old) if old.identity != identity => Err(Error::ScopeMismatch),
            _ => Ok(account),
        }
    }

    /// Add a passkey to the account. `prompt` creates it and then checks it twice, and the second
    /// check must reopen the account's key by itself before the relay stores anything.
    ///
    /// If this fails after the credential was created, the provider keeps an unused entry the user
    /// can delete. After [`Error::RelayUnavailable`] check [`Session::sign_in_methods`] first,
    /// because the last reply may have been lost. The new passkey gives no offline access until it
    /// signs in online on this device.
    pub fn add_passkey(
        &self,
        target: EchoTarget,
        approval: Approval<'_>,
        label: &str,
        prompt: &dyn PasskeyPrompt,
    ) -> Result<(), Error> {
        let (domain, _) = self.config.rp()?;
        if !valid_label(label) {
            return Err(Error::InvalidField);
        }
        let account = self.approve(target, approval)?;
        let labels = Labels::new(&account)?;
        let (client, user) = (&account.client, account.token.claims.user_id);
        let challenge = client
            .begin_passkey_registration(user)
            .map_err(relay_error)?;
        let existing = labels.list(client)?;
        if existing.len() >= MAX_PASSKEYS_PER_USER || existing.contains_key(label) {
            return Err(Error::AlreadyProvisioned);
        }
        let exclude: Vec<_> = existing.values().map(Vec::as_slice).collect();
        let json = client_data("create", domain, &challenge).into_bytes();
        let created = prompt.create(domain, user.as_bytes(), label, &json, &exclude)?;
        let (id, allow) = (created.id.as_slice(), [created.id.as_slice()]);
        let context = Place::of(&account).master(domain, id);
        // Only for its PRF output. The relay sees the next one.
        let (_, keys) = ask(domain, prompt, &allow, &random_array()?)?;
        let sealed = seal(&context, &keys.master, account.master.as_bytes())?;
        let challenge = client
            .stage_passkey(
                user,
                PasskeyRegistration {
                    credential_id: id.to_vec(),
                    client_data: json,
                    attestation: created.attestation,
                    sealed_master_key: sealed.clone(),
                    sealed_label: labels.seal(id, label)?,
                },
            )
            .map_err(relay_error)?;
        let (proof, keys) = ask(domain, prompt, &allow, &challenge)?;
        open_master(&context, &keys.master, &sealed)?;
        client.activate_passkey(proof).map_err(relay_error)
    }

    /// Remove a passkey by the label [`Session::sign_in_methods`] shows. Every online session of
    /// the account ends. This device drops the passkey's offline access first. Other devices that
    /// used it keep theirs until it expires.
    ///
    /// The provider keeps the credential, which the user can delete there.
    pub fn remove_passkey(
        &self,
        target: EchoTarget,
        approval: Approval<'_>,
        label: &str,
    ) -> Result<(), Error> {
        let account = self.approve(target, approval)?;
        let id = Labels::new(&account)?
            .list(&account.client)?
            .remove(label)
            .ok_or(Error::NotFound)?;
        if self.binding(2)?.is_some() {
            self.set_lease(&id, None)?;
        }
        account.client.remove_passkey(&id).map_err(relay_error)
    }
}
