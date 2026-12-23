//! Account recovery over a pinned Echo connection.
//!
//! The private file holds a signing key and an unlock secret. The relay only ever receives the
//! public half of the signing key and a sealed master key. Every signed message names its step,
//! both relay keys, the operation and a one-use challenge, so no proof works anywhere else.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use cantus_clef::{
    BlindRegistrationPayload, OpaqueRegistrationClient, OpaqueRegistrationRequest,
    PasswordCredentialRecord, PasswordPolicy, PasswordReplacement, PendingPasswordLogin,
    RecoveryAccount, RecoveryPurpose, RecoveryReceipt, RegisterUserRequest, SecurityEvent,
    Username, open_credential_master_key,
};
use cantus_fermata::{
    Argon2Params, EnvelopeContext, FermataError, HybridKeyPair, PaddingProfile, RecoveryKit,
    SigningKeyPair, UserMasterKey, VaultEnvelope, VaultRecipient, VerifyingKey, kdf_derive_key,
    random_array,
};
use cantus_tonic::codec::WireEncoder;
use cantus_tonic::{OctaveId, OpusId, RecordId, SecretBytes, UserId, ct_eq};

use crate::client::EchoClient;
use crate::error::EchoError;
use crate::protocol::{
    EchoRequest, EchoResponse, ProofChallenge, ProofPurpose, RecoveryCandidate, RecoveryStatus,
    encode_blind_registration, encode_password_credential,
};

const FILE_MAGIC: &[u8; 8] = b"CNTSEKIT";
const FILE_VERSION: u8 = 1;
const HEADER_LEN: usize = 169;
const FILE_LEN: usize = 8 + 1 + HEADER_LEN + 32 + 32 + 32;
const FILE_CHECKSUM_CTX: &str = "cantus.echo.v1.recovery-file.checksum";
const ENVELOPE_KEY_CTX: &str = "cantus.echo.v1.recovery-envelope";
const BINDING_CTX: &str = "cantus.echo.v1.recovery-binding";
const CANDIDATE_CTX: &str = "cantus.echo.v1.recovery-candidate";
const MESSAGE_LABEL: &[u8] = b"cantus.echo.recovery";
const MESSAGE_VERSION: u8 = 1;

/// Trusted relay keys. Learned out of band, never replaced by anything a relay sends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pins {
    pub node: VerifyingKey,
    pub authority: VerifyingKey,
}

/// What one recovery key is for. Public, but bound into the private file and the envelope.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Header {
    pub purpose: RecoveryPurpose,
    pub operation: [u8; 16],
    pub pins: Pins,
    pub opus: OpusId,
    pub octave: OctaveId,
    pub user: UserId,
    pub locator: [u8; 32],
    pub generation: u64,
}

impl Header {
    fn bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        let mut rest = out.as_mut_slice();
        for part in [
            [self.purpose.to_u8()].as_slice(),
            &self.operation,
            self.pins.node.as_bytes(),
            self.pins.authority.as_bytes(),
            self.opus.as_bytes(),
            self.octave.as_bytes(),
            self.user.as_bytes(),
            &self.locator,
            &self.generation.to_be_bytes(),
        ] {
            let (head, tail) = rest.split_at_mut(part.len());
            head.copy_from_slice(part);
            rest = tail;
        }
        out
    }

    fn parse(mut bytes: &[u8]) -> Option<Self> {
        let header = Self {
            purpose: RecoveryPurpose::from_u8(take::<1>(&mut bytes)?[0])?,
            operation: take(&mut bytes)?,
            pins: Pins {
                node: VerifyingKey::from_bytes(take(&mut bytes)?),
                authority: VerifyingKey::from_bytes(take(&mut bytes)?),
            },
            opus: OpusId::from_bytes(take(&mut bytes)?),
            octave: OctaveId::from_bytes(take(&mut bytes)?),
            user: UserId::from_bytes(take(&mut bytes)?),
            locator: take(&mut bytes)?,
            generation: u64::from_be_bytes(take(&mut bytes)?),
        };
        // Enrolment installs the first key and recovery every later one.
        let first = header.generation == 1;
        (bytes.is_empty()
            && header.generation > 0
            && first == (header.purpose == RecoveryPurpose::Enrol))
            .then_some(header)
    }

    /// Ties an envelope to this exact header and signing key.
    fn binding(&self, key: &VerifyingKey) -> [u8; 32] {
        kdf_derive_key(
            BINDING_CTX,
            &[self.bytes().as_slice(), key.as_bytes()].concat(),
        )
    }

    fn context(&self) -> EnvelopeContext {
        EnvelopeContext {
            opus_id: self.opus,
            octave_id: self.octave,
            record_id: RecordId::from_bytes(*self.user.as_bytes()),
            version: self.generation,
        }
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = bytes.split_first_chunk::<N>()?;
    *bytes = tail;
    Some(*head)
}

/// The recovery key an approval is made with, as both sides know it.
pub(crate) struct Current<'a> {
    pub pins: Pins,
    pub opus: OpusId,
    pub octave: OctaveId,
    pub user: UserId,
    pub locator: &'a [u8; 32],
    pub generation: u64,
}

impl<'a> Current<'a> {
    pub(crate) const fn stored(pins: Pins, account: &'a RecoveryAccount) -> Self {
        Self {
            pins,
            opus: account.user.opus_id,
            octave: account.user.octave_id,
            user: account.user.user_id,
            locator: &account.recovery.locator,
            generation: account.recovery.generation,
        }
    }

    const fn held(header: &'a Header) -> Self {
        Self {
            pins: header.pins,
            opus: header.opus,
            octave: header.octave,
            user: header.user,
            locator: &header.locator,
            generation: header.generation,
        }
    }

    fn write(&self, enc: &mut WireEncoder) -> Result<(), EchoError> {
        enc.write_bytes(self.pins.node.as_bytes())?;
        enc.write_bytes(self.pins.authority.as_bytes())?;
        enc.write_id16(self.opus.as_bytes());
        enc.write_id16(self.octave.as_bytes());
        enc.write_id16(self.user.as_bytes());
        enc.write_bytes(self.locator)?;
        enc.write_u64(self.generation);
        Ok(())
    }
}

/// Steps have different tags, so a proof for one is never valid for another.
fn message(step: u8, proof: &ProofChallenge) -> Result<WireEncoder, EchoError> {
    let mut enc = WireEncoder::new();
    enc.write_bytes(MESSAGE_LABEL)?;
    enc.write_u8(MESSAGE_VERSION);
    enc.write_u8(step);
    enc.write_bytes(&proof.nonce)?;
    enc.write_u64(proof.expires_at_ms);
    Ok(enc)
}

/// The current key asks to open an operation. It approves no change.
pub(crate) fn authorise_message(
    current: &Current<'_>,
    operation: &[u8; 16],
    next_key: &VerifyingKey,
    request: &OpaqueRegistrationRequest,
    proof: &ProofChallenge,
) -> Result<Vec<u8>, EchoError> {
    let mut enc = message(1, proof)?;
    current.write(&mut enc)?;
    enc.write_bytes(operation)?;
    enc.write_bytes(next_key.as_bytes())?;
    enc.write_bytes(&request.blinded_element)?;
    Ok(enc.finish())
}

/// Both keys approve one exact staged change.
pub(crate) fn approve_message(
    current: &Current<'_>,
    next: &Header,
    next_key: &VerifyingKey,
    fingerprint: &[u8; 32],
    revision: u64,
    proof: &ProofChallenge,
) -> Result<Vec<u8>, EchoError> {
    let mut enc = message(2, proof)?;
    current.write(&mut enc)?;
    enc.write_bytes(&next.bytes())?;
    enc.write_bytes(next_key.as_bytes())?;
    enc.write_bytes(fingerprint)?;
    enc.write_u64(revision);
    Ok(enc.finish())
}

/// The first key of a new account proves the client holds it.
pub(crate) fn enrol_message(
    next: &Header,
    next_key: &VerifyingKey,
    fingerprint: &[u8; 32],
    proof: &ProofChallenge,
) -> Result<Vec<u8>, EchoError> {
    let mut enc = message(3, proof)?;
    enc.write_bytes(&next.bytes())?;
    enc.write_bytes(next_key.as_bytes())?;
    enc.write_bytes(fingerprint)?;
    Ok(enc.finish())
}

/// A candidate key asks what happened to its own operation.
pub(crate) fn reconcile_message(
    pins: Pins,
    operation: &[u8; 16],
    locator: &[u8; 32],
    proof: &ProofChallenge,
) -> Result<Vec<u8>, EchoError> {
    let mut enc = message(4, proof)?;
    enc.write_bytes(pins.node.as_bytes())?;
    enc.write_bytes(pins.authority.as_bytes())?;
    enc.write_bytes(operation)?;
    enc.write_bytes(locator)?;
    Ok(enc.finish())
}

fn fingerprint(
    mut enc: WireEncoder,
    candidate: &RecoveryCandidate,
    key: &VerifyingKey,
) -> Result<[u8; 32], EchoError> {
    enc.write_bytes(&candidate.locator)?;
    enc.write_bytes(&candidate.envelope)?;
    enc.write_bytes(key.as_bytes())?;
    Ok(kdf_derive_key(CANDIDATE_CTX, &enc.finish()))
}

/// Digest of everything a new account stores.
pub(crate) fn enrol_fingerprint(
    payload: &BlindRegistrationPayload,
    candidate: &RecoveryCandidate,
    key: &VerifyingKey,
) -> Result<[u8; 32], EchoError> {
    let mut enc = WireEncoder::new();
    enc.write_u8(RecoveryPurpose::Enrol.to_u8());
    encode_blind_registration(&mut enc, payload)?;
    fingerprint(enc, candidate, key)
}

/// Digest of everything a recovery replaces.
pub(crate) fn recover_fingerprint(
    credential: &PasswordCredentialRecord,
    candidate: &RecoveryCandidate,
    key: &VerifyingKey,
) -> Result<[u8; 32], EchoError> {
    let mut enc = WireEncoder::new();
    enc.write_u8(RecoveryPurpose::Recover.to_u8());
    encode_password_credential(&mut enc, credential)?;
    fingerprint(enc, candidate, key)
}

/// Where the client saves a new private recovery file before the relay changes anything.
///
/// Implement it for a password manager or secret store. [`EchoKitFile`] is the file version.
/// Unlock the store before starting. The relay closes a connection that has not logged in after
/// `auth_timeout_secs` (60 seconds by default), and saving counts towards that.
pub trait KitStore {
    /// Save the complete private file durably. Must not replace an existing one.
    fn save(&mut self, private: &[u8]) -> io::Result<()>;
    /// Read back what was saved, from storage and not from memory.
    fn reopen(&mut self) -> io::Result<SecretBytes>;
}

/// A new owner-only file, reserved before any account change.
///
/// Dropping it before anything was written removes the empty file, so the path can be used again.
pub struct EchoKitFile {
    path: PathBuf,
    file: Option<File>,
}

impl EchoKitFile {
    /// Reserve a path in a trusted directory outside the workspace. Fails if it already exists.
    pub fn reserve(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let file = cantus_tonic::os_security::create_owner_only_file(&path)?;
        Ok(Self {
            path,
            file: Some(file),
        })
    }
}

impl KitStore for EchoKitFile {
    fn save(&mut self, private: &[u8]) -> io::Result<()> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| io::Error::from(io::ErrorKind::AlreadyExists))?;
        file.write_all(private)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            let parent = self
                .path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    fn reopen(&mut self) -> io::Result<SecretBytes> {
        read_bounded(&self.path)
    }
}

impl Drop for EchoKitFile {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn read_bounded(path: &Path) -> io::Result<SecretBytes> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = SecretBytes::zeroed(FILE_LEN + 1);
    let mut len = 0;
    let mut limited = file.take(FILE_LEN as u64 + 1);
    loop {
        match limited.read(&mut bytes.as_mut_slice()[len..])? {
            0 => break,
            n => len += n,
        }
    }
    Ok(SecretBytes::from_vec(bytes.as_slice()[..len].to_vec()))
}

/// The complete private recovery file. Whoever holds it can take over the account.
pub struct EchoRecoveryKit {
    pub(crate) header: Header,
    signer: SigningKeyPair,
    secret: RecoveryKit,
}

impl std::fmt::Debug for EchoRecoveryKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EchoRecoveryKit([REDACTED])")
    }
}

impl EchoRecoveryKit {
    pub(crate) fn generate(header: Header, signer: SigningKeyPair) -> Result<Self, EchoError> {
        Ok(Self {
            header,
            signer,
            secret: RecoveryKit::generate()?,
        })
    }

    /// Read a saved file. Checks its shape only. The relay and the envelope decide if it is real.
    pub fn read_private(path: impl AsRef<Path>) -> Result<Self, EchoError> {
        Self::from_private(
            read_bounded(path.as_ref())
                .map_err(|_| EchoError::KitStorage)?
                .as_slice(),
        )
    }

    /// Parse the bytes given to [`KitStore::save`].
    pub fn from_private(bytes: &[u8]) -> Result<Self, EchoError> {
        let invalid = || EchoError::InvalidRecoveryKit;
        if bytes.len() != FILE_LEN {
            return Err(invalid());
        }
        let (body, checksum) = bytes.split_at(FILE_LEN - 32);
        if !ct_eq(&kdf_derive_key(FILE_CHECKSUM_CTX, body), checksum) {
            return Err(invalid());
        }
        let body = body
            .strip_prefix(FILE_MAGIC.as_slice())
            .and_then(|b| b.strip_prefix(&[FILE_VERSION]))
            .ok_or_else(invalid)?;
        let (header, secrets) = body.split_at(HEADER_LEN);
        let (seed, secret) = secrets.split_at(32);
        Ok(Self {
            header: Header::parse(header).ok_or_else(invalid)?,
            signer: SigningKeyPair::from_seed(SecretBytes::from_vec(seed.to_vec()))?,
            secret: RecoveryKit::from_bytes(SecretBytes::from_vec(secret.to_vec()))?,
        })
    }

    fn to_private(&self) -> SecretBytes {
        let mut out = SecretBytes::zeroed(FILE_LEN);
        let mut at = 0;
        for part in [
            FILE_MAGIC.as_slice(),
            &[FILE_VERSION],
            &self.header.bytes(),
            self.signer.seed_bytes(),
            self.secret.as_bytes(),
        ] {
            out.as_mut_slice()[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        let checksum = kdf_derive_key(FILE_CHECKSUM_CTX, &out.as_slice()[..at]);
        out.as_mut_slice()[at..].copy_from_slice(&checksum);
        out
    }

    /// Relay this file belongs to.
    #[must_use]
    pub const fn node(&self) -> VerifyingKey {
        self.header.pins.node
    }

    /// Workspace scope of the account.
    #[must_use]
    pub const fn scope(&self) -> (OpusId, OctaveId) {
        (self.header.opus, self.header.octave)
    }

    /// Key that signs this relay's session tokens.
    #[must_use]
    pub const fn authority(&self) -> VerifyingKey {
        self.header.pins.authority
    }

    /// Account this file recovers.
    #[must_use]
    pub const fn user_id(&self) -> UserId {
        self.header.user
    }

    pub(crate) const fn verifying_key(&self) -> VerifyingKey {
        self.signer.verifying_key()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<[u8; 64], EchoError> {
        Ok(self.signer.sign(message)?)
    }

    pub(crate) fn seal(&self, master_key: &UserMasterKey) -> Result<Vec<u8>, EchoError> {
        let mut plain = SecretBytes::zeroed(64);
        plain.as_mut_slice()[..32].copy_from_slice(master_key.as_bytes());
        plain.as_mut_slice()[32..].copy_from_slice(&self.header.binding(&self.verifying_key()));
        Ok(VaultEnvelope::seal(
            &self.header.context(),
            plain.as_slice(),
            &[VaultRecipient::Epoch(
                &self.secret.derive_subkey(ENVELOPE_KEY_CTX)?,
            )],
            PaddingProfile::Bucket256,
        )?)
    }

    pub(crate) fn open(&self, envelope: &[u8]) -> Result<UserMasterKey, EchoError> {
        let plain = SecretBytes::from_vec(
            VaultEnvelope::open_with_epoch(
                &self.header.context(),
                envelope,
                &self.secret.derive_subkey(ENVELOPE_KEY_CTX)?,
            )
            .map_err(|_| EchoError::InvalidRecoveryKit)?,
        );
        let binding = self.header.binding(&self.verifying_key());
        if plain.len() != 64 || !ct_eq(&plain.as_slice()[32..], &binding) {
            return Err(EchoError::InvalidRecoveryKit);
        }
        Ok(UserMasterKey::from_bytes(SecretBytes::from_vec(
            plain.as_slice()[..32].to_vec(),
        ))?)
    }

    /// Save, read back and prove the saved copy works. Nothing has been sent to commit yet.
    fn hand_off(
        &self,
        master_key: &UserMasterKey,
        out: &mut dyn KitStore,
    ) -> Result<(Self, RecoveryCandidate), EchoError> {
        let private = self.to_private();
        out.save(private.as_slice())
            .map_err(|_| EchoError::KitStorage)?;
        let saved = out.reopen().map_err(|_| EchoError::KitStorage)?;
        if !ct_eq(saved.as_slice(), private.as_slice()) {
            return Err(EchoError::KitStorage);
        }
        let saved = Self::from_private(saved.as_slice()).map_err(|_| EchoError::KitStorage)?;
        let envelope = self.seal(master_key)?;
        if saved.verifying_key() != self.verifying_key()
            || !ct_eq(saved.open(&envelope)?.as_bytes(), master_key.as_bytes())
        {
            return Err(EchoError::KitStorage);
        }
        Ok((
            saved,
            RecoveryCandidate {
                locator: self.header.locator,
                envelope,
            },
        ))
    }
}

/// A new account and its client-side keys. The saved recovery file is already verified.
pub struct EnrolledUser {
    /// New account ID.
    pub user_id: UserId,
    /// Master key. Never sent to the relay.
    pub master_key: UserMasterKey,
    /// Key pair for shared epoch keys.
    pub encryption_keypair: HybridKeyPair,
    /// Key pair for signed roster events.
    pub signing_keypair: SigningKeyPair,
    /// Proof that the enrolment committed.
    pub receipt: RecoveryReceipt,
}

/// Inputs that are the same for enrolment and recovery.
pub struct NewPassword<'a> {
    /// Password rules checked before anything is sent.
    pub policy: &'a PasswordPolicy,
    /// Weakest Argon2id parameters the client accepts from the relay.
    pub min_argon2: Argon2Params,
}

impl NewPassword<'_> {
    /// Use `policy` with the production Argon2id floor.
    #[must_use]
    pub const fn new(policy: &PasswordPolicy) -> NewPassword<'_> {
        NewPassword {
            policy,
            min_argon2: Argon2Params::MIN_PRODUCTION,
        }
    }
}

impl EchoClient {
    /// Pins of this connection. Recovery and enrolment need a key pinned before connecting.
    pub(crate) fn pins(&self) -> Result<Pins, EchoError> {
        let node = self.pinned_key().ok_or_else(|| {
            EchoError::Config("accounts need a connection with a pinned server key".to_owned())
        })?;
        let info = self.server_info()?;
        if info.node_verifying_key != node {
            return Err(FermataError::HandshakeFailed.into());
        }
        Ok(Pins {
            node,
            authority: info.authority_verifying_key,
        })
    }

    /// Pins of this connection, which must be the ones the file was made for.
    fn pins_of(&self, kit: &EchoRecoveryKit) -> Result<Pins, EchoError> {
        let pins = self.pins()?;
        if kit.header.pins != pins {
            return Err(FermataError::HandshakeFailed.into());
        }
        Ok(pins)
    }

    fn begin_proof(
        &self,
        purpose: ProofPurpose,
        operation_id: [u8; 16],
        locator: [u8; 32],
    ) -> Result<ProofChallenge, EchoError> {
        match self.call(&EchoRequest::BeginRecoveryProof {
            purpose,
            operation_id,
            locator,
        })? {
            EchoResponse::ProofChallenge(proof) => Ok(proof),
            _ => Err(unexpected()),
        }
    }

    /// Create an account. The recovery file is saved to `out` and verified first, so a storage
    /// failure leaves the invite and the relay unchanged.
    ///
    /// [`EchoError::OutcomeUnknown`] means the relay may have created it. Keep the file and call
    /// [`Self::reconcile`].
    pub fn enrol_account(
        &self,
        request: &RegisterUserRequest,
        password: &NewPassword<'_>,
        invite: Option<[u8; 32]>,
        now_ms: u64,
        out: &mut dyn KitStore,
    ) -> Result<EnrolledUser, EchoError> {
        let pins = self.pins()?;
        let (state, start) = OpaqueRegistrationClient::start(request, password.policy)?;
        let signer = SigningKeyPair::generate()?;
        let operation = random_array()?;
        let EchoResponse::BlindRegistrationStart(response, proof) =
            self.call(&EchoRequest::BeginBlindRegistration {
                request: start,
                invite_token: invite,
                operation_id: operation,
                recovery_key: signer.verifying_key(),
            })?
        else {
            return Err(unexpected());
        };
        let (mut payload, registered) =
            state.finish_with_floor(&response, password.min_argon2, now_ms)?;
        // The local kit format is not used by network accounts. Its key is discarded here.
        payload.user.recovery_wrapped_umk = Vec::new();
        let kit = EchoRecoveryKit::generate(
            Header {
                purpose: RecoveryPurpose::Enrol,
                operation,
                pins,
                opus: response.opus_id,
                octave: response.octave_id,
                user: response.user_id,
                locator: random_array()?,
                generation: 1,
            },
            signer,
        )?;
        let (kit, candidate) = kit.hand_off(&registered.master_key, out)?;
        let key = kit.verifying_key();
        let digest = enrol_fingerprint(&payload, &candidate, &key)?;
        let signature = kit.sign(&enrol_message(&kit.header, &key, &digest, &proof)?)?;
        let reply = self.exchange(&EchoRequest::FinishBlindRegistration {
            operation_id: operation,
            payload: Box::new(payload),
            recovery: candidate,
            invite_token: invite,
            signature,
        });
        let receipt = match reply {
            Ok(EchoResponse::Error(message)) => return Err(EchoError::Protocol(message)),
            other => committed(other, &kit, &digest)?,
        };
        Ok(EnrolledUser {
            user_id: registered.user_id,
            master_key: registered.master_key,
            encryption_keypair: registered.encryption_keypair,
            signing_keypair: registered.signing_keypair,
            receipt,
        })
    }

    /// Set a new password with the current recovery file. The next file is saved to `out` and
    /// verified before anything changes. Sign in normally afterwards.
    ///
    /// [`EchoError::OutcomeUnknown`] means the change may have committed. Keep both files and
    /// call [`Self::reconcile`] with the new one.
    pub fn recover_account(
        &self,
        current: &EchoRecoveryKit,
        username: &Username,
        new_password: &str,
        password: &NewPassword<'_>,
        out: &mut dyn KitStore,
    ) -> Result<RecoveryReceipt, EchoError> {
        let (replacement, blinded) =
            PasswordReplacement::start(new_password, password.policy, username)?;
        let pins = self.pins_of(current)?;
        let from = &current.header;
        let signer = SigningKeyPair::generate()?;
        let next_key = signer.verifying_key();
        let operation = random_array()?;

        let proof = self
            .begin_proof(ProofPurpose::Recover, operation, from.locator)
            .map_err(refused)?;
        let held = Current::held(from);
        let signature = current.sign(&authorise_message(
            &held, &operation, &next_key, &blinded, &proof,
        )?)?;
        let EchoResponse::RecoveryAuthorised(grant) = self
            .call(&EchoRequest::AuthoriseRecovery {
                next_key,
                password: blinded,
                signature,
            })
            .map_err(refused)?
        else {
            return Err(unexpected());
        };
        if grant.start.user_id != from.user
            || grant.start.opus_id != from.opus
            || grant.start.octave_id != from.octave
        {
            return Err(EchoError::InvalidRecoveryKit);
        }
        if grant.username_lookup_hash != username.lookup_hash(from.opus) {
            return Err(EchoError::AccountMismatch);
        }
        let master_key = current.open(&grant.envelope)?;
        let next = EchoRecoveryKit::generate(
            Header {
                purpose: RecoveryPurpose::Recover,
                operation,
                pins,
                opus: from.opus,
                octave: from.octave,
                user: from.user,
                locator: random_array()?,
                generation: from
                    .generation
                    .checked_add(1)
                    .ok_or(EchoError::RecoveryRefused)?,
            },
            signer,
        )?;
        let (next, candidate) = next.hand_off(&master_key, out)?;
        let version = grant
            .credential_version
            .checked_add(1)
            .ok_or(EchoError::RecoveryRefused)?;
        let credential =
            replacement.finish(&grant.start, version, &master_key, password.min_argon2)?;

        // Prove the relay's copy of the new password works before approving it.
        let (trial, request) = PendingPasswordLogin::start(new_password.as_bytes())?;
        let EchoResponse::RecoveryStaged(challenge, approval) = self
            .call(&EchoRequest::StageRecovery {
                credential: Box::new(credential.clone()),
                recovery: candidate.clone(),
                trial: request,
            })
            .map_err(refused)?
        else {
            return Err(unexpected());
        };
        if (challenge.opus_id, challenge.octave_id, challenge.user_id)
            != (from.opus, from.octave, from.user)
        {
            return Err(EchoError::RecoveryRefused);
        }
        let (trial, kek) = trial.finish_with_floor(&challenge, None, password.min_argon2)?;
        let reopened = open_credential_master_key(from.opus, from.octave, &credential, &kek)?;
        if !ct_eq(reopened.as_bytes(), master_key.as_bytes()) {
            return Err(EchoError::RecoveryRefused);
        }

        let digest = recover_fingerprint(&credential, &candidate, &next_key)?;
        let message = approve_message(
            &held,
            &next.header,
            &next_key,
            &digest,
            grant.revision,
            &approval,
        )?;
        let reply = self.exchange(&EchoRequest::CommitRecovery {
            trial: trial.ke3,
            current_signature: current.sign(&message)?,
            next_signature: next.sign(&message)?,
        });
        match reply {
            Ok(EchoResponse::Error(_)) => Err(EchoError::RecoveryRefused),
            other => committed(other, &next, &digest),
        }
    }

    /// Ask what became of the operation that made `candidate`, and cancel it if it has not
    /// committed. Works after either side restarted.
    pub fn reconcile(&self, candidate: &EchoRecoveryKit) -> Result<RecoveryStatus, EchoError> {
        let pins = self.pins_of(candidate)?;
        let header = &candidate.header;
        let proof = self.begin_proof(ProofPurpose::Status, header.operation, header.locator)?;
        let signature = candidate.sign(&reconcile_message(
            pins,
            &header.operation,
            &header.locator,
            &proof,
        )?)?;
        let EchoResponse::RecoveryStatus(status) =
            self.call(&EchoRequest::ReconcileRecovery { signature })?
        else {
            return Err(unexpected());
        };
        match &status {
            RecoveryStatus::Unknown => Err(EchoError::OutcomeUnknown),
            RecoveryStatus::Committed { receipt, .. } if !receipt_matches(receipt, candidate) => {
                Err(unexpected())
            }
            _ => Ok(status),
        }
    }

    /// Recent enrolment and recovery events of the signed-in account, oldest first.
    pub fn security_events(&self) -> Result<Vec<SecurityEvent>, EchoError> {
        match self.call(&EchoRequest::ListSecurityEvents)? {
            EchoResponse::SecurityEvents(events) => Ok(events),
            _ => Err(unexpected()),
        }
    }
}

fn unexpected() -> EchoError {
    EchoError::Protocol("unexpected recovery response".to_owned())
}

/// The relay answers every refused recovery the same way.
fn refused(error: EchoError) -> EchoError {
    match error {
        EchoError::Protocol(_) => EchoError::RecoveryRefused,
        other => other,
    }
}

fn receipt_matches(receipt: &RecoveryReceipt, kit: &EchoRecoveryKit) -> bool {
    receipt.operation_id == kit.header.operation
        && receipt.purpose == kit.header.purpose
        && receipt.user_id == kit.header.user
        && receipt.generation == kit.header.generation
        && receipt.verifying_key == kit.verifying_key()
}

/// After a commit request, only a matching receipt is success. A lost, broken or odd reply says
/// nothing about what the relay stored.
fn committed(
    reply: Result<EchoResponse, EchoError>,
    kit: &EchoRecoveryKit,
    digest: &[u8; 32],
) -> Result<RecoveryReceipt, EchoError> {
    match reply {
        Ok(EchoResponse::RecoveryStatus(RecoveryStatus::Committed { receipt, .. }))
            if receipt_matches(&receipt, kit) && receipt.fingerprint == *digest =>
        {
            Ok(receipt)
        }
        _ => Err(EchoError::OutcomeUnknown),
    }
}
