//! Portable WebAuthn verification for an exact HTTPS origin and discoverable ES256 keys.
//!
//! Keep pending ceremonies on the authority. Only send their challenge bytes to
//! the prompt. Dropping pending state cancels it, including on process restart.
//! Supply trusted authority time in milliseconds. Registration requires an
//! already authenticated owner and proves neither identity nor device provenance.
//! Verification never issues a session. Activation and data access require a
//! separate client-side PRF unlock and the application's other factor checks.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use cantus_fermata::{kdf_derive_key, random_array};
use passkey_auth::{
    AuthenticationResponse, AuthenticationState, Challenge, PasskeyCredential,
    RegistrationResponse, RegistrationState, Webauthn,
};

use crate::{ClefError, UserId};

/// How long an assertion ceremony stays open. The exact limit is too late.
pub const TTL_MS: u64 = 120_000;
/// The same for a creation. A client may ask for one assertion before it reports the creation, so
/// there is time for two prompts.
pub const CREATE_TTL_MS: u64 = 2 * TTL_MS;
const BOUND_CHALLENGE_CTX: &str = "cantus.clef.v1.webauthn.bound-challenge";
const MAX_ID: usize = 1023;
const MAX_CLIENT_DATA: usize = 1024;
const MAX_ATTESTATION: usize = 16_384;
const MAX_AUTH_DATA: usize = 1024;

fn require(valid: bool) -> Result<(), ClefError> {
    valid.then_some(()).ok_or(ClefError::PasskeyInvalid)
}

/// Trusted relying party configuration. Use a stable domain under your control.
pub struct RelyingParty(Webauthn);

impl RelyingParty {
    /// Use the exact lowercase DNS host as RP ID and its default HTTPS origin.
    pub fn new(domain: &str) -> Result<Self, ClefError> {
        require(
            domain.len() <= 253
                && domain.contains('.')
                && domain.bytes().any(|b| b.is_ascii_lowercase())
                && domain.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                }),
        )?;
        Ok(Self(
            Webauthn::new(domain, domain, &format!("https://{domain}"))
                .require_user_verification(true)
                .require_user_handle(true)
                .strict_base64(true),
        ))
    }

    /// The configured RP ID.
    pub fn domain(&self) -> &str {
        self.0.rp_id()
    }

    /// Restore an authenticated record. Never take verification state from a prompt.
    pub fn restore(
        &self,
        owner: UserId,
        id: &[u8],
        state: &[u8; 82],
    ) -> Result<Credential, ClefError> {
        require((1..=MAX_ID).contains(&id.len()) && state[81] <= 1)?;
        check_key(&state[..77])?;
        let counter = u32::from_be_bytes(
            state[77..81]
                .try_into()
                .map_err(|_| ClefError::PasskeyInvalid)?,
        );
        let mut key = PasskeyCredential::new(
            passkey_auth::CredentialId(id.to_vec()),
            passkey_auth::CosePublicKey(state[..77].to_vec()),
            counter,
        );
        key.backup_eligible = Some(state[81] == 1);
        Ok(Credential {
            owner,
            domain: self.0.rp_id().to_owned(),
            key,
        })
    }

    /// Start creation for the authenticated owner. Request ES256 (-7), resident
    /// credentials, user verification and no identifying attestation.
    pub fn register(&self, owner: UserId, now_ms: u64) -> Result<Registration<'_>, ClefError> {
        Ok(Registration {
            pending: self.begin(now_ms)?,
            owner,
        })
    }

    /// Start a user-bound or discoverable assertion. For discovery, look up the
    /// authoritative credential by the returned ID before finishing.
    pub fn authenticate(
        &self,
        owner: Option<UserId>,
        now_ms: u64,
    ) -> Result<Authentication<'_>, ClefError> {
        Ok(Authentication {
            pending: self.begin(now_ms)?,
            owner,
        })
    }

    fn begin(&self, issued: u64) -> Result<Pending<'_>, ClefError> {
        Ok(Pending {
            rp: self,
            issued,
            nonce: random_array()?,
        })
    }
}

// Neither clonable nor deserializable. Finishing consumes the authority's
// only copy even on invalid input. No client-supplied challenge state.
struct Pending<'a> {
    rp: &'a RelyingParty,
    issued: u64,
    nonce: [u8; 32],
}

/// The client JSON a native app signs. `kind` is `create` or `get`, and `domain` must have been
/// accepted by [`RelyingParty::new`], which leaves nothing to escape.
pub fn client_data(kind: &str, domain: &str, challenge: &[u8; 32]) -> String {
    format!(
        r#"{{"type":"webauthn.{kind}","challenge":"{}","origin":"https://{domain}","crossOrigin":false}}"#,
        B64.encode(challenge)
    )
}

/// What the authenticator signs when a ceremony is bound to `context`. Both sides compute it from
/// the nonce and their own idea of the context, so a challenge can't be passed on elsewhere.
pub fn bound_challenge(nonce: &[u8; 32], context: &[u8]) -> [u8; 32] {
    kdf_derive_key(BOUND_CHALLENGE_CTX, &[nonce.as_slice(), context].concat())
}

impl Pending<'_> {
    /// Expect a signature over the bound challenge and hand out the nonce it came from.
    fn bind(&mut self, context: &[u8]) -> [u8; 32] {
        let nonce = self.nonce;
        self.nonce = bound_challenge(&nonce, context);
        nonce
    }

    fn validate(
        &self,
        id: &[u8],
        json: &[u8],
        now: u64,
        limit: u64,
    ) -> Result<Challenge, ClefError> {
        require(
            now.checked_sub(self.issued).is_some_and(|age| age < limit)
                && (1..=MAX_ID).contains(&id.len())
                && (1..=MAX_CLIENT_DATA).contains(&json.len()),
        )?;
        Ok(Challenge(self.nonce.to_vec()))
    }
}

/// A pending creation ceremony, consumed on the first attempt.
pub struct Registration<'a> {
    pending: Pending<'a>,
    owner: UserId,
}

/// Verified public material. Keep a single authoritative record per credential
/// ID, reject duplicate enrolment and serialize updates to each record.
pub struct Credential {
    owner: UserId,
    domain: String,
    key: PasskeyCredential,
}

fn check_key(cose: &[u8]) -> Result<(), ClefError> {
    // WebAuthn §6.5.1 requires CTAP2 canonical COSE with no optional
    // parameters. After protocol verification restrict to EC2, ES256,
    // P-256 and exactly two 32-byte coordinates (labels -2 and -3).

    require(
        cose.len() == 77
            && cose.starts_with(&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32])
            && cose[42..45] == [0x22, 0x58, 32],
    )
}

impl Credential {
    /// Public verification state for authenticated storage alongside owner,
    /// RP and credential ID. Includes counter and backup eligibility.
    pub fn verification_state(&self) -> [u8; 82] {
        let mut out = [0; 82];
        out[..77].copy_from_slice(self.key.public_key_cose.as_bytes());
        out[77..81].copy_from_slice(&self.counter().to_be_bytes());
        out[81] = u8::from(self.key.backup_eligible == Some(true));
        out
    }

    /// Opaque identifier returned by the authenticator.
    pub fn id(&self) -> &[u8] {
        self.key.id.as_bytes()
    }

    /// Owner bound at registration.
    pub fn owner(&self) -> UserId {
        self.owner
    }

    /// Relying party it was created for.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Last accepted signature counter. Zero denotes a counterless credential.
    pub fn counter(&self) -> u32 {
        self.key.counter
    }
}

impl Registration<'_> {
    /// Bind the ceremony with [`bound_challenge`]. Send the returned nonce instead of the challenge.
    pub fn bind(&mut self, context: &[u8]) -> [u8; 32] {
        self.pending.bind(context)
    }

    /// Fresh challenge for the creation prompt.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.pending.nonce
    }

    /// Verify the original client JSON and CBOR attestation object. The
    /// external credential ID must agree with the attested ID.
    pub fn finish(
        self,
        id: &[u8],
        json: &[u8],
        attestation: &[u8],
        now_ms: u64,
    ) -> Result<Credential, ClefError> {
        let challenge = self.pending.validate(id, json, now_ms, CREATE_TTL_MS)?;
        require((1..=MAX_ATTESTATION).contains(&attestation.len()))?;
        let rp = &self.pending.rp.0;
        let state = RegistrationState {
            challenge,
            user_id: self.owner.as_bytes().to_vec(),
            // Clef enforces the shorter deadline above with its own clock.
            created_at: 0,
        };
        let response = RegistrationResponse {
            id: B64.encode(id),
            transports: Vec::new(),
            attestation_object: B64.encode(attestation),
            client_data_json: B64.encode(json),
        };
        let key = rp
            .finish_registration(&state, &response)
            .map_err(|_| ClefError::PasskeyInvalid)?;
        require(key.id.as_bytes() == id)?;
        check_key(key.public_key_cose.as_bytes())?;
        Ok(Credential {
            owner: self.owner,
            domain: rp.rp_id().to_owned(),
            key,
        })
    }
}

/// Raw bytes returned by the prompt. Keep the signed bytes unchanged.
pub struct Assertion<'a> {
    /// Selected credential ID.
    pub id: &'a [u8],
    /// Opaque user handle, required even for a known owner.
    pub user_handle: &'a [u8],
    /// Original client data JSON.
    pub client_data_json: &'a [u8],
    /// Entire authenticator data including any signed CBOR extensions.
    pub authenticator_data: &'a [u8],
    /// DER-encoded ES256 signature.
    pub signature: &'a [u8],
}

/// A pending assertion, consumed on the first attempt.
///
/// ```compile_fail,E0382
/// use cantus_clef::webauthn::{Assertion, Authentication, Credential};
/// fn replay(pending: Authentication<'_>, key: &mut Credential, reply: &Assertion<'_>) {
///     let _ = pending.finish(key, reply, 100);
///     let _ = pending.finish(key, reply, 101); // already consumed
/// }
/// ```
pub struct Authentication<'a> {
    pending: Pending<'a>,
    owner: Option<UserId>,
}

impl Authentication<'_> {
    /// Bind the ceremony with [`bound_challenge`]. Send the returned nonce instead of the challenge.
    pub fn bind(&mut self, context: &[u8]) -> [u8; 32] {
        self.pending.bind(context)
    }

    /// Fresh challenge for the assertion prompt.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.pending.nonce
    }

    /// Verify possession and advance the exclusive credential record. Two
    /// zeros are allowed. Any other counter transition must strictly increase.
    /// Returns the verified owner only. This does not authorize data access.
    pub fn finish(
        self,
        credential: &mut Credential,
        assertion: &Assertion<'_>,
        now_ms: u64,
    ) -> Result<UserId, ClefError> {
        let challenge =
            self.pending
                .validate(assertion.id, assertion.client_data_json, now_ms, TTL_MS)?;
        let rp = &self.pending.rp.0;
        let auth = assertion.authenticator_data;
        require(
            credential.domain == rp.rp_id()
                && self.owner.is_none_or(|id| id == credential.owner)
                && credential.id() == assertion.id
                && assertion.user_handle == credential.owner.as_bytes()
                && (37..=MAX_AUTH_DATA).contains(&auth.len())
                && auth[32] & 0x40 == 0
                && (1..=72).contains(&assertion.signature.len()),
        )?;
        let state = AuthenticationState {
            challenge,
            allow_credentials: Vec::new(),
            user_handle: Some(credential.owner.as_bytes().to_vec()),
            created_at: 0, // Already checked against Clef's clock.
        };
        let response = AuthenticationResponse {
            id: B64.encode(assertion.id),
            authenticator_data: B64.encode(auth),
            signature: B64.encode(assertion.signature),
            client_data_json: B64.encode(assertion.client_data_json),
            user_handle: Some(B64.encode(assertion.user_handle)),
        };
        let verified = rp
            .finish_authentication(&state, &response, &credential.key)
            .map_err(|_| ClefError::PasskeyInvalid)?;
        credential.key.counter = verified.new_counter;
        credential.key.backup_state = Some(verified.backup_state);
        Ok(credential.owner)
    }
}

#[cfg(test)]
mod tests;
