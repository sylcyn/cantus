//! Core `ClefService` orchestrating registration, zero-knowledge login, MFA, Passkeys,
//! signed group epoch rotation, Octave Admin Escrow, and offline recovery.

use std::collections::BTreeMap;
use std::sync::Mutex;

use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, HybridKeyPair, HybridPublicKey, OpaqueClientLogin,
    OpaqueClientRegistration, OpaqueLoginRequest, OpaqueServerSetup, PaddingProfile, RecoveryCode,
    RecoveryKit, SigningKeyPair, UserMasterKey, VaultEnvelope, VaultRecipient, VerifyingKey,
    kdf_derive_key, random_array,
};
use cantus_tonic::secret::zeroize_slice;
use cantus_tonic::{GroupId, OctaveId, OpusId, RecordId, SecretBytes, UserId};

use crate::domain::auth::{
    BlindRegistrationStartRequest, BlindRegistrationStartResponse, LoginChallenge, LoginProof,
    OpaqueLoginChallenge, PasskeyAssertion, PasskeyCredentialRecord, PasswordCredentialRecord,
    StoredOpaqueChallenge, TotpCredentialRecord, build_passkey_transcript,
    derive_vault_kek_from_export_key, opaque_credential_id, umk_envelope_context,
};
use crate::domain::entities::{
    GroupRecord, OctaveRecord, OpusRecord, UserProfile, UserRecord, Username,
};
use crate::domain::password::PasswordPolicy;
use crate::domain::recovery_policy::advance;
use crate::domain::roster::{
    RosterEventKind, SignedRosterEvent, WrappedEpochGrant, replay_and_verify_roster,
    verify_roster_chain, wrap_epoch_key_for_recipient,
};
use crate::domain::token::{IdentityClaims, IdentityToken, MAX_TOKEN_GROUPS};
use crate::domain::totp::{TotpConfig, TotpSecret};
use crate::error::ClefError;
use crate::ports::store::ClefStore;

const DEFAULT_TOKEN_TTL_MS: u64 = 60 * 60 * 1_000; // 1 hour
const DEFAULT_CHALLENGE_TTL_MS: u64 = 2 * 60 * 1_000; // 2 minutes
const DEFAULT_MAX_AUTH_FAILURES: u32 = 5;
const DEFAULT_AUTH_RATE_WINDOW_MS: u64 = 60 * 1_000; // 1 minute
const MAX_AUTH_LOCKOUT_MS: u64 = 60 * 60 * 1_000; // 1 hour cap
/// Lockout cap for per-user buckets that are not scoped to a client tag: every caller shares
/// such a bucket, so one caller's failures must not lock the account owner out for long.
const MAX_UNSCOPED_AUTH_LOCKOUT_MS: u64 = 5 * 60 * 1_000;
const MAX_LOCKOUT_LEVEL: u32 = 10;
/// How long the cached census of stored `Argon2id` parameter sets is reused.
const ARGON2_CENSUS_TTL_MS: u64 = 30 * 1_000;
const MAX_RATE_LIMIT_BUCKETS: usize = 16_384;
/// While a bucket map is saturated with active lockouts it is re-scanned for expired entries at
/// most once per this interval, so a flood of fresh keys costs `O(1)` per failure instead of
/// `O(n)`.
const RATE_LIMIT_SATURATION_RESCAN_MS: u64 = 1_000;
/// Per-client failure threshold as a multiple of the per-`(user, client)` threshold.
const CLIENT_FAILURE_MULTIPLIER: u32 = 4;
// Aggregate per-account ceiling, counted for every failure regardless of which client caused it.
//
// The per-`(user, client)` bucket stops one client guessing, but an attacker rotating client tags
// (IPs) gets a fresh pair bucket each time; this bucket caps the *total* online guesses against
// one account. The trade-off is lockout abuse: anyone who can reach the threshold can lock the
// real owner out too. So the threshold is a large multiple of the per-pair one (a single client
// is stopped by its own pair bucket long before reaching it, and an attacker needs at least
// `ACCOUNT_FAILURE_MULTIPLIER` distinct client tags), and the lockout is short and flat (never
// exponential), so a distributed attacker can only deny service while actively spending that
// many clients every few minutes. With the defaults: 50 failures per minute lock the account for
// 5 minutes, bounding distributed guessing to roughly 14,000 attempts per account per day.
const ACCOUNT_FAILURE_MULTIPLIER: u32 = 10;
const ACCOUNT_LOCKOUT_WINDOWS: u64 = 5;
/// Unauthenticated login *begins* (password `KE1` or Passkey challenge requests) one client tag
/// may issue per rate window. Begins are not failures and never count against an account; the
/// budget only bounds how many live challenge rows one client can create (two windows' worth at
/// the default 2-minute challenge TTL), so filling the global challenge table needs hundreds of
/// distinct clients. Deployments where every user shares one tag (reverse proxy / NAT) share it.
const MAX_LOGIN_BEGINS_PER_CLIENT_WINDOW: u32 = 60;
// Second-factor (TOTP code or recovery code) failures are counted per account in their own
// bucket, whatever client tag they come from. Reaching this step already requires the password,
// so the threshold is low and lockouts escalate (15 minutes, doubling per further failure, up to
// a day), which keeps guessing a 6-digit code to a few attempts per day. The cost is that
// someone who knows the password can lock the owner's second-factor step; the owner should then
// change the password.
const MAX_SECOND_FACTOR_FAILURES: u32 = 5;
const SECOND_FACTOR_WINDOW_MS: u64 = 15 * 60 * 1_000;
const MAX_SECOND_FACTOR_LOCKOUT_MS: u64 = 24 * 60 * 60 * 1_000;
const TOTP_RECOVERY_CODE_CTX: &[u8] = b"cantus.clef.v1.totp-recovery-code\0";

#[derive(Debug, Clone, Copy)]
struct AuthRateBucket {
    failures: u32,
    window_start_ms: u64,
    locked_until_ms: u64,
    /// Escalation level: the next lockout lasts `base_lockout_ms << level`.
    level: u32,
    /// Duration of the most recent lockout (the quiet period that halves `level`).
    last_lockout_ms: u64,
    /// Start of the quiet time not yet credited against `level` (the last lockout's expiry).
    decay_from_ms: u64,
}

struct RateBuckets {
    map: BTreeMap<[u8; 32], AuthRateBucket>,
    /// Set when a failure could not be tracked because `map` was full of live buckets: until this
    /// time (or until space frees up) untracked keys are refused rather than silently allowed.
    saturated_until_ms: u64,
}

struct RateBucketMap {
    max_failures: u32,
    window_ms: u64,
    base_lockout_ms: u64,
    max_lockout_ms: u64,
    buckets: Mutex<RateBuckets>,
}

impl RateBucketMap {
    /// The first lockout lasts `base_lockout_ms`, doubling per consecutive lockout up to
    /// `max_lockout_ms`. The escalation level halves for each full quiet period as long as the
    /// last lockout, and at level zero the bucket counts `max_failures` afresh.
    const fn new(
        max_failures: u32,
        window_ms: u64,
        base_lockout_ms: u64,
        max_lockout_ms: u64,
    ) -> Self {
        Self {
            max_failures,
            window_ms,
            base_lockout_ms,
            max_lockout_ms,
            buckets: Mutex::new(RateBuckets {
                map: BTreeMap::new(),
                saturated_until_ms: 0,
            }),
        }
    }

    fn check_allowed(&self, key: [u8; 32], now_ms: u64) -> Result<(), ClefError> {
        if self.max_failures == 0 {
            return Ok(());
        }
        let guard = self
            .buckets
            .lock()
            .map_err(|_| ClefError::Storage("auth rate-limiter mutex poisoned".to_owned()))?;
        let refused = guard.map.get(&key).map_or_else(
            // Fail closed: while the map is saturated this key's failures cannot be counted.
            || guard.map.len() >= MAX_RATE_LIMIT_BUCKETS && now_ms < guard.saturated_until_ms,
            |bucket| now_ms < bucket.locked_until_ms,
        );
        if refused {
            return Err(ClefError::RateLimited);
        }
        Ok(())
    }

    fn record_failure(&self, key: [u8; 32], now_ms: u64) {
        self.record_failure_capped(key, now_ms, self.max_lockout_ms);
    }

    /// Records a failure, limiting any lockout it triggers to `lockout_cap_ms` (never below the
    /// base lockout).
    fn record_failure_capped(&self, key: [u8; 32], now_ms: u64, lockout_cap_ms: u64) {
        if self.max_failures == 0 {
            return;
        }
        let Ok(mut guard) = self.buckets.lock() else {
            return;
        };
        if !guard.map.contains_key(&key) && guard.map.len() >= MAX_RATE_LIMIT_BUCKETS {
            if now_ms < guard.saturated_until_ms {
                return;
            }
            // Drop buckets that are neither locked nor inside their counting window. Live buckets
            // are never evicted (that would let a flood erase lockouts and failure counts).
            let window = self.window_ms;
            let mut earliest_expiry_ms = u64::MAX;
            guard.map.retain(|_, b| {
                let expiry = b
                    .locked_until_ms
                    .max(b.window_start_ms.saturating_add(window));
                let live = now_ms < expiry;
                if live {
                    earliest_expiry_ms = earliest_expiry_ms.min(expiry);
                }
                live
            });
            if guard.map.len() >= MAX_RATE_LIMIT_BUCKETS {
                // Still full of buckets inside their window: make room by dropping the least
                // severe one that is not locked out. Forgetting a few unlocked failures gives an
                // attacker no more than a fresh client tag would, whereas refusing every new key
                // would let a flood of cheap tags block all new clients.
                let evict = guard
                    .map
                    .iter()
                    .filter(|(_, b)| now_ms >= b.locked_until_ms)
                    .min_by_key(|(_, b)| (b.level, b.failures, b.window_start_ms))
                    .map(|(k, _)| *k);
                if let Some(evict) = evict {
                    guard.map.remove(&evict);
                } else {
                    // Every bucket is an active lockout: those are never dropped, so fail closed.
                    guard.saturated_until_ms = earliest_expiry_ms
                        .max(now_ms.saturating_add(RATE_LIMIT_SATURATION_RESCAN_MS));
                    return;
                }
            }
        }
        let entry = guard.map.entry(key).or_insert(AuthRateBucket {
            failures: 0,
            window_start_ms: now_ms,
            locked_until_ms: 0,
            level: 0,
            last_lockout_ms: 0,
            decay_from_ms: 0,
        });
        // Escalation decays: each full quiet period as long as the last lockout halves the level,
        // and a bucket whose level reaches zero starts over with a fresh failure allowance.
        if entry.level > 0 && now_ms >= entry.locked_until_ms {
            let period = entry.last_lockout_ms.max(1);
            let periods = now_ms.saturating_sub(entry.decay_from_ms) / period;
            if periods > 0 {
                entry.level = u32::try_from(periods)
                    .ok()
                    .and_then(|shift| entry.level.checked_shr(shift))
                    .unwrap_or(0);
                entry.decay_from_ms = entry
                    .decay_from_ms
                    .saturating_add(periods.saturating_mul(period));
                if entry.level == 0 {
                    entry.failures = 0;
                    entry.window_start_ms = now_ms;
                }
            }
        }
        if entry.level == 0 {
            if now_ms.saturating_sub(entry.window_start_ms) >= self.window_ms {
                entry.failures = 0;
                entry.window_start_ms = now_ms;
            }
            entry.failures = entry.failures.saturating_add(1);
            if entry.failures < self.max_failures {
                return;
            }
        }
        // While escalated (`level > 0`) a single further failure locks again, for longer.
        let cap_ms = self
            .max_lockout_ms
            .min(lockout_cap_ms.max(self.base_lockout_ms));
        let uncapped_ms = self
            .base_lockout_ms
            .saturating_mul(1u64 << entry.level.min(MAX_LOCKOUT_LEVEL));
        let lockout = uncapped_ms.min(cap_ms);
        entry.locked_until_ms = now_ms.saturating_add(lockout);
        entry.last_lockout_ms = lockout;
        entry.decay_from_ms = entry.locked_until_ms;
        if uncapped_ms < cap_ms {
            entry.level = entry.level.saturating_add(1).min(MAX_LOCKOUT_LEVEL);
        }
    }

    fn reset(&self, key: [u8; 32]) {
        if let Ok(mut guard) = self.buckets.lock() {
            guard.map.remove(&key);
        }
    }
}

struct AuthRateLimiter {
    /// Per-`(user, client)` failures (per-user when no client tag is supplied).
    user_buckets: RateBucketMap,
    /// Per-client failures across all accounts.
    client_buckets: RateBucketMap,
    /// Aggregate per-account failures across all clients (see `ACCOUNT_FAILURE_MULTIPLIER`).
    account_buckets: RateBucketMap,
    /// Per-client login-begin budget (see `MAX_LOGIN_BEGINS_PER_CLIENT_WINDOW`).
    begin_budget: RateBucketMap,
    /// Per-account second-factor failures across all clients (see `MAX_SECOND_FACTOR_FAILURES`).
    second_factor_buckets: RateBucketMap,
}

impl AuthRateLimiter {
    const fn new(max_failures: u32, window_ms: u64) -> Self {
        let (begin_budget, second_factor_failures) = if max_failures == 0 {
            (0, 0)
        } else {
            (
                MAX_LOGIN_BEGINS_PER_CLIENT_WINDOW,
                MAX_SECOND_FACTOR_FAILURES,
            )
        };
        let account_lockout_ms = window_ms.saturating_mul(ACCOUNT_LOCKOUT_WINDOWS);
        Self {
            user_buckets: RateBucketMap::new(
                max_failures,
                window_ms,
                window_ms,
                MAX_AUTH_LOCKOUT_MS,
            ),
            client_buckets: RateBucketMap::new(
                max_failures.saturating_mul(CLIENT_FAILURE_MULTIPLIER),
                window_ms,
                window_ms,
                MAX_AUTH_LOCKOUT_MS,
            ),
            account_buckets: RateBucketMap::new(
                max_failures.saturating_mul(ACCOUNT_FAILURE_MULTIPLIER),
                window_ms,
                account_lockout_ms,
                account_lockout_ms,
            ),
            begin_budget: RateBucketMap::new(begin_budget, window_ms, window_ms, window_ms),
            second_factor_buckets: RateBucketMap::new(
                second_factor_failures,
                SECOND_FACTOR_WINDOW_MS,
                SECOND_FACTOR_WINDOW_MS,
                MAX_SECOND_FACTOR_LOCKOUT_MS,
            ),
        }
    }

    fn check_second_factor_allowed(&self, user_id: UserId, now_ms: u64) -> Result<(), ClefError> {
        self.second_factor_buckets
            .check_allowed(Self::user_key(user_id), now_ms)
    }

    /// Counts a failed TOTP or recovery code like any failed login, and in the per-account
    /// second-factor bucket. That bucket is deliberately never reset by a successful login, so
    /// the owner logging in does not refund an attacker's guesses.
    fn record_second_factor_failure(
        &self,
        user_id: UserId,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) {
        self.record_user_and_client_failure(user_id, client_tag, now_ms);
        self.second_factor_buckets
            .record_failure(Self::user_key(user_id), now_ms);
    }

    fn user_key(user_id: UserId) -> [u8; 32] {
        let mut key = [0u8; 32];
        key[0] = 0x01;
        key[1..17].copy_from_slice(user_id.as_bytes());
        key
    }

    fn client_user_key(user_id: UserId, client_tag: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(16 + client_tag.len());
        input.extend_from_slice(user_id.as_bytes());
        input.extend_from_slice(client_tag);
        kdf_derive_key("cantus.clef.v1.rate-limit.user-client", &input)
    }

    fn client_key(client_tag: &[u8]) -> [u8; 32] {
        kdf_derive_key("cantus.clef.v1.rate-limit.client", client_tag)
    }

    fn scoped_user_key(user_id: UserId, client_tag: Option<&[u8]>) -> [u8; 32] {
        client_tag.map_or_else(
            || Self::user_key(user_id),
            |tag| Self::client_user_key(user_id, tag),
        )
    }

    fn check_client_allowed(&self, client_tag: &[u8], now_ms: u64) -> Result<(), ClefError> {
        self.client_buckets
            .check_allowed(Self::client_key(client_tag), now_ms)
    }

    /// Charges one unauthenticated login begin to `client_tag`'s budget, refusing it once the
    /// budget for the current window is spent.
    fn charge_login_begin(&self, client_tag: &[u8], now_ms: u64) -> Result<(), ClefError> {
        let key = Self::client_key(client_tag);
        self.begin_budget.check_allowed(key, now_ms)?;
        self.begin_budget.record_failure(key, now_ms);
        Ok(())
    }

    fn check_user_or_pair_allowed(
        &self,
        user_id: UserId,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        self.account_buckets
            .check_allowed(Self::user_key(user_id), now_ms)?;
        self.user_buckets
            .check_allowed(Self::scoped_user_key(user_id, client_tag), now_ms)
    }

    fn record_client_failure(&self, client_tag: &[u8], now_ms: u64) {
        self.client_buckets
            .record_failure(Self::client_key(client_tag), now_ms);
    }

    fn record_user_and_client_failure(
        &self,
        user_id: UserId,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) {
        self.account_buckets
            .record_failure(Self::user_key(user_id), now_ms);
        let lockout_cap_ms = if client_tag.is_some() {
            MAX_AUTH_LOCKOUT_MS
        } else {
            MAX_UNSCOPED_AUTH_LOCKOUT_MS
        };
        self.user_buckets.record_failure_capped(
            Self::scoped_user_key(user_id, client_tag),
            now_ms,
            lockout_cap_ms,
        );
        if let Some(tag) = client_tag {
            self.client_buckets
                .record_failure(Self::client_key(tag), now_ms);
        }
    }

    /// Clears the per-`(user, client)` bucket after a successful login. The aggregate account
    /// bucket is deliberately left alone so the owner logging in does not refund an attacker.
    fn reset_user_or_pair(&self, user_id: UserId, client_tag: Option<&[u8]>) {
        self.user_buckets
            .reset(Self::scoped_user_key(user_id, client_tag));
    }
}

/// Hashes a client tag for storage beside a login challenge (the raw tag, e.g. an IP address, is
/// never persisted).
fn challenge_client_hash(client_tag: &[u8]) -> [u8; 32] {
    kdf_derive_key("cantus.clef.v1.challenge.client-tag", client_tag)
}

/// Picks the Octave reported for a fake (unknown / disabled account) login from the Opus's sorted
/// `octave_ids` using the keyed, per-lookup-hash value `pick`.
fn pick_fake_octave(octave_ids: &[OctaveId], pick: u64) -> OctaveId {
    let len = u64::try_from(octave_ids.len()).unwrap_or(u64::MAX);
    if len == 0 {
        return OctaveId::DEFAULT;
    }
    usize::try_from(pick % len)
        .ok()
        .and_then(|idx| octave_ids.get(idx))
        .copied()
        .unwrap_or(OctaveId::DEFAULT)
}

/// Stored `Argon2id` parameter sets with the number of credentials using each.
type Argon2Census = Vec<(Argon2Params, u64)>;

/// Picks the `Argon2id` parameters reported for a fake login: a draw from `census` (parameter
/// sets stored on real credentials, weighted by how many credentials use each) selected by the
/// keyed per-lookup-hash value `pick`, or `current` when no credential exists yet.
fn pick_fake_argon2_params(
    census: &[(Argon2Params, u64)],
    pick: u64,
    current: Argon2Params,
) -> Argon2Params {
    let total = census
        .iter()
        .fold(0u64, |acc, (_, count)| acc.saturating_add(*count));
    if total == 0 {
        return current;
    }
    let mut remaining = pick % total;
    for (params, count) in census {
        if remaining < *count {
            return *params;
        }
        remaining -= *count;
    }
    current
}

/// Input parameters for registering a new user account.
pub struct RegisterUserRequest {
    /// Target `Opus` (defaults to [`OpusId::DEFAULT`] in single-org apps).
    pub opus_id: OpusId,
    /// Target `Octave` (defaults to [`OctaveId::DEFAULT`] in single-location apps).
    pub octave_id: OctaveId,
    /// Validated username.
    pub username: Username,
    /// Plaintext password (validated and stretched client-side; never persisted).
    pub password: String,
    /// Optional profile carrying custom attributes (e.g., `email`, `department`).
    pub profile: UserProfile,
}

impl RegisterUserRequest {
    /// Starts a fluent registration request defaulting to the single-org (`OpusId::DEFAULT`) and
    /// single-location (`OctaveId::DEFAULT`) workspace.
    pub fn new(username: Username, password: impl Into<String>) -> Self {
        let profile = UserProfile::new(&username);
        Self {
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            username,
            password: password.into(),
            profile,
        }
    }

    /// Targets a specific `Opus` (organization).
    #[must_use]
    pub const fn in_opus(mut self, opus_id: OpusId) -> Self {
        self.opus_id = opus_id;
        self
    }

    /// Targets a specific `Octave` (location / tenant).
    #[must_use]
    pub const fn in_octave(mut self, octave_id: OctaveId) -> Self {
        self.octave_id = octave_id;
        self
    }

    /// Replaces the encrypted [`UserProfile`].
    #[must_use]
    pub fn with_profile(mut self, profile: UserProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Attaches a custom encrypted profile attribute (e.g., `"department"`).
    #[must_use]
    pub fn with_attr(
        mut self,
        key: impl Into<String>,
        value: crate::domain::entities::AttributeValue,
    ) -> Self {
        self.profile.set_attribute(key, value);
        self
    }

    /// Attaches an optional encrypted `"email"` profile attribute.
    #[must_use]
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.profile.set_attribute(
            "email",
            crate::domain::entities::AttributeValue::Text(email.into()),
        );
        self
    }
}

/// Zero-knowledge RFC 9807 `OPAQUE` registration payload constructed strictly client-side for
/// Mode 3 network nodes.
///
/// Contains only blinded username hashes, public keys, `OPAQUE` registration records, and
/// `Fermata`-encrypted envelopes—never plaintext usernames, emails, passwords, or master keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindRegistrationPayload {
    /// Blind user identity record.
    pub user: UserRecord,
    /// RFC 9807 `OPAQUE` password credential record (zero offline-crackable verifier).
    pub credential: PasswordCredentialRecord,
}

/// Client-side ephemeral state for two-step Mode 3 blind `OPAQUE` registration.
pub struct OpaqueRegistrationClient {
    opus_id: OpusId,
    octave_id: OctaveId,
    lookup_hash: [u8; 32],
    profile: UserProfile,
    inner: OpaqueClientRegistration,
}

impl OpaqueRegistrationClient {
    /// Step 1 (client-side): validates password policy, blinds the password onto Ristretto255,
    /// and returns `(client_state, BlindRegistrationStartRequest)` for the server/broker.
    pub fn start(
        req: &RegisterUserRequest,
        password_policy: &PasswordPolicy,
    ) -> Result<(Self, BlindRegistrationStartRequest), ClefError> {
        password_policy
            .validate(&req.password, Some(&req.username))
            .map_err(ClefError::PasswordPolicyViolation)?;

        let lookup_hash = req.username.lookup_hash(req.opus_id);
        let (inner, opaque_request) = OpaqueClientRegistration::start(req.password.as_bytes())?;
        Ok((
            Self {
                opus_id: req.opus_id,
                octave_id: req.octave_id,
                lookup_hash,
                profile: req.profile.clone(),
                inner,
            },
            BlindRegistrationStartRequest {
                opus_id: req.opus_id,
                octave_id: req.octave_id,
                username_lookup_hash: lookup_hash,
                opaque_request,
            },
        ))
    }

    /// Step 2 (client-side): enforces [`Argon2Params::MIN_PRODUCTION`], unblinds the server's
    /// OPRF evaluation, stretches via `Argon2id`, generates client keys and Personal Recovery Kit,
    /// seals `UserMasterKey` under the `OPAQUE` `export_key`, and returns
    /// `(BlindRegistrationPayload, RegisteredUser)`.
    ///
    /// For fast unit tests or explicitly constrained devices, use [`Self::finish_with_floor`].
    pub fn finish(
        self,
        resp: &BlindRegistrationStartResponse,
        now_ms: u64,
    ) -> Result<(BlindRegistrationPayload, RegisteredUser), ClefError> {
        self.finish_with_floor(resp, Argon2Params::MIN_PRODUCTION, now_ms)
    }

    /// Step 2 (client-side) enforcing an explicit minimum [`Argon2Params`] floor before
    /// stretching the password.
    pub fn finish_with_floor(
        self,
        resp: &BlindRegistrationStartResponse,
        min_argon2_floor: Argon2Params,
        now_ms: u64,
    ) -> Result<(BlindRegistrationPayload, RegisteredUser), ClefError> {
        if resp.opus_id != self.opus_id || resp.octave_id != self.octave_id {
            return Err(ClefError::Unauthorized);
        }
        resp.argon2_params.meets_floor(min_argon2_floor)?;

        let user_id = resp.user_id;
        let cred_id = opaque_credential_id(self.opus_id, self.octave_id, user_id);
        let (opaque_record, export_key) = self.inner.finish_with_floor(
            &resp.opaque_response,
            &cred_id,
            resp.argon2_params,
            min_argon2_floor,
        )?;
        let vault_kek = derive_vault_kek_from_export_key(&export_key)?;

        let master_key = UserMasterKey::generate()?;
        let recovery_kit = RecoveryKit::generate()?;
        let encryption_keypair = HybridKeyPair::generate()?;
        let signing_keypair = SigningKeyPair::generate()?;

        let umk_ctx = umk_envelope_context(self.opus_id, self.octave_id, user_id, 1);
        let encrypted_umk = VaultEnvelope::seal(
            &umk_ctx,
            master_key.as_bytes(),
            &[VaultRecipient::Epoch(&vault_kek)],
            PaddingProfile::Bucket256,
        )?;

        let recovery_wrapped_umk = recovery_kit.wrap_master_key(&master_key)?;

        let profile_app_key =
            master_key.derive_app_key(self.opus_id, self.octave_id, "cantus.clef.profile")?;
        let profile_ctx = EnvelopeContext {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id: RecordId::from_bytes(*user_id.as_bytes()),
            version: 1,
        };
        let mut profile_bytes = self.profile.to_canonical_bytes()?;
        let encrypted_profile = VaultEnvelope::seal_for_app(
            &profile_ctx,
            &profile_bytes,
            &profile_app_key,
            PaddingProfile::Bucket256,
        );
        zeroize_slice(&mut profile_bytes);
        let encrypted_profile = encrypted_profile?;

        let user = UserRecord {
            user_id,
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            username_lookup_hash: self.lookup_hash,
            encryption_public_key: encryption_keypair.public_key().clone(),
            signing_verifying_key: signing_keypair.verifying_key(),
            encrypted_profile,
            recovery_wrapped_umk,
            disabled: false,
            min_token_issued_at_ms: 0,
            revision: 0,
            session_generation: 0,
            created_at_ms: now_ms,
        };

        let credential = PasswordCredentialRecord {
            user_id,
            argon2_params: resp.argon2_params,
            opaque_record,
            encrypted_umk,
            credential_version: 1,
        };

        Ok((
            BlindRegistrationPayload { user, credential },
            RegisteredUser {
                user_id,
                master_key,
                recovery_kit,
                encryption_keypair,
                signing_keypair,
            },
        ))
    }
}

/// Client-side output from user registration, containing secrets that stay strictly on the client.
pub struct RegisteredUser {
    /// Newly assigned opaque 128-bit user ID.
    pub user_id: UserId,
    /// User's unlocked root [`UserMasterKey`].
    pub master_key: UserMasterKey,
    /// Printable Personal [`RecoveryKit`] (display once to the user).
    pub recovery_kit: RecoveryKit,
    /// User's hybrid post-quantum keypair (`X25519 + ML-KEM-768`) for group key sharing.
    pub encryption_keypair: HybridKeyPair,
    /// User's `Ed25519` signing keypair for signing client & admin assertions.
    pub signing_keypair: SigningKeyPair,
}

/// Output returned by the authority upon successful password or Passkey authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSession {
    /// Stateless `Ed25519`-signed token verifiable 100% offline by any app.
    pub token: IdentityToken,
    /// Encrypted `UserMasterKey` envelope released ONLY after proof + MFA verification.
    pub encrypted_umk: Option<Vec<u8>>,
    /// Credential version bound into `encrypted_umk`'s AAD.
    pub credential_version: u64,
}

/// Input parameters for creating a new cryptographic `Group`.
pub struct CreateGroupRequest<'a> {
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Admin user authoring the initial signed roster event.
    pub admin_user_id: UserId,
    /// Admin's `Ed25519` signing keypair.
    pub admin_signing_keypair: &'a SigningKeyPair,
    /// Founding member `UserId`s receiving wrapped epoch `1` grants.
    pub initial_members: &'a [UserId],
    /// `Fermata`-encrypted group metadata (e.g., human-readable group name).
    pub encrypted_metadata: Vec<u8>,
}

/// Result of creating a new `Group` with its initial cryptographic epoch.
pub struct CreatedGroup {
    /// Persisted group record.
    pub group: GroupRecord,
    /// Epoch `1` symmetric key (held client-side by authorized members).
    pub epoch_key: EpochKey,
    /// Initial `seq = 1` Admin-signed roster event.
    pub event: SignedRosterEvent,
}

/// Result of revoking a member and rotating a group's epoch key.
pub struct RotatedGroupEpoch {
    /// Fresh `epoch + 1` symmetric key inaccessible to the revoked member.
    pub new_epoch_key: EpochKey,
    /// Newly appended Admin-signed roster event.
    pub event: SignedRosterEvent,
}

/// Clean Architecture Application Service for `cantus-clef`.
pub struct ClefService<S: ClefStore> {
    store: S,
    authority_keypair: SigningKeyPair,
    totp_seal_key: EpochKey,
    opaque_setup: Option<OpaqueServerSetup>,
    password_policy: PasswordPolicy,
    pub(super) argon2_params: Argon2Params,
    totp_config: TotpConfig,
    token_ttl_ms: u64,
    token_audience: Option<String>,
    rate_limiter: AuthRateLimiter,
    /// `(refreshed_at_ms, census)` cache of [`ClefStore::count_password_argon2_params`].
    argon2_census: Mutex<Option<(u64, Argon2Census)>>,
}

impl<S: ClefStore> ClefService<S> {
    /// Constructs a new `ClefService` over `store`.
    pub fn new(store: S, authority_keypair: SigningKeyPair, totp_seal_key: EpochKey) -> Self {
        Self {
            store,
            authority_keypair,
            totp_seal_key,
            opaque_setup: None,
            password_policy: PasswordPolicy::standard(),
            argon2_params: Argon2Params::INTERACTIVE,
            totp_config: TotpConfig::default(),
            token_ttl_ms: DEFAULT_TOKEN_TTL_MS,
            token_audience: None,
            rate_limiter: AuthRateLimiter::new(
                DEFAULT_MAX_AUTH_FAILURES,
                DEFAULT_AUTH_RATE_WINDOW_MS,
            ),
            argon2_census: Mutex::new(None),
        }
    }

    /// Configures a dedicated [`OpaqueServerSetup`] (`oprf_seed` + `X25519` AKE keypair) kept
    /// separate from the SQLite database so DB dumps cannot mount offline password attacks.
    #[must_use]
    pub fn with_opaque_setup(mut self, setup: OpaqueServerSetup) -> Self {
        self.opaque_setup = Some(setup);
        self
    }

    /// Stamps an explicit `audience` claim (e.g. `"cantus-echo"`) into all issued
    /// [`IdentityToken`]s and enforces that exact audience in [`Self::verify_session_token`].
    #[must_use]
    pub fn with_token_audience(mut self, audience: impl Into<String>) -> Self {
        self.token_audience = Some(audience.into());
        self
    }

    /// Configures per-account failed authentication rate limiting (`max_failures` within
    /// `window_ms` triggers exponential lockout; pass `0` to disable in synthetic benchmarks).
    ///
    /// `max_failures` is the per-`(user, client)` threshold (per-user without a client tag). The
    /// per-client threshold (`4x`) and the aggregate per-account ceiling across all clients
    /// (`10x`, flat lockout of 5 windows) are derived from it, and each client tag may issue at
    /// most 60 unauthenticated login begins per window.
    ///
    /// Failed TOTP or recovery codes are also limited per account, whatever client they come
    /// from: 5 failures within 15 minutes lock the second-factor step for 15 minutes, doubling
    /// with each further failure up to 24 hours. This limit does not depend on `window_ms` and is
    /// disabled only together with the rest (`max_failures == 0`). Anyone who knows the password
    /// can trigger it and so lock the owner's second-factor step.
    #[must_use]
    pub fn with_auth_rate_limit(mut self, max_failures: u32, window_ms: u64) -> Self {
        self.rate_limiter = AuthRateLimiter::new(max_failures, window_ms);
        self
    }

    /// Configures a custom [`PasswordPolicy`] (e.g., [`PasswordPolicy::enterprise`]).
    #[must_use]
    pub fn with_password_policy(mut self, policy: PasswordPolicy) -> Self {
        self.password_policy = policy;
        self
    }

    /// Configures custom `Argon2id` parameters (useful for device-tuned cost or fast tests).
    #[must_use]
    pub const fn with_argon2_params(mut self, params: Argon2Params) -> Self {
        self.argon2_params = params;
        self
    }

    /// Configures the lifetime of issued offline-verifiable [`IdentityToken`]s.
    #[must_use]
    pub const fn with_token_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.token_ttl_ms = ttl_ms;
        self
    }

    /// Returns a reference to the underlying storage adapter.
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Parameters given to new password credentials.
    pub const fn argon2_params(&self) -> Argon2Params {
        self.argon2_params
    }

    pub(super) fn reset_login_failures(&self, user_id: UserId, client_tag: Option<&[u8]>) {
        self.rate_limiter.reset_user_or_pair(user_id, client_tag);
    }

    /// Returns the `Opus` authority's `Ed25519` public key for offline token verification.
    pub const fn authority_verifying_key(&self) -> VerifyingKey {
        self.authority_keypair.verifying_key()
    }

    /// Idempotently initializes the implicit single-`Opus` (`OpusId::DEFAULT`) and single-`Octave`
    /// (`OctaveId::DEFAULT`) records so standalone apps require zero multi-tenant boilerplate.
    pub fn bootstrap_default_workspace(&self, now_ms: u64) -> Result<(), ClefError> {
        if self.store.get_opus(OpusId::DEFAULT)?.is_none() {
            let opus = OpusRecord {
                opus_id: OpusId::DEFAULT,
                authority_verifying_key: self.authority_keypair.verifying_key(),
                encrypted_metadata: Vec::new(),
                created_at_ms: now_ms,
            };
            self.store.save_opus(&opus)?;
        }

        if self.store.get_octave(OctaveId::DEFAULT)?.is_none() {
            let octave = OctaveRecord {
                octave_id: OctaveId::DEFAULT,
                opus_id: OpusId::DEFAULT,
                escrow_public_key: None,
                encrypted_metadata: Vec::new(),
                created_at_ms: now_ms,
            };
            self.store.save_octave(&octave)?;
        }

        Ok(())
    }

    /// Creates an additional `Opus` (organization) for multi-org deployments.
    pub fn create_opus(
        &self,
        encrypted_metadata: Vec<u8>,
        now_ms: u64,
    ) -> Result<OpusRecord, ClefError> {
        let opus = OpusRecord {
            opus_id: OpusId::from_bytes(random_array::<16>()?),
            authority_verifying_key: self.authority_keypair.verifying_key(),
            encrypted_metadata,
            created_at_ms: now_ms,
        };
        self.store.create_opus(&opus)?;
        Ok(opus)
    }

    /// Creates a new `Octave` (tenant / branch / home location) inside an existing `Opus`.
    pub fn create_octave(
        &self,
        opus_id: OpusId,
        escrow_public_key: Option<HybridPublicKey>,
        encrypted_metadata: Vec<u8>,
        now_ms: u64,
    ) -> Result<OctaveRecord, ClefError> {
        if self.store.get_opus(opus_id)?.is_none() {
            return Err(ClefError::NotFound);
        }
        let octave = OctaveRecord {
            octave_id: OctaveId::from_bytes(random_array::<16>()?),
            opus_id,
            escrow_public_key,
            encrypted_metadata,
            created_at_ms: now_ms,
        };
        self.store.create_octave(&octave)?;
        Ok(octave)
    }

    /// Enables or rotates the optional enterprise **Octave Admin Escrow** public key on an `Octave`.
    pub fn set_octave_escrow(
        &self,
        octave_id: OctaveId,
        escrow_public_key: Option<HybridPublicKey>,
    ) -> Result<OctaveRecord, ClefError> {
        let mut octave = self
            .store
            .get_octave(octave_id)?
            .ok_or(ClefError::NotFound)?;
        octave.escrow_public_key = escrow_public_key;
        self.store.save_octave(&octave)?;
        Ok(octave)
    }

    /// Registers a new user with password policy enforcement, `OPAQUE` credential registration,
    /// encrypted optional profile attributes, and a Personal Recovery Kit.
    pub fn register_user(
        &self,
        req: &RegisterUserRequest,
        now_ms: u64,
    ) -> Result<RegisteredUser, ClefError> {
        let (reg_client, start_req) = OpaqueRegistrationClient::start(req, &self.password_policy)?;
        let start_resp = self.begin_blind_registration(&start_req)?;
        let (payload, registered) =
            reg_client.finish_with_floor(&start_resp, self.argon2_params, now_ms)?;
        self.commit_blind_registration(&payload)?;
        Ok(registered)
    }

    /// Blind Mode 3 server-side Step 1 of `OPAQUE` registration: validates scope existence,
    /// allocates an opaque `UserId`, evaluates the blinded Ristretto255 password element, and
    /// returns [`BlindRegistrationStartResponse`].
    ///
    /// Persists nothing and does not reveal whether the username is already taken: a taken
    /// username only fails at [`Self::commit_blind_registration`].
    pub fn begin_blind_registration(
        &self,
        req: &BlindRegistrationStartRequest,
    ) -> Result<BlindRegistrationStartResponse, ClefError> {
        let octave = self
            .store
            .get_octave(req.octave_id)?
            .ok_or(ClefError::NotFound)?;
        if octave.opus_id != req.opus_id {
            return Err(ClefError::NotFound);
        }
        self.begin_blind_registration_unscoped(req)
    }

    /// Same as [`Self::begin_blind_registration`] without requiring the target `Octave` to exist
    /// yet, for callers that create the workspace when the registration commits
    /// ([`Self::commit_founding_registration`]). The response is identical in shape for every
    /// request and nothing is persisted.
    pub fn begin_blind_registration_unscoped(
        &self,
        req: &BlindRegistrationStartRequest,
    ) -> Result<BlindRegistrationStartResponse, ClefError> {
        let user_id = UserId::from_bytes(random_array::<16>()?);
        let cred_id = opaque_credential_id(req.opus_id, req.octave_id, user_id);
        let opaque_response = self.with_resolved_opaque_setup(|setup| {
            Ok(setup.evaluate_registration(&req.opaque_request, &cred_id)?)
        })?;
        Ok(BlindRegistrationStartResponse {
            user_id,
            opus_id: req.opus_id,
            octave_id: req.octave_id,
            argon2_params: self.argon2_params,
            opaque_response,
        })
    }

    /// Blind Mode 3 server-side Step 2 of `OPAQUE` registration: validates scope existence and
    /// uniqueness, then atomically persists the encrypted user + `OPAQUE` credential record.
    pub fn commit_blind_registration(
        &self,
        payload: &BlindRegistrationPayload,
    ) -> Result<(), ClefError> {
        let octave = self
            .store
            .get_octave(payload.user.octave_id)?
            .ok_or(ClefError::NotFound)?;
        if octave.opus_id != payload.user.opus_id {
            return Err(ClefError::NotFound);
        }
        if payload.credential.user_id != payload.user.user_id {
            return Err(ClefError::Unauthorized);
        }
        payload.credential.argon2_params.validate_bounds()?;
        if self
            .store
            .find_user_by_lookup_hash(payload.user.opus_id, &payload.user.username_lookup_hash)?
            .is_some()
        {
            return Err(ClefError::AlreadyExists);
        }
        self.store
            .create_user_with_password(&payload.user, &payload.credential)
    }

    /// Validates `payload` and works out which workspace rows its registration still needs:
    /// `(new Opus, new Octave)`, each `None` when that row already exists.
    ///
    /// Fails with [`ClefError::NotFound`] when the target `Octave` exists under a different
    /// `Opus`. Persists nothing; pass the result to [`ClefStore::create_registration`] so the
    /// missing rows are created (create-only) in the same transaction as the user.
    pub fn plan_founding_registration(
        &self,
        payload: &BlindRegistrationPayload,
        now_ms: u64,
    ) -> Result<(Option<OpusRecord>, Option<OctaveRecord>), ClefError> {
        if payload.credential.user_id != payload.user.user_id {
            return Err(ClefError::Unauthorized);
        }
        payload.credential.argon2_params.validate_bounds()?;
        if let Some(octave) = self.store.get_octave(payload.user.octave_id)? {
            if octave.opus_id != payload.user.opus_id {
                return Err(ClefError::NotFound);
            }
            return Ok((None, None));
        }
        let new_opus = if self.store.get_opus(payload.user.opus_id)?.is_some() {
            None
        } else {
            Some(OpusRecord {
                opus_id: payload.user.opus_id,
                authority_verifying_key: self.authority_keypair.verifying_key(),
                encrypted_metadata: Vec::new(),
                created_at_ms: now_ms,
            })
        };
        let new_octave = OctaveRecord {
            octave_id: payload.user.octave_id,
            opus_id: payload.user.opus_id,
            escrow_public_key: None,
            encrypted_metadata: Vec::new(),
            created_at_ms: now_ms,
        };
        Ok((new_opus, Some(new_octave)))
    }

    /// Commits a registration whose `Opus` and/or `Octave` may not exist yet, creating the missing
    /// rows and the user atomically. Existing workspace rows are never modified.
    pub fn commit_founding_registration(
        &self,
        payload: &BlindRegistrationPayload,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        let (new_opus, new_octave) = self.plan_founding_registration(payload, now_ms)?;
        self.store.create_registration(
            new_opus.as_ref(),
            new_octave.as_ref(),
            &payload.user,
            &payload.credential,
            None,
        )
    }

    /// Decrypts a user's encrypted profile (display username + optional custom attributes) client-side.
    pub fn decrypt_user_profile(
        &self,
        user_id: UserId,
        master_key: &UserMasterKey,
    ) -> Result<UserProfile, ClefError> {
        let user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        let profile_app_key =
            master_key.derive_app_key(user.opus_id, user.octave_id, "cantus.clef.profile")?;
        let profile_ctx = EnvelopeContext {
            opus_id: user.opus_id,
            octave_id: user.octave_id,
            record_id: RecordId::from_bytes(*user.user_id.as_bytes()),
            version: 1,
        };
        let raw =
            VaultEnvelope::open_with_app(&profile_ctx, &user.encrypted_profile, &profile_app_key)?;
        UserProfile::from_canonical_bytes(&raw)
    }

    /// Step 1 of RFC 9807 `OPAQUE` password login (`KE1 -> KE2`) for `username`.
    ///
    /// Unknown or disabled accounts receive an RFC 9807 fake `KE2` indistinguishable on the wire
    /// from an active account (and are rate limited the same way), preventing username and status
    /// enumeration.
    pub fn begin_login(
        &self,
        opus_id: OpusId,
        username: &Username,
        ke1: &OpaqueLoginRequest,
        now_ms: u64,
    ) -> Result<OpaqueLoginChallenge, ClefError> {
        let lookup_hash = username.lookup_hash(opus_id);
        self.begin_login_by_lookup_hash(opus_id, &lookup_hash, ke1, now_ms)
    }

    /// Blind Mode 3 equivalent of [`Self::begin_login`]: accepts a client-computed `lookup_hash`
    /// and `OPAQUE` `KE1` so neither plaintext usernames nor passwords cross the wire.
    ///
    /// Returns an RFC 9807 fake `KE2` for unknown or disabled accounts and stores an equivalent
    /// sealed (always-failing) challenge for it, so real and fake logins do the same storage work
    /// and are rate limited identically. Lookup keys locked by the rate limiter return
    /// [`ClefError::RateLimited`] whether or not an account exists behind them.
    pub fn begin_login_by_lookup_hash(
        &self,
        opus_id: OpusId,
        lookup_hash: &[u8; 32],
        ke1: &OpaqueLoginRequest,
        now_ms: u64,
    ) -> Result<OpaqueLoginChallenge, ClefError> {
        self.begin_login_by_lookup_hash_for_client(opus_id, lookup_hash, ke1, None, now_ms)
    }

    /// Peer-aware variant of [`Self::begin_login_by_lookup_hash`]: when `client_tag` (e.g., remote
    /// peer IP bytes) is supplied, rate limits apply per `(user_id, client_tag)` AND per
    /// `client_tag` so an attacker at one IP cannot lock out a legitimate user at another IP, and
    /// the client's begins are budgeted so it cannot flood the challenge table. An aggregate
    /// per-account ceiling across all clients always applies.
    pub fn begin_login_by_lookup_hash_for_client(
        &self,
        opus_id: OpusId,
        lookup_hash: &[u8; 32],
        ke1: &OpaqueLoginRequest,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<OpaqueLoginChallenge, ClefError> {
        if let Some(tag) = client_tag {
            self.rate_limiter.check_client_allowed(tag, now_ms)?;
            self.rate_limiter.charge_login_begin(tag, now_ms)?;
        }

        let expires_at_ms = now_ms.saturating_add(DEFAULT_CHALLENGE_TTL_MS);
        let challenge_id = random_array::<16>()?;

        let active = match self.store.find_user_by_lookup_hash(opus_id, lookup_hash)? {
            Some(user) if !user.disabled => self
                .store
                .get_password_credential(user.user_id)?
                .map(|cred| (user, cred)),
            _ => None,
        };

        // Loaded for real and fake logins alike so both do the same storage work.
        let argon2_census = self.argon2_census(now_ms)?;

        let (user_id, octave_id, session_generation, ke2, sealed_state) =
            if let Some((user, cred)) = active {
                self.rate_limiter
                    .check_user_or_pair_allowed(user.user_id, client_tag, now_ms)?;
                let cred_id = opaque_credential_id(user.opus_id, user.octave_id, user.user_id);
                let (ke2, sealed_state) = self.with_resolved_opaque_setup(|setup| {
                    let (ke2, state) = setup.start_login(
                        ke1,
                        &cred.opaque_record,
                        &cred_id,
                        cred.argon2_params,
                    )?;
                    let sealed_state = setup.seal_login_state(&challenge_id, &state)?;
                    Ok((ke2, sealed_state))
                })?;
                (
                    user.user_id,
                    user.octave_id,
                    user.session_generation,
                    ke2,
                    sealed_state,
                )
            } else {
                // Unknown or disabled account: answer with a fake KE2 for an identity derived
                // deterministically from the server-secret OPRF seed and the lookup hash (stable
                // across repeated queries, unpredictable to clients), and treat that identity exactly
                // like a real one: same limiter checks, same sealed challenge row (it can never pass
                // `finish`), so neither lockout behaviour nor storage work reveals whether the
                // account exists.
                let mut octave_ids: Vec<OctaveId> = self
                    .store
                    .list_octaves(opus_id)?
                    .iter()
                    .map(|o| o.octave_id)
                    .collect();
                octave_ids.sort_unstable();
                self.with_resolved_opaque_setup(|setup| {
                    let mut seed_in = Vec::with_capacity(setup.oprf_seed_bytes().len() + 48);
                    seed_in.extend_from_slice(setup.oprf_seed_bytes());
                    seed_in.extend_from_slice(opus_id.as_bytes());
                    seed_in.extend_from_slice(lookup_hash);
                    let uid_digest = kdf_derive_key("cantus.clef.v1.opaque.fake-uid", &seed_in);
                    let octave_digest =
                        kdf_derive_key("cantus.clef.v1.opaque.fake-octave", &seed_in);
                    let argon2_digest =
                        kdf_derive_key("cantus.clef.v1.opaque.fake-argon2", &seed_in);
                    zeroize_slice(&mut seed_in);
                    let mut uid_bytes = [0u8; 16];
                    uid_bytes.copy_from_slice(&uid_digest[..16]);
                    let fake_uid = UserId::from_bytes(uid_bytes);
                    // Spread fake accounts over the Opus's Octaves like real ones, instead of always
                    // reporting the first Octave.
                    let mut pick_bytes = [0u8; 8];
                    pick_bytes.copy_from_slice(&octave_digest[..8]);
                    let fake_octave_id =
                        pick_fake_octave(&octave_ids, u64::from_be_bytes(pick_bytes));

                    self.rate_limiter
                        .check_user_or_pair_allowed(fake_uid, client_tag, now_ms)?;
                    let fake_cred_id = opaque_credential_id(opus_id, fake_octave_id, fake_uid);
                    // Report `Argon2id` parameters drawn from the ones stored on real credentials
                    // (stable per lookup hash), so a change of the server default does not mark
                    // every unknown account.
                    let mut argon2_pick = [0u8; 8];
                    argon2_pick.copy_from_slice(&argon2_digest[..8]);
                    let fake_params = pick_fake_argon2_params(
                        &argon2_census,
                        u64::from_be_bytes(argon2_pick),
                        self.argon2_params,
                    );
                    let (fake_ke2, fake_state) =
                        setup.start_fake_login(ke1, &fake_cred_id, fake_params)?;
                    let sealed_state = setup.seal_login_state(&challenge_id, &fake_state)?;
                    Ok((fake_uid, fake_octave_id, 0, fake_ke2, sealed_state))
                })?
            };

        self.store.save_opaque_challenge(
            &StoredOpaqueChallenge {
                challenge_id,
                user_id,
                opus_id,
                octave_id,
                sealed_state,
                session_generation,
                expires_at_ms,
            },
            client_tag.map(challenge_client_hash).as_ref(),
            now_ms,
        )?;
        Ok(OpaqueLoginChallenge {
            challenge_id,
            user_id,
            opus_id,
            octave_id,
            ke2,
            expires_at_ms,
        })
    }

    /// Step 2 of RFC 9807 `OPAQUE` password login (`KE3`): verifies the client's `3DH` MAC and
    /// optional TOTP / recovery code, then issues an offline-verifiable [`IdentityToken`] and
    /// releases `encrypted_umk`.
    pub fn finish_password_login(
        &self,
        proof: &LoginProof,
        now_ms: u64,
    ) -> Result<AuthenticatedSession, ClefError> {
        self.finish_password_login_for_client(proof, None, now_ms)
    }

    /// Peer-aware variant of [`Self::finish_password_login`]: scopes rate-limit accounting to
    /// `(user_id, client_tag)` and `client_tag` when `client_tag` is provided.
    pub fn finish_password_login_for_client(
        &self,
        proof: &LoginProof,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<AuthenticatedSession, ClefError> {
        if let Some(tag) = client_tag {
            self.rate_limiter.check_client_allowed(tag, now_ms)?;
        }
        let Some(stored) = self.store.take_opaque_challenge(&proof.challenge_id)? else {
            if let Some(tag) = client_tag {
                self.rate_limiter.record_client_failure(tag, now_ms);
            }
            return Err(ClefError::AuthenticationFailed);
        };
        self.rate_limiter
            .check_user_or_pair_allowed(stored.user_id, client_tag, now_ms)?;
        if now_ms >= stored.expires_at_ms {
            self.rate_limiter
                .record_user_and_client_failure(stored.user_id, client_tag, now_ms);
            return Err(ClefError::AuthenticationFailed);
        }

        // Verify the proof before loading the account: challenges issued for unknown or disabled
        // accounts (fake `KE2`) always fail here and are counted like any wrong password.
        let Ok(state) = self.with_resolved_opaque_setup(|setup| {
            Ok(setup.open_login_state(&stored.challenge_id, &stored.sealed_state)?)
        }) else {
            self.rate_limiter
                .record_user_and_client_failure(stored.user_id, client_tag, now_ms);
            return Err(ClefError::AuthenticationFailed);
        };
        if state.finish(&proof.ke3).is_err() {
            self.rate_limiter
                .record_user_and_client_failure(stored.user_id, client_tag, now_ms);
            return Err(ClefError::AuthenticationFailed);
        }

        let user = self
            .store
            .get_user(stored.user_id)?
            .ok_or(ClefError::AuthenticationFailed)?;
        if user.disabled || user.session_generation != stored.session_generation {
            return Err(ClefError::AuthenticationFailed);
        }
        let cred = self
            .store
            .get_password_credential(user.user_id)?
            .ok_or(ClefError::AuthenticationFailed)?;

        // Enforce TOTP MFA (or single-use hyphenated TOTP recovery code) if enabled on this user.
        // Second-factor failures are limited per account across all clients (see
        // `MAX_SECOND_FACTOR_FAILURES`).
        if let Some(totp_rec) = self.store.get_totp_credential(user.user_id)?
            && totp_rec.enabled
        {
            self.rate_limiter
                .check_second_factor_allowed(user.user_id, now_ms)?;
            if let Some(code) = proof.totp_code {
                let secret = self.unseal_totp_secret(&user, &totp_rec)?;
                let matched_step = match secret.verify_code(
                    code,
                    now_ms / 1_000,
                    totp_rec.last_used_step,
                    self.totp_config,
                ) {
                    Ok(step) => step,
                    Err(e) => {
                        self.rate_limiter.record_second_factor_failure(
                            user.user_id,
                            client_tag,
                            now_ms,
                        );
                        return Err(e);
                    }
                };
                self.store
                    .update_totp_last_step(user.user_id, matched_step)?;
            } else if let Some(ref raw_recovery_code) = proof.totp_recovery_code {
                let Ok(parsed) = RecoveryCode::from_printable(raw_recovery_code) else {
                    self.rate_limiter.record_second_factor_failure(
                        user.user_id,
                        client_tag,
                        now_ms,
                    );
                    return Err(ClefError::InvalidTotpCode);
                };
                let code_hash = self.totp_recovery_code_hash(user.user_id, &parsed)?;
                if !self
                    .store
                    .consume_totp_recovery_code(user.user_id, &code_hash)?
                {
                    self.rate_limiter.record_second_factor_failure(
                        user.user_id,
                        client_tag,
                        now_ms,
                    );
                    return Err(ClefError::InvalidTotpCode);
                }
            } else {
                return Err(ClefError::TotpRequired);
            }
        }

        self.rate_limiter
            .reset_user_or_pair(stored.user_id, client_tag);
        let token = self.issue_identity_token(&user, now_ms)?;
        Ok(AuthenticatedSession {
            token,
            encrypted_umk: Some(cred.encrypted_umk),
            credential_version: cred.credential_version,
        })
    }

    /// Client-side helper: unwraps the [`UserMasterKey`] released by [`Self::finish_password_login`].
    pub fn unwrap_session_master_key(
        session: &AuthenticatedSession,
        vault_kek: &EpochKey,
    ) -> Result<UserMasterKey, ClefError> {
        let blob = session
            .encrypted_umk
            .as_deref()
            .ok_or(ClefError::AuthenticationFailed)?;
        let ctx = umk_envelope_context(
            session.token.claims.opus_id,
            session.token.claims.octave_id,
            session.token.claims.user_id,
            session.credential_version,
        );
        let raw = VaultEnvelope::open_with_epoch(&ctx, blob, vault_kek)?;
        Ok(UserMasterKey::from_bytes(SecretBytes::from_vec(raw))?)
    }

    /// Begins TOTP enrollment for `user_id`, returning the secret for QR/authenticator provisioning.
    ///
    /// TOTP is not enforced on login until [`Self::confirm_totp`] succeeds with a valid code.
    /// Fails with [`ClefError::AlreadyExists`] if TOTP is already enabled for `user_id` (disable
    /// the active factor first before re-enrolling).
    pub fn enroll_totp(&self, user_id: UserId) -> Result<TotpSecret, ClefError> {
        let user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        let secret = TotpSecret::generate()?;
        let encrypted_secret = self.seal_totp_secret(&user, &secret)?;

        let rec = TotpCredentialRecord {
            user_id,
            encrypted_secret,
            last_used_step: None,
            enabled: false,
        };
        // Refused atomically by the store when a factor is already enabled.
        self.store.enroll_totp_credential(&rec, user.revision)?;
        Ok(secret)
    }

    /// Confirms and activates a previously enrolled TOTP factor after verifying a live code.
    pub fn confirm_totp(
        &self,
        user_id: UserId,
        code: u32,
        unix_secs: u64,
    ) -> Result<(), ClefError> {
        let user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        let mut rec = self
            .store
            .get_totp_credential(user_id)?
            .ok_or(ClefError::NotFound)?;
        let secret = self.unseal_totp_secret(&user, &rec)?;
        let matched_step =
            secret.verify_code(code, unix_secs, rec.last_used_step, self.totp_config)?;
        rec.last_used_step = Some(matched_step);
        rec.enabled = true;
        self.store.save_totp_credential(&rec, user.revision)
    }

    /// Confirms and activates TOTP and immediately generates `backup_code_count` single-use
    /// 28-character hyphenated recovery codes (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
    pub fn confirm_totp_with_recovery_codes(
        &self,
        user_id: UserId,
        code: u32,
        unix_secs: u64,
        backup_code_count: usize,
    ) -> Result<Vec<SecretBytes>, ClefError> {
        self.confirm_totp(user_id, code, unix_secs)?;
        self.generate_totp_recovery_codes(user_id, backup_code_count)
    }

    /// Generates `count` (clamped to `1..=32`) fresh single-use 28-character hyphenated TOTP
    /// recovery codes (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`), replacing any prior unused codes.
    ///
    /// Only keyed `BLAKE3` hashes are persisted; the codes are returned once for display as
    /// zeroizing UTF-8 buffers, so drop them as soon as they have been shown.
    pub fn generate_totp_recovery_codes(
        &self,
        user_id: UserId,
        count: usize,
    ) -> Result<Vec<SecretBytes>, ClefError> {
        let user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        let n = count.clamp(1, 32);
        let mut printable = Vec::with_capacity(n);
        let mut hashes = Vec::with_capacity(n);
        for _ in 0..n {
            let code = RecoveryCode::generate()?;
            hashes.push(self.totp_recovery_code_hash(user_id, &code)?);
            printable.push(code.to_printable_secret());
        }
        self.store
            .replace_totp_recovery_codes(user_id, &hashes, user.revision)?;
        Ok(printable)
    }

    /// Returns the number of remaining unused single-use TOTP recovery codes for `user_id`.
    pub fn remaining_totp_recovery_codes(&self, user_id: UserId) -> Result<usize, ClefError> {
        self.store.count_totp_recovery_codes(user_id)
    }

    /// Disables TOTP MFA and deletes all associated single-use recovery code hashes for `user_id`.
    pub fn disable_totp(&self, user_id: UserId) -> Result<bool, ClefError> {
        let Some(user) = self.store.get_user(user_id)? else {
            return Ok(false);
        };
        self.store.delete_totp_credential(user_id, user.revision)
    }

    /// Lists all Passkey credentials registered to `user_id`.
    pub fn list_passkeys(
        &self,
        user_id: UserId,
    ) -> Result<Vec<PasskeyCredentialRecord>, ClefError> {
        self.store.list_user_passkeys(user_id)
    }

    /// Removes a Passkey credential owned by `user_id`, returning `true` if deleted.
    pub fn remove_passkey(&self, user_id: UserId, credential_id: &[u8]) -> Result<bool, ClefError> {
        let Some(user) = self.store.get_user(user_id)? else {
            return Ok(false);
        };
        self.store
            .delete_passkey(user_id, credential_id, user.revision)
    }

    /// Changes a user's password after verifying `current_password` via `OPAQUE`, re-wrapping
    /// their existing [`UserMasterKey`] under a fresh `OPAQUE` registration record and incremented
    /// `credential_version`.
    pub fn change_password(
        &self,
        user_id: UserId,
        current_password: &str,
        new_password: &str,
        username_hint: Option<&Username>,
    ) -> Result<UserMasterKey, ClefError> {
        self.password_policy
            .validate(new_password, username_hint)
            .map_err(ClefError::PasswordPolicyViolation)?;

        let user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        let current_cred = self
            .store
            .get_password_credential(user_id)?
            .ok_or(ClefError::NotFound)?;

        let cred_id = opaque_credential_id(user.opus_id, user.octave_id, user.user_id);
        let (login_client, ke1) = OpaqueClientLogin::start(current_password.as_bytes())?;
        let (ke2, srv_state) = self.with_resolved_opaque_setup(|setup| {
            Ok(setup.start_login(
                &ke1,
                &current_cred.opaque_record,
                &cred_id,
                current_cred.argon2_params,
            )?)
        })?;
        let (ke3, old_export_key, _) = login_client
            .finish_with_floor(&ke2, &cred_id, self.argon2_params)
            .map_err(|_| ClefError::AuthenticationFailed)?;
        srv_state
            .finish(&ke3)
            .map_err(|_| ClefError::AuthenticationFailed)?;
        let old_vault_kek = derive_vault_kek_from_export_key(&old_export_key)?;

        let old_ctx = umk_envelope_context(
            user.opus_id,
            user.octave_id,
            user.user_id,
            current_cred.credential_version,
        );
        let raw_umk =
            VaultEnvelope::open_with_epoch(&old_ctx, &current_cred.encrypted_umk, &old_vault_kek)
                .map_err(|_| ClefError::AuthenticationFailed)?;
        let umk = UserMasterKey::from_bytes(SecretBytes::from_vec(raw_umk))?;

        let new_version =
            advance(current_cred.credential_version).ok_or(ClefError::CounterExhausted)?;
        let updated = self.build_rotated_opaque_credential(
            &user,
            new_password.as_bytes(),
            &umk,
            new_version,
        )?;
        self.store
            .update_password_credential(&updated, user.revision)?;
        Ok(umk)
    }

    /// Generates a brand-new Personal [`RecoveryKit`], re-wraps `master_key`, and replaces the
    /// persisted recovery envelope (invalidating the prior recovery kit).
    pub fn rotate_recovery_kit(
        &self,
        user_id: UserId,
        master_key: &UserMasterKey,
    ) -> Result<RecoveryKit, ClefError> {
        let mut user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        let new_kit = RecoveryKit::generate()?;
        user.recovery_wrapped_umk = new_kit.wrap_master_key(master_key)?;
        self.store.update_user(&user)?;
        Ok(new_kit)
    }

    /// Re-seals and persists an updated [`UserProfile`] (custom attributes such as `email`) under
    /// the user's isolated `"cantus.clef.profile"` `AppKey`.
    pub fn update_user_profile(
        &self,
        user_id: UserId,
        master_key: &UserMasterKey,
        profile: &UserProfile,
    ) -> Result<(), ClefError> {
        let mut user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        let profile_app_key =
            master_key.derive_app_key(user.opus_id, user.octave_id, "cantus.clef.profile")?;
        let ctx = EnvelopeContext {
            opus_id: user.opus_id,
            octave_id: user.octave_id,
            record_id: RecordId::from_bytes(*user_id.as_bytes()),
            version: 1,
        };
        let mut raw = profile.to_canonical_bytes()?;
        let sealed =
            VaultEnvelope::seal_for_app(&ctx, &raw, &profile_app_key, PaddingProfile::Bucket256);
        cantus_tonic::secret::zeroize_slice(&mut raw);
        user.encrypted_profile = sealed?;
        self.store.update_user(&user)
    }

    /// Administratively enables or disables a user account (disabled users cannot log in or pass
    /// [`Self::verify_session_token`]).
    pub fn set_user_disabled(&self, user_id: UserId, disabled: bool) -> Result<(), ClefError> {
        self.update_current_user(user_id, |user| user.disabled = disabled)
    }

    /// Apply an absolute instruction to the current account. A concurrent change must not cancel
    /// a disable or revocation, so a stale write is retried on the new state.
    fn update_current_user(
        &self,
        user_id: UserId,
        change: impl Fn(&mut UserRecord),
    ) -> Result<(), ClefError> {
        loop {
            let mut user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
            change(&mut user);
            match self.store.update_user(&user) {
                Err(ClefError::StaleRevision) => {}
                other => return other,
            }
        }
    }

    /// Immediately invalidates all session tokens issued prior to `now_ms` for `user_id`
    /// (stateless stolen-device / sign-out-everywhere revocation).
    pub fn revoke_user_sessions(&self, user_id: UserId, now_ms: u64) -> Result<(), ClefError> {
        self.update_current_user(user_id, |user| {
            user.min_token_issued_at_ms = user.min_token_issued_at_ms.max(now_ms);
        })
    }

    /// Verifies `token`'s `Ed25519` signature, expiration, account enabled status, and session
    /// revocation watermark against this authority store.
    pub fn verify_session_token(
        &self,
        token: &IdentityToken,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        self.session_user(token, now_ms).map(|_| ())
    }

    /// Verify `token` like [`Self::verify_session_token`] and return the account it was checked
    /// against, so a following write can be conditional on that exact revision.
    fn session_user(&self, token: &IdentityToken, now_ms: u64) -> Result<UserRecord, ClefError> {
        if let Some(ref aud) = self.token_audience {
            token.verify_audience(&self.authority_verifying_key(), aud, now_ms)?;
        } else {
            token.verify(&self.authority_verifying_key(), now_ms)?;
        }
        let user = self
            .store
            .get_user(token.claims.user_id)?
            .ok_or(ClefError::Unauthorized)?;
        if !user.accepts_session(&token.claims) {
            return Err(ClefError::Unauthorized);
        }
        Ok(user)
    }

    fn totp_recovery_code_hash(
        &self,
        user_id: UserId,
        code: &RecoveryCode,
    ) -> Result<[u8; 32], ClefError> {
        let key: [u8; 32] = self
            .totp_seal_key
            .as_bytes()
            .try_into()
            .map_err(|_| ClefError::Storage("invalid totp seal key length".to_owned()))?;
        let mut ctx = Vec::with_capacity(TOTP_RECOVERY_CODE_CTX.len() + 16);
        ctx.extend_from_slice(TOTP_RECOVERY_CODE_CTX);
        ctx.extend_from_slice(user_id.as_bytes());
        Ok(code.keyed_digest(&key, &ctx))
    }

    /// Registers a Passkey credential locally (Mode 1 embedded calls).
    ///
    /// Rejects empty or duplicate `credential_id` values with [`ClefError::PasskeyInvalid`] or
    /// [`ClefError::AlreadyExists`] so existing passkeys cannot be silently overwritten.
    /// Network callers must use [`Self::register_passkey_authenticated`].
    pub fn register_passkey(&self, passkey: &PasskeyCredentialRecord) -> Result<(), ClefError> {
        let user = self
            .store
            .get_user(passkey.user_id)?
            .ok_or(ClefError::NotFound)?;
        self.save_passkey_at(passkey, user.revision)
    }

    fn save_passkey_at(
        &self,
        passkey: &PasskeyCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        if passkey.credential_id.is_empty() {
            return Err(ClefError::PasskeyInvalid);
        }
        self.store.save_passkey(passkey, revision)
    }

    /// Registers a Passkey credential strictly after verifying that `session_token` is
    /// a valid, non-revoked session belonging to `passkey.user_id`.
    ///
    /// Rejects duplicate `credential_id` values with [`ClefError::AlreadyExists`].
    pub fn register_passkey_authenticated(
        &self,
        session_token: &IdentityToken,
        passkey: &PasskeyCredentialRecord,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        let user = self.session_user(session_token, now_ms)?;
        if user.user_id != passkey.user_id {
            return Err(ClefError::Unauthorized);
        }
        self.save_passkey_at(passkey, user.revision)
    }

    /// Issues a one-time [`LoginChallenge`] directly from a Passkey `credential_id` for
    /// passwordless discoverable login without supplying a username.
    ///
    /// Unknown credential ids and disabled accounts receive a challenge indistinguishable from a
    /// real one (it always fails at [`Self::finish_passkey_login`]), preventing credential-id and
    /// account-status enumeration.
    pub fn begin_passkey_login(
        &self,
        credential_id: &[u8],
        now_ms: u64,
    ) -> Result<LoginChallenge, ClefError> {
        self.begin_passkey_login_for_client(credential_id, None, now_ms)
    }

    /// Peer-aware variant of [`Self::begin_passkey_login`]: when `client_tag` (e.g., remote peer
    /// IP bytes) is supplied, rate limits apply per `(user_id, client_tag)` AND per `client_tag`,
    /// and the client's begins are budgeted, exactly as for
    /// [`Self::begin_login_by_lookup_hash_for_client`].
    pub fn begin_passkey_login_for_client(
        &self,
        credential_id: &[u8],
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<LoginChallenge, ClefError> {
        if let Some(tag) = client_tag {
            self.rate_limiter.check_client_allowed(tag, now_ms)?;
            self.rate_limiter.charge_login_begin(tag, now_ms)?;
        }
        let user = match self.store.get_passkey(credential_id)? {
            Some(passkey) => self.store.get_user(passkey.user_id)?,
            None => None,
        };
        // Unknown credential id or disabled account: issue a challenge for an identity
        // derived from the server secret and the credential id (stable across repeated
        // queries). It is stored and limited like a real one and can never pass `finish`.
        let (user_id, opus_id, octave_id, session_generation) =
            if let Some(u) = user.filter(|u| !u.disabled) {
                (u.user_id, u.opus_id, u.octave_id, u.session_generation)
            } else {
                let (user_id, opus_id, octave_id) = self.fake_passkey_identity(credential_id)?;
                (user_id, opus_id, octave_id, 0)
            };
        self.rate_limiter
            .check_user_or_pair_allowed(user_id, client_tag, now_ms)?;
        let challenge = LoginChallenge {
            challenge_id: random_array::<16>()?,
            user_id,
            opus_id,
            octave_id,
            pw_salt: [0u8; 16],
            argon2_params: self.argon2_params,
            server_nonce: random_array::<32>()?,
            session_generation,
            expires_at_ms: now_ms.saturating_add(DEFAULT_CHALLENGE_TTL_MS),
        };
        self.store.save_challenge(
            &challenge,
            client_tag.map(challenge_client_hash).as_ref(),
            now_ms,
        )?;
        Ok(challenge)
    }

    fn fake_passkey_identity(
        &self,
        credential_id: &[u8],
    ) -> Result<(UserId, OpusId, OctaveId), ClefError> {
        let digest = self.with_resolved_opaque_setup(|setup| {
            let mut seed_in =
                Vec::with_capacity(setup.oprf_seed_bytes().len() + credential_id.len());
            seed_in.extend_from_slice(setup.oprf_seed_bytes());
            seed_in.extend_from_slice(credential_id);
            let digest = kdf_derive_key("cantus.clef.v1.passkey.fake-identity", &seed_in);
            zeroize_slice(&mut seed_in);
            Ok(digest)
        })?;
        let mut uid_bytes = [0u8; 16];
        uid_bytes.copy_from_slice(&digest[..16]);
        let mut opus_pick = [0u8; 8];
        opus_pick.copy_from_slice(&digest[16..24]);
        let mut octave_pick = [0u8; 8];
        octave_pick.copy_from_slice(&digest[24..32]);

        let mut opus_ids: Vec<OpusId> = self
            .store
            .list_opuses()?
            .iter()
            .map(|o| o.opus_id)
            .collect();
        opus_ids.sort_unstable();
        let opus_id = u64::try_from(opus_ids.len())
            .ok()
            .filter(|len| *len > 0)
            .and_then(|len| usize::try_from(u64::from_be_bytes(opus_pick) % len).ok())
            .and_then(|idx| opus_ids.get(idx))
            .copied()
            .unwrap_or(OpusId::DEFAULT);
        let mut octave_ids: Vec<OctaveId> = self
            .store
            .list_octaves(opus_id)?
            .iter()
            .map(|o| o.octave_id)
            .collect();
        octave_ids.sort_unstable();
        Ok((
            UserId::from_bytes(uid_bytes),
            opus_id,
            pick_fake_octave(&octave_ids, u64::from_be_bytes(octave_pick)),
        ))
    }

    /// Completes passwordless Passkey login, validating monotonic `sign_count` and releasing any
    /// PRF-wrapped `UserMasterKey`.
    pub fn finish_passkey_login(
        &self,
        assertion: &PasskeyAssertion,
        now_ms: u64,
    ) -> Result<AuthenticatedSession, ClefError> {
        self.finish_passkey_login_for_client(assertion, None, now_ms)
    }

    /// Peer-aware variant of [`Self::finish_passkey_login`]: scopes rate-limit accounting to
    /// `(user_id, client_tag)` and `client_tag` when `client_tag` is provided.
    pub fn finish_passkey_login_for_client(
        &self,
        assertion: &PasskeyAssertion,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<AuthenticatedSession, ClefError> {
        if let Some(tag) = client_tag {
            self.rate_limiter.check_client_allowed(tag, now_ms)?;
        }
        let Some(challenge) = self.store.take_challenge(&assertion.challenge_id)? else {
            if let Some(tag) = client_tag {
                self.rate_limiter.record_client_failure(tag, now_ms);
            }
            return Err(ClefError::PasskeyInvalid);
        };
        self.rate_limiter
            .check_user_or_pair_allowed(challenge.user_id, client_tag, now_ms)?;
        if now_ms >= challenge.expires_at_ms {
            self.rate_limiter
                .record_user_and_client_failure(challenge.user_id, client_tag, now_ms);
            return Err(ClefError::PasskeyInvalid);
        }

        let Some(passkey) = self.store.get_passkey(&assertion.credential_id)? else {
            self.rate_limiter
                .record_user_and_client_failure(challenge.user_id, client_tag, now_ms);
            return Err(ClefError::PasskeyInvalid);
        };
        if passkey.user_id != challenge.user_id || assertion.sign_count <= passkey.sign_count {
            self.rate_limiter
                .record_user_and_client_failure(challenge.user_id, client_tag, now_ms);
            return Err(ClefError::PasskeyInvalid);
        }

        let transcript = build_passkey_transcript(
            &passkey.rp_id,
            &challenge,
            &assertion.client_nonce,
            assertion.sign_count,
        )?;
        if passkey
            .public_key
            .verify(&transcript, &assertion.signature)
            .is_err()
        {
            self.rate_limiter
                .record_user_and_client_failure(challenge.user_id, client_tag, now_ms);
            return Err(ClefError::PasskeyInvalid);
        }

        let user = self
            .store
            .get_user(passkey.user_id)?
            .ok_or(ClefError::PasskeyInvalid)?;
        if user.disabled || user.session_generation != challenge.session_generation {
            return Err(ClefError::PasskeyInvalid);
        }

        // A concurrent login may have stored a higher counter since the check above.
        if !self
            .store
            .update_passkey_sign_count(&passkey.credential_id, assertion.sign_count)?
        {
            self.rate_limiter
                .record_user_and_client_failure(challenge.user_id, client_tag, now_ms);
            return Err(ClefError::PasskeyInvalid);
        }
        self.rate_limiter
            .reset_user_or_pair(challenge.user_id, client_tag);
        let token = self.issue_identity_token(&user, now_ms)?;

        Ok(AuthenticatedSession {
            token,
            encrypted_umk: passkey.prf_wrapped_umk,
            credential_version: 0,
        })
    }

    /// Offline account recovery: unwraps the user's `UserMasterKey` using their Personal
    /// [`RecoveryKit`], validates `new_password`, and rotates the `OPAQUE` password credential.
    pub fn recover_account_with_kit(
        &self,
        user_id: UserId,
        recovery_kit: &RecoveryKit,
        new_password: &str,
        username_hint: Option<&Username>,
    ) -> Result<UserMasterKey, ClefError> {
        self.password_policy
            .validate(new_password, username_hint)
            .map_err(ClefError::PasswordPolicyViolation)?;

        let user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        let current_cred = self
            .store
            .get_password_credential(user_id)?
            .ok_or(ClefError::NotFound)?;

        let umk = recovery_kit.unwrap_master_key(&user.recovery_wrapped_umk)?;
        let new_version =
            advance(current_cred.credential_version).ok_or(ClefError::CounterExhausted)?;
        let updated = self.build_rotated_opaque_credential(
            &user,
            new_password.as_bytes(),
            &umk,
            new_version,
        )?;
        self.store
            .update_password_credential(&updated, user.revision)?;
        Ok(umk)
    }

    /// Creates a new `Group`, mints `epoch = 1`, wraps it via Hybrid PQ for every initial member
    /// (plus the `Octave` Admin Escrow key if enabled), and commits the `seq = 1` Admin-signed event.
    pub fn create_group(
        &self,
        req: &CreateGroupRequest<'_>,
        now_ms: u64,
    ) -> Result<CreatedGroup, ClefError> {
        let octave = self
            .store
            .get_octave(req.octave_id)?
            .ok_or(ClefError::NotFound)?;
        if octave.opus_id != req.opus_id {
            return Err(ClefError::NotFound);
        }

        let group_id = GroupId::from_bytes(random_array::<16>()?);
        let epoch_key = EpochKey::generate(1)?;
        let grants = self.wrap_epoch_for_members_and_escrow(
            req.opus_id,
            req.octave_id,
            group_id,
            req.initial_members,
            octave.escrow_public_key.as_ref(),
            &epoch_key,
        )?;

        let event = SignedRosterEvent::create_signed(
            group_id,
            req.opus_id,
            req.octave_id,
            1,
            [0u8; 32],
            req.admin_user_id,
            now_ms,
            RosterEventKind::GroupCreated {
                initial_epoch: 1,
                grants,
            },
            req.admin_signing_keypair,
        )?;

        let group = GroupRecord {
            group_id,
            opus_id: req.opus_id,
            octave_id: req.octave_id,
            admin_verifying_key: req.admin_signing_keypair.verifying_key(),
            current_epoch: 1,
            encrypted_metadata: req.encrypted_metadata.clone(),
            created_at_ms: now_ms,
        };

        self.store
            .save_group_with_event(&group, req.initial_members, &event)?;
        Ok(CreatedGroup {
            group,
            epoch_key,
            event,
        })
    }

    /// Adds a member to an existing group, sealing `current_epoch_key` to their Hybrid PQ public key
    /// and appending an Admin-signed, hash-chained `MemberAdded` event.
    pub fn add_group_member(
        &self,
        group_id: GroupId,
        admin_user_id: UserId,
        admin_signing_keypair: &SigningKeyPair,
        new_member_id: UserId,
        current_epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<SignedRosterEvent, ClefError> {
        let group = self.store.get_group(group_id)?.ok_or(ClefError::NotFound)?;
        if group.admin_verifying_key != admin_signing_keypair.verifying_key() {
            return Err(ClefError::Unauthorized);
        }
        if current_epoch_key.epoch() != group.current_epoch {
            return Err(ClefError::RosterChainInvalid);
        }

        let new_user = self
            .store
            .get_user(new_member_id)?
            .ok_or(ClefError::NotFound)?;
        let mut members = self.store.list_group_members(group_id)?;
        if members.contains(&new_member_id) {
            return Err(ClefError::AlreadyExists);
        }

        let events = self.store.list_roster_events(group_id)?;
        let prev_hash = verify_roster_chain(&events, &group.admin_verifying_key)?;
        let next_seq = (events.len() as u64) + 1;

        let grant = wrap_epoch_key_for_recipient(
            group.opus_id,
            group.octave_id,
            group_id,
            new_member_id,
            &new_user.encryption_public_key,
            current_epoch_key,
        )?;

        let event = SignedRosterEvent::create_signed(
            group_id,
            group.opus_id,
            group.octave_id,
            next_seq,
            prev_hash,
            admin_user_id,
            now_ms,
            RosterEventKind::MemberAdded {
                user_id: new_member_id,
                epoch: group.current_epoch,
                grant,
            },
            admin_signing_keypair,
        )?;

        members.push(new_member_id);
        self.store
            .commit_roster_event(group_id, group.current_epoch, &members, &event)?;
        Ok(event)
    }

    /// Revokes `revoked_user_id`, rotates the group to `epoch + 1`, wraps the new [`EpochKey`]
    /// exclusively for remaining members (and optional Octave Admin Escrow), and appends the signed event.
    pub fn revoke_group_member_and_rotate(
        &self,
        group_id: GroupId,
        admin_user_id: UserId,
        admin_signing_keypair: &SigningKeyPair,
        revoked_user_id: UserId,
        now_ms: u64,
    ) -> Result<RotatedGroupEpoch, ClefError> {
        let group = self.store.get_group(group_id)?.ok_or(ClefError::NotFound)?;
        if group.admin_verifying_key != admin_signing_keypair.verifying_key() {
            return Err(ClefError::Unauthorized);
        }
        let octave = self
            .store
            .get_octave(group.octave_id)?
            .ok_or(ClefError::NotFound)?;

        let mut members = self.store.list_group_members(group_id)?;
        let orig_len = members.len();
        members.retain(|&id| id != revoked_user_id);
        if members.len() == orig_len {
            return Err(ClefError::NotFound);
        }

        let events = self.store.list_roster_events(group_id)?;
        let prev_hash = verify_roster_chain(&events, &group.admin_verifying_key)?;
        let next_seq = (events.len() as u64) + 1;
        let new_epoch = group.current_epoch.saturating_add(1);
        let new_epoch_key = EpochKey::generate(new_epoch)?;

        let grants = self.wrap_epoch_for_members_and_escrow(
            group.opus_id,
            group.octave_id,
            group_id,
            &members,
            octave.escrow_public_key.as_ref(),
            &new_epoch_key,
        )?;

        let event = SignedRosterEvent::create_signed(
            group_id,
            group.opus_id,
            group.octave_id,
            next_seq,
            prev_hash,
            admin_user_id,
            now_ms,
            RosterEventKind::MemberRevokedAndRotated {
                revoked_user_id,
                new_epoch,
                grants,
            },
            admin_signing_keypair,
        )?;

        self.store
            .commit_roster_event(group_id, new_epoch, &members, &event)?;
        Ok(RotatedGroupEpoch {
            new_epoch_key,
            event,
        })
    }

    /// Verifies the complete `BLAKE3` hash chain and Admin `Ed25519` signatures for `group_id`.
    pub fn verify_group_roster(
        &self,
        group_id: GroupId,
    ) -> Result<Vec<SignedRosterEvent>, ClefError> {
        let group = self.store.get_group(group_id)?.ok_or(ClefError::NotFound)?;
        let events = self.store.list_roster_events(group_id)?;
        let _ = verify_roster_chain(&events, &group.admin_verifying_key)?;
        Ok(events)
    }

    /// Blind Mode 3 group creation: verifies the client-signed `seq == 1` Admin roster event
    /// and derives initial `current_epoch` and `members` **solely** by replaying `event`.
    pub fn commit_signed_group_create(
        &self,
        group: &GroupRecord,
        event: &SignedRosterEvent,
    ) -> Result<(), ClefError> {
        let octave = self
            .store
            .get_octave(group.octave_id)?
            .ok_or(ClefError::NotFound)?;
        if octave.opus_id != group.opus_id
            || event.group_id != group.group_id
            || event.opus_id != group.opus_id
            || event.octave_id != group.octave_id
            || event.seq != 1
        {
            return Err(ClefError::RosterChainInvalid);
        }
        let verified =
            replay_and_verify_roster(std::slice::from_ref(event), &group.admin_verifying_key, 1)?;
        self.check_new_group_members(group, &[], &verified.members)?;
        let mut canonical_group = group.clone();
        canonical_group.current_epoch = verified.current_epoch;
        self.store
            .save_group_with_event(&canonical_group, &verified.members, event)
    }

    /// Blind Mode 3 roster update: verifies that appending `event` maintains a valid `BLAKE3`
    /// hash chain and Admin `Ed25519` signature, deriving `(new_epoch, members)` **solely** by
    /// replaying the verified chain.
    pub fn commit_signed_roster_update(
        &self,
        group_id: GroupId,
        event: &SignedRosterEvent,
    ) -> Result<(), ClefError> {
        let group = self.store.get_group(group_id)?.ok_or(ClefError::NotFound)?;
        if event.group_id != group_id
            || event.opus_id != group.opus_id
            || event.octave_id != group.octave_id
        {
            return Err(ClefError::RosterChainInvalid);
        }
        let mut chain = self.store.list_roster_events(group_id)?;
        let expected_min_seq = (chain.len() as u64) + 1;
        chain.push(event.clone());
        let verified =
            replay_and_verify_roster(&chain, &group.admin_verifying_key, expected_min_seq)?;
        let previous = self.store.list_group_members(group_id)?;
        self.check_new_group_members(&group, &previous, &verified.members)?;
        self.store
            .commit_roster_event(group_id, verified.current_epoch, &verified.members, event)
    }

    /// Admits only users of the group's own `Opus`/`Octave` as new members (a missing and a
    /// foreign user get the same error), and none already in [`MAX_TOKEN_GROUPS`] groups, so a
    /// roster commit can neither reach into another tenant nor make a member's token unissuable.
    fn check_new_group_members(
        &self,
        group: &GroupRecord,
        previous: &[UserId],
        members: &[UserId],
    ) -> Result<(), ClefError> {
        for user_id in members.iter().filter(|m| !previous.contains(m)) {
            match self.store.get_user(*user_id)? {
                Some(user)
                    if user.opus_id == group.opus_id && user.octave_id == group.octave_id => {}
                _ => return Err(ClefError::RosterChainInvalid),
            }
            if self.store.list_user_groups(*user_id)?.len() >= MAX_TOKEN_GROUPS {
                return Err(ClefError::RateLimited);
            }
        }
        Ok(())
    }

    /// Returns the stored `Argon2id` parameter sets with their credential counts, re-reading them
    /// from the store at most once per [`ARGON2_CENSUS_TTL_MS`].
    fn argon2_census(&self, now_ms: u64) -> Result<Argon2Census, ClefError> {
        let mut guard = self
            .argon2_census
            .lock()
            .map_err(|_| ClefError::Storage("argon2 census mutex poisoned".to_owned()))?;
        if let Some((refreshed_at_ms, census)) = guard.as_ref()
            && !census.is_empty()
            && now_ms >= *refreshed_at_ms
            && now_ms - *refreshed_at_ms < ARGON2_CENSUS_TTL_MS
        {
            return Ok(census.clone());
        }
        let census = self.store.count_password_argon2_params()?;
        *guard = Some((now_ms, census.clone()));
        Ok(census)
    }

    pub(super) fn with_resolved_opaque_setup<T>(
        &self,
        f: impl FnOnce(&OpaqueServerSetup) -> Result<T, ClefError>,
    ) -> Result<T, ClefError> {
        if let Some(ref setup) = self.opaque_setup {
            f(setup)
        } else {
            let mut seed_mat = Vec::with_capacity(64);
            seed_mat.extend_from_slice(self.authority_keypair.seed_bytes());
            seed_mat.extend_from_slice(self.totp_seal_key.as_bytes());
            let derived = OpaqueServerSetup::derive_deterministic(&seed_mat);
            zeroize_slice(&mut seed_mat);
            f(&derived?)
        }
    }

    fn build_rotated_opaque_credential(
        &self,
        user: &UserRecord,
        new_password: &[u8],
        umk: &UserMasterKey,
        new_version: u64,
    ) -> Result<PasswordCredentialRecord, ClefError> {
        let cred_id = opaque_credential_id(user.opus_id, user.octave_id, user.user_id);
        let (reg_client, reg_req) = OpaqueClientRegistration::start(new_password)?;
        let reg_resp = self.with_resolved_opaque_setup(|setup| {
            Ok(setup.evaluate_registration(&reg_req, &cred_id)?)
        })?;
        let (opaque_record, export_key) = reg_client.finish_with_floor(
            &reg_resp,
            &cred_id,
            self.argon2_params,
            self.argon2_params,
        )?;
        let vault_kek = derive_vault_kek_from_export_key(&export_key)?;
        let ctx = umk_envelope_context(user.opus_id, user.octave_id, user.user_id, new_version);
        let encrypted_umk = VaultEnvelope::seal(
            &ctx,
            umk.as_bytes(),
            &[VaultRecipient::Epoch(&vault_kek)],
            PaddingProfile::Bucket256,
        )?;
        Ok(PasswordCredentialRecord {
            user_id: user.user_id,
            argon2_params: self.argon2_params,
            opaque_record,
            encrypted_umk,
            credential_version: new_version,
        })
    }

    /// Issues an offline-verifiable [`IdentityToken`] for an active user already authenticated
    /// via a verified external OIDC or SAML 2.0 federation assertion.
    #[cfg(feature = "federation")]
    pub fn issue_federated_token(
        &self,
        user_id: UserId,
        now_ms: u64,
    ) -> Result<IdentityToken, ClefError> {
        let user = self.store.get_user(user_id)?.ok_or(ClefError::NotFound)?;
        if user.disabled {
            return Err(ClefError::Unauthorized);
        }
        self.issue_identity_token(&user, now_ms)
    }

    fn issue_identity_token(
        &self,
        user: &UserRecord,
        now_ms: u64,
    ) -> Result<IdentityToken, ClefError> {
        let groups = self.store.list_user_groups(user.user_id)?;
        let claims = IdentityClaims {
            token_id: random_array::<16>()?,
            user_id: user.user_id,
            opus_id: user.opus_id,
            octave_id: user.octave_id,
            groups,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(self.token_ttl_ms),
            session_generation: user.session_generation,
            audience: self.token_audience.clone(),
        };
        IdentityToken::sign(claims, &self.authority_keypair)
    }

    fn wrap_epoch_for_members_and_escrow(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        group_id: GroupId,
        members: &[UserId],
        escrow_pk: Option<&HybridPublicKey>,
        epoch_key: &EpochKey,
    ) -> Result<Vec<WrappedEpochGrant>, ClefError> {
        let mut grants = Vec::with_capacity(members.len() + usize::from(escrow_pk.is_some()));
        for &member_id in members {
            let member = self.store.get_user(member_id)?.ok_or(ClefError::NotFound)?;
            grants.push(wrap_epoch_key_for_recipient(
                opus_id,
                octave_id,
                group_id,
                member_id,
                &member.encryption_public_key,
                epoch_key,
            )?);
        }
        if let Some(escrow) = escrow_pk {
            // Nil UserId denotes an Octave Admin Escrow grant.
            grants.push(wrap_epoch_key_for_recipient(
                opus_id,
                octave_id,
                group_id,
                UserId::from_bytes([0u8; 16]),
                escrow,
                epoch_key,
            )?);
        }
        Ok(grants)
    }

    fn seal_totp_secret(
        &self,
        user: &UserRecord,
        secret: &TotpSecret,
    ) -> Result<Vec<u8>, ClefError> {
        let ctx = EnvelopeContext {
            opus_id: user.opus_id,
            octave_id: user.octave_id,
            record_id: RecordId::from_bytes(*user.user_id.as_bytes()),
            version: 0,
        };
        Ok(VaultEnvelope::seal(
            &ctx,
            secret.as_bytes(),
            &[VaultRecipient::Epoch(&self.totp_seal_key)],
            PaddingProfile::Bucket256,
        )?)
    }

    fn unseal_totp_secret(
        &self,
        user: &UserRecord,
        rec: &TotpCredentialRecord,
    ) -> Result<TotpSecret, ClefError> {
        let ctx = EnvelopeContext {
            opus_id: user.opus_id,
            octave_id: user.octave_id,
            record_id: RecordId::from_bytes(*user.user_id.as_bytes()),
            version: 0,
        };
        let raw = VaultEnvelope::open_with_epoch(&ctx, &rec.encrypted_secret, &self.totp_seal_key)?;
        TotpSecret::from_bytes(SecretBytes::from_vec(raw))
    }
}

#[cfg(test)]
mod rate_limiter_tests {
    use super::*;

    #[test]
    fn active_lockout_survives_16k_bucket_flood() {
        let limiter = AuthRateLimiter::new(3, 60_000);
        let victim = UserId::from_bytes([0xAB; 16]);
        let now_ms = 1_766_000_000_000;

        // Lock out victim.
        for _ in 0..3 {
            limiter.record_user_and_client_failure(victim, None, now_ms);
        }
        assert!(matches!(
            limiter.check_user_or_pair_allowed(victim, None, now_ms + 1_000),
            Err(ClefError::RateLimited)
        ));

        // Flood MAX_RATE_LIMIT_BUCKETS + 64 distinct unlocked keys.
        for i in 0..(MAX_RATE_LIMIT_BUCKETS + 64) {
            let mut uid_bytes = [0u8; 16];
            uid_bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
            uid_bytes[15] = 0x01;
            let flood_user = UserId::from_bytes(uid_bytes);
            limiter.record_user_and_client_failure(flood_user, None, now_ms + 1_000);
        }

        // Victim's active lockout MUST still be enforced!
        assert!(matches!(
            limiter.check_user_or_pair_allowed(victim, None, now_ms + 2_000),
            Err(ClefError::RateLimited)
        ));
    }

    #[test]
    fn a_flood_of_unlocked_client_tags_never_blocks_a_new_client() {
        let limiter = AuthRateLimiter::new(3, 60_000);
        let now_ms = 1_766_000_000_000;
        let user = |i: u64, marker: u8| {
            let mut uid_bytes = [0u8; 16];
            uid_bytes[..8].copy_from_slice(&i.to_be_bytes());
            uid_bytes[15] = marker;
            UserId::from_bytes(uid_bytes)
        };
        // Lock out one account, then fill the rest of the map with live, unlocked buckets.
        let locked = user(0, 0x03);
        for _ in 0..3 {
            limiter.record_user_and_client_failure(locked, None, now_ms);
        }
        for i in 0..(MAX_RATE_LIMIT_BUCKETS as u64) {
            limiter
                .user_buckets
                .record_failure(AuthRateLimiter::user_key(user(i, 0x01)), now_ms);
        }

        // A new account is neither refused up front nor left untracked.
        let newcomer = user(1, 0x02);
        assert!(
            limiter
                .check_user_or_pair_allowed(newcomer, None, now_ms + 10)
                .is_ok()
        );
        for _ in 0..3 {
            limiter.record_user_and_client_failure(newcomer, None, now_ms + 10);
        }
        assert!(matches!(
            limiter.check_user_or_pair_allowed(newcomer, None, now_ms + 20),
            Err(ClefError::RateLimited)
        ));
        // Nor is any other new account.
        assert!(
            limiter
                .check_user_or_pair_allowed(user(2, 0x02), None, now_ms + 20)
                .is_ok()
        );
        // The existing lockout survived the evictions.
        assert!(matches!(
            limiter.check_user_or_pair_allowed(locked, None, now_ms + 20),
            Err(ClefError::RateLimited)
        ));
    }

    #[test]
    fn saturated_bucket_map_fails_closed_for_untracked_keys() {
        let limiter = AuthRateLimiter::new(3, 60_000);
        let now_ms = 1_766_000_000_000;
        let user = |i: u64, marker: u8| {
            let mut uid_bytes = [0u8; 16];
            uid_bytes[..8].copy_from_slice(&i.to_be_bytes());
            uid_bytes[15] = marker;
            UserId::from_bytes(uid_bytes)
        };

        // Fill the map with live lockouts so nothing can be evicted.
        for i in 0..(MAX_RATE_LIMIT_BUCKETS as u64) {
            for _ in 0..3 {
                limiter
                    .user_buckets
                    .record_failure(AuthRateLimiter::user_key(user(i, 0x01)), now_ms);
            }
        }

        // Failures for a new key cannot be tracked: it must be refused, not silently allowed.
        let victim = user(1, 0x02);
        for _ in 0..3 {
            limiter.record_user_and_client_failure(victim, None, now_ms + 10);
        }
        assert!(matches!(
            limiter.check_user_or_pair_allowed(victim, None, now_ms + 20),
            Err(ClefError::RateLimited)
        ));
        assert!(matches!(
            limiter.check_user_or_pair_allowed(user(2, 0x02), None, now_ms + 20),
            Err(ClefError::RateLimited)
        ));

        // Once the lockouts expire, space frees up and untracked keys are allowed again.
        let later_ms = now_ms + 61_000;
        assert!(
            limiter
                .check_user_or_pair_allowed(user(2, 0x02), None, later_ms)
                .is_ok()
        );
        for _ in 0..3 {
            limiter.record_user_and_client_failure(victim, None, later_ms);
        }
        assert!(matches!(
            limiter.check_user_or_pair_allowed(victim, None, later_ms + 10),
            Err(ClefError::RateLimited)
        ));
        assert!(
            limiter
                .check_user_or_pair_allowed(user(3, 0x02), None, later_ms + 10)
                .is_ok()
        );
    }

    #[test]
    fn exponential_lockout_doubles_on_consecutive_failures_after_expiry() {
        let limiter = AuthRateLimiter::new(3, 60_000);
        let t0: u64 = 1_769_000_000_000;
        let uid = UserId::from_bytes([0xEE; 16]);
        let ip = b"203.0.113.55";

        // 3 failures -> locked for 60s (t0..t0+60_000).
        for _ in 0..3 {
            limiter.record_user_and_client_failure(uid, Some(ip), t0);
        }
        assert!(matches!(
            limiter.check_user_or_pair_allowed(uid, Some(ip), t0 + 59_999),
            Err(ClefError::RateLimited)
        ));
        assert!(
            limiter
                .check_user_or_pair_allowed(uid, Some(ip), t0 + 60_000)
                .is_ok()
        );

        // Immediately failing again after expiry doubles the lockout to 120s!
        limiter.record_user_and_client_failure(uid, Some(ip), t0 + 60_001);
        assert!(matches!(
            limiter.check_user_or_pair_allowed(uid, Some(ip), t0 + 179_000),
            Err(ClefError::RateLimited)
        ));
        assert!(
            limiter
                .check_user_or_pair_allowed(uid, Some(ip), t0 + 180_002)
                .is_ok()
        );
    }

    #[test]
    fn unscoped_lockout_is_capped_and_escalation_decays_over_quiet_periods() {
        let limiter = AuthRateLimiter::new(3, 60_000);
        let uid = UserId::from_bytes([0xD1; 16]);
        let mut now: u64 = 1_770_000_000_000;

        // A caller failing once right after every expiry escalates the shared (untagged)
        // bucket, but never beyond the 5 minute cap.
        for _ in 0..3 {
            limiter.record_user_and_client_failure(uid, None, now);
        }
        for _ in 0..12 {
            let mut probe = now;
            while limiter
                .user_buckets
                .check_allowed(AuthRateLimiter::user_key(uid), probe)
                .is_err()
            {
                probe += 1_000;
            }
            assert!(probe - now <= MAX_UNSCOPED_AUTH_LOCKOUT_MS);
            now = probe;
            limiter.user_buckets.record_failure_capped(
                AuthRateLimiter::user_key(uid),
                now,
                MAX_UNSCOPED_AUTH_LOCKOUT_MS,
            );
        }
        let key = AuthRateLimiter::user_key(uid);
        assert!(
            limiter
                .user_buckets
                .check_allowed(key, now + 299_000)
                .is_err()
        );
        assert!(
            limiter
                .user_buckets
                .check_allowed(key, now + 300_000)
                .is_ok()
        );

        // One quiet lockout period after expiry halves the level: the next failure locks for
        // less than the cap instead of the full 5 minutes again.
        let after_quiet = now + 300_000 + 300_000;
        limiter
            .user_buckets
            .record_failure_capped(key, after_quiet, MAX_UNSCOPED_AUTH_LOCKOUT_MS);
        assert!(
            limiter
                .user_buckets
                .check_allowed(key, after_quiet + 119_000)
                .is_err()
        );
        assert!(
            limiter
                .user_buckets
                .check_allowed(key, after_quiet + 120_000)
                .is_ok()
        );

        // A tagged (per-client) bucket still escalates past 5 minutes.
        let ip = b"203.0.113.77";
        let tagged = AuthRateLimiter::client_user_key(uid, ip);
        let mut t: u64 = 1_780_000_000_000;
        for _ in 0..3 {
            limiter.record_user_and_client_failure(uid, Some(ip), t);
        }
        for _ in 0..5 {
            while limiter.user_buckets.check_allowed(tagged, t).is_err() {
                t += 1_000;
            }
            limiter.record_user_and_client_failure(uid, Some(ip), t);
        }
        assert!(
            limiter
                .user_buckets
                .check_allowed(tagged, t + 16 * 60_000)
                .is_err()
        );
    }

    #[test]
    fn per_client_rate_limit_isolates_abusive_peer_from_legitimate_peer() {
        let limiter = AuthRateLimiter::new(3, 60_000);
        let alice = UserId::from_bytes([0x22; 16]);
        let attacker_ip = b"203.0.113.99";
        let legit_ip = b"198.51.100.10";
        let now_ms = 1_766_000_000_000;

        for _ in 0..3 {
            limiter.record_user_and_client_failure(alice, Some(attacker_ip), now_ms);
        }

        // Attacker IP is locked out for Alice...
        assert!(matches!(
            limiter.check_user_or_pair_allowed(alice, Some(attacker_ip), now_ms + 500),
            Err(ClefError::RateLimited)
        ));
        // ...while legitimate Alice from her own IP is NOT locked out!
        assert!(
            limiter
                .check_user_or_pair_allowed(alice, Some(legit_ip), now_ms + 500)
                .is_ok()
        );

        // If attacker IP keeps spraying across arbitrary users (3 * 4 = 12 failures total),
        // the client-wide IP bucket locks out the attacker IP globally.
        for _ in 0..9 {
            limiter.record_client_failure(attacker_ip, now_ms + 600);
        }
        assert!(matches!(
            limiter.check_client_allowed(attacker_ip, now_ms + 700),
            Err(ClefError::RateLimited)
        ));
        assert!(limiter.check_client_allowed(legit_ip, now_ms + 700).is_ok());
    }
}
