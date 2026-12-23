//! Storage-agnostic persistence port (`ClefStore`) implemented by `memory`, `sqlite`, and future `postgres` adapters.

use cantus_fermata::Argon2Params;
use cantus_tonic::{GroupId, OctaveId, OpusId, UserId};

use crate::domain::auth::{
    LoginChallenge, PasskeyCredentialRecord, PasswordCredentialRecord, StoredOpaqueChallenge,
    TotpCredentialRecord,
};
use crate::domain::entities::{GroupRecord, OctaveRecord, OpusRecord, UserRecord};
use crate::domain::recovery::{
    RecoveryAccount, RecoveryReceipt, RecoveryRecord, RecoveryTransition, SecurityEvent,
};
use crate::domain::roster::SignedRosterEvent;
use crate::error::ClefError;

/// Maximum live login challenges one `(user, client tag)` pair may hold per challenge table.
pub const MAX_CHALLENGES_PER_USER_CLIENT: usize = 16;
/// Maximum live login challenges one client tag may hold across all users per challenge table.
pub const MAX_CHALLENGES_PER_CLIENT: usize = 64;
/// Maximum live login challenges per challenge table across all users.
pub const MAX_CHALLENGES_TOTAL: usize = 16_384;
/// Maximum live login challenges one client tag may hold once a challenge table is more than
/// half full; a tag already holding more is refused until its own challenges expire or are used.
pub const MAX_CHALLENGES_PER_CLIENT_UNDER_PRESSURE: usize = 8;

/// Domain-oriented persistence port for `cantus-clef`.
///
/// Implementations guarantee atomicity on aggregate-level operations (`create_user_with_password`,
/// `take_challenge`, `save_group_with_event`, `commit_roster_event`) without exposing SQL or ORM
/// details to the domain or service layers.
///
/// A method taking a `revision` changes how an account signs in. It fails with
/// [`ClefError::StaleRevision`] and writes nothing unless `revision` is the account's current
/// [`UserRecord::revision`], and advances that revision in the same transaction.
pub trait ClefStore {
    /// Inserts or updates an `Opus` record.
    fn save_opus(&self, opus: &OpusRecord) -> Result<(), ClefError>;
    /// Inserts a new `Opus` record, failing with [`ClefError::AlreadyExists`] instead of touching
    /// an existing one.
    fn create_opus(&self, opus: &OpusRecord) -> Result<(), ClefError>;
    /// Retrieves an `Opus` by ID.
    fn get_opus(&self, opus_id: OpusId) -> Result<Option<OpusRecord>, ClefError>;
    /// Lists all `Opus` records in this store.
    fn list_opuses(&self) -> Result<Vec<OpusRecord>, ClefError>;

    /// Inserts an `Octave` record, or updates the escrow key and metadata of an existing one
    /// that belongs to the same `Opus`. An `Octave` never moves between Opuses: saving an existing
    /// `octave_id` under a different `opus_id` fails with [`ClefError::AlreadyExists`] and leaves
    /// the stored record untouched.
    fn save_octave(&self, octave: &OctaveRecord) -> Result<(), ClefError>;
    /// Inserts a new `Octave` record, failing with [`ClefError::AlreadyExists`] instead of
    /// touching an existing one.
    fn create_octave(&self, octave: &OctaveRecord) -> Result<(), ClefError>;
    /// Retrieves an `Octave` by ID.
    fn get_octave(&self, octave_id: OctaveId) -> Result<Option<OctaveRecord>, ClefError>;
    /// Lists all `Octave` records belonging to `opus_id`.
    fn list_octaves(&self, opus_id: OpusId) -> Result<Vec<OctaveRecord>, ClefError>;

    /// Atomically persists a new [`UserRecord`] alongside its initial [`PasswordCredentialRecord`].
    fn create_user_with_password(
        &self,
        user: &UserRecord,
        cred: &PasswordCredentialRecord,
    ) -> Result<(), ClefError>;
    /// Atomically creates the given new `Opus` and/or `Octave` (create-only, never updating an
    /// existing row) together with a new user and its password credential. Nothing is persisted
    /// if any insert conflicts ([`ClefError::AlreadyExists`]). `recovery` adds the account's first
    /// recovery key with its receipt and security event.
    fn create_registration(
        &self,
        new_opus: Option<&OpusRecord>,
        new_octave: Option<&OctaveRecord>,
        user: &UserRecord,
        cred: &PasswordCredentialRecord,
        recovery: Option<(&RecoveryRecord, &RecoveryReceipt)>,
    ) -> Result<(), ClefError>;
    /// Updates mutable fields of an existing [`UserRecord`] (encrypted profile, recovery kit,
    /// `disabled`, `min_token_issued_at_ms`) if `user.revision` is still current, and advances it.
    fn update_user(&self, user: &UserRecord) -> Result<(), ClefError>;
    /// Retrieves a user by opaque `UserId`.
    fn get_user(&self, user_id: UserId) -> Result<Option<UserRecord>, ClefError>;
    /// Retrieves a user by `(opus_id, blinded_username_lookup_hash)`.
    fn find_user_by_lookup_hash(
        &self,
        opus_id: OpusId,
        lookup_hash: &[u8; 32],
    ) -> Result<Option<UserRecord>, ClefError>;

    /// Retrieves a user's zero-knowledge password credential.
    fn get_password_credential(
        &self,
        user_id: UserId,
    ) -> Result<Option<PasswordCredentialRecord>, ClefError>;
    /// Atomically replaces a user's password credential (used after password rotation or recovery).
    fn update_password_credential(
        &self,
        cred: &PasswordCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError>;
    /// Returns every distinct `Argon2id` parameter set stored on a password credential with the
    /// number of credentials using it, ordered by `(memory_kib, iterations, lanes)`.
    fn count_password_argon2_params(&self) -> Result<Vec<(Argon2Params, u64)>, ClefError>;

    /// Persists or updates a user's TOTP credential record.
    fn save_totp_credential(
        &self,
        totp: &TotpCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError>;
    /// Atomically stores a pending (not yet enabled) TOTP enrollment, replacing an earlier pending
    /// one. Fails with [`ClefError::AlreadyExists`] when the user already has an enabled factor.
    fn enroll_totp_credential(
        &self,
        totp: &TotpCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError>;
    /// Retrieves a user's TOTP credential record.
    fn get_totp_credential(
        &self,
        user_id: UserId,
    ) -> Result<Option<TotpCredentialRecord>, ClefError>;
    /// Atomically advances the highest verified TOTP time step for replay prevention.
    ///
    /// The step only ever moves forward: when the stored step is already `>= step` nothing is
    /// written and [`ClefError::TotpReplayDetected`] is returned, so two concurrent logins cannot
    /// both consume one code.
    fn update_totp_last_step(&self, user_id: UserId, step: u64) -> Result<(), ClefError>;
    /// Deletes a user's TOTP credential and all associated single-use recovery code hashes.
    fn delete_totp_credential(&self, user_id: UserId, revision: u64) -> Result<bool, ClefError>;
    /// Atomically replaces all unused keyed-hash TOTP recovery codes for `user_id`.
    fn replace_totp_recovery_codes(
        &self,
        user_id: UserId,
        code_hashes: &[[u8; 32]],
        revision: u64,
    ) -> Result<(), ClefError>;
    /// Returns the number of remaining unused TOTP recovery codes for `user_id`.
    fn count_totp_recovery_codes(&self, user_id: UserId) -> Result<usize, ClefError>;
    /// Atomically burns one matching TOTP recovery code hash, returning `true` if consumed.
    fn consume_totp_recovery_code(
        &self,
        user_id: UserId,
        code_hash: &[u8; 32],
    ) -> Result<bool, ClefError>;

    /// Persists a Passkey credential.
    fn save_passkey(
        &self,
        passkey: &PasskeyCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError>;
    /// Retrieves a Passkey credential by its authenticator credential ID.
    fn get_passkey(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyCredentialRecord>, ClefError>;
    /// Lists all Passkey credentials registered for `user_id`.
    fn list_user_passkeys(
        &self,
        user_id: UserId,
    ) -> Result<Vec<PasskeyCredentialRecord>, ClefError>;
    /// Raises the monotonic signature counter for a Passkey credential to `new_count`.
    ///
    /// The check and the write are one atomic step: returns `Ok(false)` and leaves the stored
    /// counter unchanged when it is already `>= new_count` (for example, after a concurrent login
    /// stored a higher value), and `Err(ClefError::NotFound)` when the credential does not exist.
    fn update_passkey_sign_count(
        &self,
        credential_id: &[u8],
        new_count: u32,
    ) -> Result<bool, ClefError>;
    /// Removes a Passkey credential owned by `user_id`, returning `true` if deleted.
    fn delete_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
        revision: u64,
    ) -> Result<bool, ClefError>;

    /// Consistent view of the account whose active recovery key has this locator.
    fn find_recovery_account(
        &self,
        locator: &[u8; 32],
    ) -> Result<Option<RecoveryAccount>, ClefError>;
    /// Replaces the password and recovery key in one transaction, after rereading the account and
    /// applying the commit rule at `now_ms`. Removes passkeys, any unconfirmed second factor and
    /// login challenges, ends earlier sessions, and stores the receipt and security event.
    /// Nothing changes on failure.
    fn commit_recovery(
        &self,
        transition: &RecoveryTransition,
        now_ms: u64,
    ) -> Result<RecoveryReceipt, ClefError>;
    /// Receipt of a committed enrolment or recovery.
    fn get_recovery_receipt(
        &self,
        operation_id: &[u8; 16],
    ) -> Result<Option<RecoveryReceipt>, ClefError>;
    /// Recent enrolment and recovery events of an account, oldest first.
    fn list_security_events(&self, user_id: UserId) -> Result<Vec<SecurityEvent>, ClefError>;

    /// Stores a short-lived one-time Passkey login challenge, pruning expired challenges
    /// (`<= now_ms`) and enforcing the bounds described on [`Self::save_opaque_challenge`].
    fn save_challenge(
        &self,
        challenge: &LoginChallenge,
        client_tag_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<(), ClefError>;
    /// Atomically removes and returns a one-time Passkey login challenge (preventing replay).
    fn take_challenge(&self, challenge_id: &[u8; 16]) -> Result<Option<LoginChallenge>, ClefError>;

    /// Stores a short-lived one-time sealed `OPAQUE` server login state between `KE2` and `KE3`,
    /// pruning expired challenges (`<= now_ms`) and enforcing two bounds:
    ///
    /// * at most [`MAX_CHALLENGES_PER_USER_CLIENT`] live challenges per `(user_id,
    ///   client_tag_hash)`; beyond that the oldest challenge *of that same pair* is evicted, so a
    ///   client can only ever displace its own challenges (`None` is its own scope);
    /// * at most [`MAX_CHALLENGES_PER_CLIENT`] live challenges per client tag, evicting that tag's
    ///   own oldest challenge beyond it;
    /// * once the table is more than half full, a client tag (`None` counts as one tag) already
    ///   holding more than [`MAX_CHALLENGES_PER_CLIENT_UNDER_PRESSURE`] live challenges is refused
    ///   with [`ClefError::RateLimited`];
    /// * at most [`MAX_CHALLENGES_TOTAL`] live challenges overall; beyond that the oldest
    ///   challenge of the client tag holding the most is evicted to make room, so a flood
    ///   displaces its own challenges instead of denying every other client.
    fn save_opaque_challenge(
        &self,
        challenge: &StoredOpaqueChallenge,
        client_tag_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<(), ClefError>;
    /// Atomically removes and returns a one-time `OPAQUE` server login state (preventing replay).
    fn take_opaque_challenge(
        &self,
        challenge_id: &[u8; 16],
    ) -> Result<Option<StoredOpaqueChallenge>, ClefError>;

    /// Atomically creates a group, its initial member list, and its `seq = 1` signed roster event.
    fn save_group_with_event(
        &self,
        group: &GroupRecord,
        members: &[UserId],
        event: &SignedRosterEvent,
    ) -> Result<(), ClefError>;
    /// Retrieves a group by ID.
    fn get_group(&self, group_id: GroupId) -> Result<Option<GroupRecord>, ClefError>;
    /// Lists all groups a user belongs to.
    fn list_user_groups(&self, user_id: UserId) -> Result<Vec<GroupId>, ClefError>;
    /// Lists all current members of a group.
    fn list_group_members(&self, group_id: GroupId) -> Result<Vec<UserId>, ClefError>;
    /// Atomically updates a group's epoch & member set and appends the next signed roster event.
    fn commit_roster_event(
        &self,
        group_id: GroupId,
        new_epoch: u32,
        members: &[UserId],
        event: &SignedRosterEvent,
    ) -> Result<(), ClefError>;
    /// Returns all signed roster events for `group_id` ordered strictly by `seq ASC`.
    fn list_roster_events(&self, group_id: GroupId) -> Result<Vec<SignedRosterEvent>, ClefError>;
}
