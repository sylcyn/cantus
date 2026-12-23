//! Recovery state an account keeps on a network node. No private recovery material reaches it.

use cantus_fermata::VerifyingKey;
use cantus_tonic::UserId;

use crate::domain::auth::PasswordCredentialRecord;
use crate::domain::entities::UserRecord;
use crate::domain::recovery_policy::{Account, Attempt, Refusal};
use crate::error::ClefError;

/// How long a store keeps the receipt of a finished operation.
pub const RECEIPT_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
/// Most receipts, and most security events, a store keeps per account.
pub const MAX_RECEIPTS_PER_USER: usize = 32;

/// What a recovery operation does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPurpose {
    /// Create an account together with its first recovery key.
    Enrol,
    /// Replace the password and recovery key of an existing account.
    Recover,
}

impl RecoveryPurpose {
    /// Stable encoding.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Enrol => 1,
            Self::Recover => 2,
        }
    }

    /// Decode [`Self::to_u8`].
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Enrol),
            2 => Some(Self::Recover),
            _ => None,
        }
    }
}

/// The one active recovery key of an account. Everything here is public or encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRecord {
    /// Owning account.
    pub user_id: UserId,
    /// Random public name of this recovery key. Unrelated to the username.
    pub locator: [u8; 32],
    /// Counts recovery keys. Separate from the password credential version.
    pub generation: u64,
    /// Checks recovery approvals. Its private half never leaves the owner.
    pub verifying_key: VerifyingKey,
    /// Master key sealed under the owner's kit secret and bound to this account.
    pub envelope: Vec<u8>,
    /// Operation that installed this key.
    pub operation_id: [u8; 16],
}

/// Durable proof that one operation committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReceipt {
    /// Operation reference chosen by the client.
    pub operation_id: [u8; 16],
    /// What the operation did.
    pub purpose: RecoveryPurpose,
    /// Affected account.
    pub user_id: UserId,
    /// Digest of the exact public change.
    pub fingerprint: [u8; 32],
    /// Key that may ask for this receipt.
    pub verifying_key: VerifyingKey,
    /// Recovery generation installed.
    pub generation: u64,
    /// Server time of the commit.
    pub committed_at_ms: u64,
}

/// Consistent view of an account found by its recovery locator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAccount {
    /// Account record.
    pub user: UserRecord,
    /// Active recovery key.
    pub recovery: RecoveryRecord,
    /// Version of the current password credential.
    pub credential_version: u64,
    /// Whether a confirmed second factor protects the account.
    pub second_factor: bool,
}

/// Replacement password and recovery key for an existing account, applied all at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryTransition {
    /// Account revision seen when the current recovery key was proved.
    pub revision: u64,
    /// Recovery generation that proved it.
    pub generation: u64,
    /// Server time when the operation opened.
    pub opened_ms: u64,
    /// Server deadline. The exact deadline is too late.
    pub deadline_ms: u64,
    /// New password credential.
    pub credential: PasswordCredentialRecord,
    /// New recovery key.
    pub recovery: RecoveryRecord,
    /// Digest of the approved change.
    pub fingerprint: [u8; 32],
}

/// Account change worth telling the owner about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityEvent {
    /// Enrolment or recovery.
    pub purpose: RecoveryPurpose,
    /// Server time.
    pub at_ms: u64,
}

impl RecoveryTransition {
    /// Apply the commit rule to `current`. Returns the updated user and the receipt.
    pub(crate) fn plan(
        &self,
        current: &RecoveryAccount,
        now_ms: u64,
    ) -> Result<(UserRecord, RecoveryReceipt), ClefError> {
        let user_id = current.user.user_id;
        let next = Account {
            revision: current.user.revision,
            session_generation: current.user.session_generation,
            recovery_generation: current.recovery.generation,
            credential_version: current.credential_version,
            disabled: current.user.disabled,
            second_factor: current.second_factor,
        }
        .recover(
            Attempt {
                revision: self.revision,
                recovery_generation: self.generation,
                opened_ms: self.opened_ms,
                deadline_ms: self.deadline_ms,
            },
            now_ms,
        )
        .map_err(|refusal| match refusal {
            Refusal::Stale => ClefError::StaleRevision,
            Refusal::Exhausted => ClefError::CounterExhausted,
            Refusal::Expired | Refusal::Ineligible => ClefError::Unauthorized,
        })?;
        if self.credential.user_id != user_id
            || self.recovery.user_id != user_id
            || self.credential.credential_version != next.credential_version
            || self.recovery.generation != next.recovery_generation
            || self.recovery.locator == current.recovery.locator
            || self.recovery.verifying_key == current.recovery.verifying_key
        {
            return Err(ClefError::Unauthorized);
        }
        let mut user = current.user.clone();
        user.revision = next.revision;
        user.session_generation = next.session_generation;
        Ok((
            user,
            RecoveryReceipt {
                operation_id: self.recovery.operation_id,
                purpose: RecoveryPurpose::Recover,
                user_id,
                fingerprint: self.fingerprint,
                verifying_key: self.recovery.verifying_key,
                generation: next.recovery_generation,
                committed_at_ms: now_ms,
            },
        ))
    }
}
