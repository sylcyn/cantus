//! Mode 2 Local Identity Broker (`LocalIdentityBroker`) for offline multi-app account sharing.
//!
//! Holds the unlocked [`UserMasterKey`] strictly inside the broker's locked memory and hands
//! individual applications (e.g., `"todo"`, `"contacts"`) only:
//! 1. Their offline-verifiable signed [`IdentityToken`].
//! 2. An isolated [`AppKey`] derived strictly for `(opus_id, octave_id, app_id)`.

use cantus_fermata::{AppKey, UserMasterKey, VerifyingKey};

use crate::domain::token::IdentityToken;
use crate::error::ClefError;

/// Scoped session credentials handed to one application by [`LocalIdentityBroker`].
pub struct AppSessionGrant {
    /// Offline-verifiable signed token proving user identity and group membership.
    pub token: IdentityToken,
    /// Cryptographically isolated key scoped strictly to this application and `Octave`.
    pub app_key: AppKey,
}

/// Mode 2 Local Identity Vault Broker shared across multiple apps on a single device.
///
/// The raw [`UserMasterKey`] is never exposed to calling applications and is wiped on [`Self::lock`].
pub struct LocalIdentityBroker {
    authority_vk: VerifyingKey,
    unlocked: Option<UnlockedVault>,
}

struct UnlockedVault {
    token: IdentityToken,
    master_key: UserMasterKey,
}

impl LocalIdentityBroker {
    /// Creates a new locked broker trusting tokens signed by `authority_vk`.
    pub const fn new(authority_vk: VerifyingKey) -> Self {
        Self {
            authority_vk,
            unlocked: None,
        }
    }

    /// Returns the cached `Opus` authority verifying key used by apps for offline verification.
    pub const fn authority_verifying_key(&self) -> VerifyingKey {
        self.authority_vk
    }

    /// Unlocks the local broker after successful authentication and offline token verification.
    pub fn unlock(
        &mut self,
        token: IdentityToken,
        master_key: UserMasterKey,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        token.verify(&self.authority_vk, now_ms)?;
        self.unlocked = Some(UnlockedVault { token, master_key });
        Ok(())
    }

    /// Returns `true` if a user session is currently unlocked in memory.
    pub const fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// Locks the broker and drops (zeroizes) the in-memory [`UserMasterKey`].
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    /// Issues an isolated [`AppSessionGrant`] for `app_id` (e.g., `"todo"` or `"contacts"`).
    ///
    /// Re-verifies token expiration locally so expired sessions are never handed to apps offline.
    pub fn request_app_session(
        &self,
        app_id: &str,
        now_ms: u64,
    ) -> Result<AppSessionGrant, ClefError> {
        let vault = self.unlocked.as_ref().ok_or(ClefError::Unauthorized)?;
        vault.token.verify(&self.authority_vk, now_ms)?;

        let app_key = vault.master_key.derive_app_key(
            vault.token.claims.opus_id,
            vault.token.claims.octave_id,
            app_id,
        )?;

        Ok(AppSessionGrant {
            token: vault.token.clone(),
            app_key,
        })
    }
}
