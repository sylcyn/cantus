//! Zero-dependency SCIM 2.0 user and group provisioning engine.
//!
//! Bridges enterprise directory lifecycle events (SCIM 2.0 identity providers) into `ClefService`
//! while preserving zero-knowledge boundaries and optional Octave Admin Escrow.

use std::collections::{BTreeMap, BTreeSet};

use cantus_fermata::{blake3_hash, random_array};
use cantus_tonic::secret::ct_eq;
use cantus_tonic::{GroupId, OctaveId, OpusId, UserId};

use crate::domain::entities::{AttributeValue, UserProfile, Username};
use crate::error::ClefError;
use crate::federation::oidc::encode_b64url;
use crate::ports::store::ClefStore;
use crate::service::clef_service::{ClefService, RegisterUserRequest, RegisteredUser};

/// Incoming SCIM 2.0 User resource payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimUser {
    /// IdP-scoped immutable external identifier (`externalId` / `sub`).
    pub external_id: String,
    /// User login handle (`userName`).
    pub username: String,
    /// Whether the account is active (`active`).
    pub active: bool,
    /// Optional human display name (`displayName`).
    pub display_name: Option<String>,
    /// Optional primary email address (`emails[0].value`).
    pub email: Option<String>,
    /// Optional custom enterprise attributes (e.g., `department`, `cost_center`).
    pub custom_attributes: BTreeMap<String, String>,
}

/// Incoming SCIM 2.0 Group membership sync payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimGroup {
    /// IdP-scoped immutable external group ID.
    pub external_id: String,
    /// Human-readable group name (`displayName`).
    pub display_name: String,
    /// Set of member `external_id`s currently assigned in the `IdP` directory.
    pub member_external_ids: BTreeSet<String>,
}

/// Binding linking an external `IdP` subject to an internal opaque Cantus [`UserId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedUserBinding {
    /// Provider identifier (`"corp-oidc"`, `"corp-saml"`, etc.).
    pub provider_id: String,
    /// External `IdP` `sub` / `NameID` / SCIM `externalId`.
    pub external_id: String,
    /// Mapped opaque internal Cantus user ID.
    pub user_id: UserId,
    /// Whether this federated binding is currently active (cleared on SCIM deprovision).
    pub active: bool,
}

/// Output of provisioning a new user via SCIM 2.0.
pub struct ProvisionedScimUser {
    /// Persisted federated binding.
    pub binding: FederatedUserBinding,
    /// Client-side key bundle produced by `ClefService::register_user` (for onboarding / escrow).
    pub registered: RegisteredUser,
}

/// Diff between an `IdP`'s SCIM group membership and Cantus's current cryptographic group members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimGroupDiff {
    /// Target Cantus cryptographic group ID.
    pub group_id: GroupId,
    /// Active Cantus users newly added by the `IdP` (need `add_group_member`).
    pub to_add: Vec<UserId>,
    /// Existing Cantus members removed by the `IdP` (need `revoke_group_member_and_rotate`).
    pub to_revoke: Vec<UserId>,
    /// External IDs referenced in the SCIM payload that have not been provisioned yet.
    pub unresolved_external_ids: Vec<String>,
}

/// Stateful SCIM 2.0 directory mapping external `IdP` subjects/groups to Cantus IDs.
#[derive(Debug, Default)]
pub struct ScimDirectory {
    bearer_token_hash: Option<[u8; 32]>,
    users: BTreeMap<(String, String), FederatedUserBinding>,
    groups: BTreeMap<(String, String), GroupId>,
}

impl ScimDirectory {
    /// Creates an empty SCIM directory with optional `BLAKE3` bearer token verification.
    pub const fn new(bearer_token_hash: Option<[u8; 32]>) -> Self {
        Self {
            bearer_token_hash,
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
        }
    }

    /// Computes the `BLAKE3` hash of a raw SCIM bearer token for safe storage.
    pub fn hash_bearer_token(raw_token: &str) -> [u8; 32] {
        blake3_hash(raw_token.as_bytes())
    }

    /// Verifies an incoming SCIM `Authorization: Bearer <token>` header in constant time.
    pub fn authorize_bearer(&self, raw_token: &str) -> Result<(), ClefError> {
        let Some(expected) = self.bearer_token_hash else {
            return Err(ClefError::Unauthorized);
        };
        let actual = blake3_hash(raw_token.as_bytes());
        if ct_eq(&expected, &actual) {
            Ok(())
        } else {
            Err(ClefError::Unauthorized)
        }
    }

    /// Manually links an existing Cantus [`UserId`] to `(provider_id, external_id)`.
    pub fn link_user(&mut self, provider_id: &str, external_id: &str, user_id: UserId) {
        self.users.insert(
            (provider_id.to_owned(), external_id.to_owned()),
            FederatedUserBinding {
                provider_id: provider_id.to_owned(),
                external_id: external_id.to_owned(),
                user_id,
                active: true,
            },
        );
    }

    /// Links an external SCIM group ID to an existing Cantus cryptographic [`GroupId`].
    pub fn link_group(&mut self, provider_id: &str, external_group_id: &str, group_id: GroupId) {
        self.groups.insert(
            (provider_id.to_owned(), external_group_id.to_owned()),
            group_id,
        );
    }

    /// Looks up the federated binding for `(provider_id, external_id)`.
    pub fn resolve_user(
        &self,
        provider_id: &str,
        external_id: &str,
    ) -> Option<&FederatedUserBinding> {
        self.users
            .get(&(provider_id.to_owned(), external_id.to_owned()))
    }

    /// Provisions a new [`ScimUser`] into `service`, generating a high-entropy random bootstrap
    /// secret so password policy & zero-knowledge key derivation invariants remain satisfied.
    pub fn provision_user<S: ClefStore>(
        &mut self,
        service: &ClefService<S>,
        opus_id: OpusId,
        octave_id: OctaveId,
        provider_id: &str,
        scim_user: &ScimUser,
        now_ms: u64,
    ) -> Result<ProvisionedScimUser, ClefError> {
        let key = (provider_id.to_owned(), scim_user.external_id.clone());
        if self.users.contains_key(&key) {
            return Err(ClefError::AlreadyExists);
        }

        let username = Username::parse(&scim_user.username)?;
        let mut profile = UserProfile::new(&username);
        if let Some(ref name) = scim_user.display_name {
            profile.set_attribute("display_name", AttributeValue::Text(name.clone()));
        }
        if let Some(ref email) = scim_user.email {
            profile.set_attribute("email", AttributeValue::Text(email.clone()));
        }
        for (k, v) in &scim_user.custom_attributes {
            profile.set_attribute(k.clone(), AttributeValue::Text(v.clone()));
        }

        // High-entropy random enrollment password satisfying even enterprise complexity policies.
        let entropy = encode_b64url(&random_array::<24>()?);
        let bootstrap_password = format!("Sc1m!{entropy}9Z");

        let registered = service.register_user(
            &RegisterUserRequest {
                opus_id,
                octave_id,
                username,
                password: bootstrap_password,
                profile,
            },
            now_ms,
        )?;

        let binding = FederatedUserBinding {
            provider_id: provider_id.to_owned(),
            external_id: scim_user.external_id.clone(),
            user_id: registered.user_id,
            active: scim_user.active,
        };
        self.users.insert(key, binding.clone());
        Ok(ProvisionedScimUser {
            binding,
            registered,
        })
    }

    /// Deactivates a federated user binding in the local SCIM directory only.
    ///
    /// Prefer [`Self::deprovision_user_in_service`] so the underlying `ClefService` account is
    /// also disabled (blocking password/passkey logins) and all active session tokens are revoked.
    pub fn deprovision_user(
        &mut self,
        provider_id: &str,
        external_id: &str,
    ) -> Result<UserId, ClefError> {
        let key = (provider_id.to_owned(), external_id.to_owned());
        let binding = self.users.get_mut(&key).ok_or(ClefError::NotFound)?;
        binding.active = false;
        Ok(binding.user_id)
    }

    /// Deactivates the federated binding, disables the underlying `ClefService` account (blocking
    /// direct password and passkey logins), and immediately revokes all previously issued sessions.
    pub fn deprovision_user_in_service<S: ClefStore>(
        &mut self,
        service: &ClefService<S>,
        provider_id: &str,
        external_id: &str,
        now_ms: u64,
    ) -> Result<UserId, ClefError> {
        let user_id = self.deprovision_user(provider_id, external_id)?;
        service.set_user_disabled(user_id, true)?;
        service.revoke_user_sessions(user_id, now_ms)?;
        Ok(user_id)
    }

    /// Re-activates a previously deprovisioned federated user binding in the SCIM directory.
    pub fn reactivate_user(
        &mut self,
        provider_id: &str,
        external_id: &str,
    ) -> Result<UserId, ClefError> {
        let key = (provider_id.to_owned(), external_id.to_owned());
        let binding = self.users.get_mut(&key).ok_or(ClefError::NotFound)?;
        binding.active = true;
        Ok(binding.user_id)
    }

    /// Re-activates a federated binding and re-enables the underlying `ClefService` user account.
    pub fn reactivate_user_in_service<S: ClefStore>(
        &mut self,
        service: &ClefService<S>,
        provider_id: &str,
        external_id: &str,
    ) -> Result<UserId, ClefError> {
        let user_id = self.reactivate_user(provider_id, external_id)?;
        service.set_user_disabled(user_id, false)?;
        Ok(user_id)
    }

    /// Computes exact member additions and revocations required to synchronize `scim_group`
    /// with the cryptographic group stored in `service`.
    pub fn compute_group_membership_diff<S: ClefStore>(
        &self,
        service: &ClefService<S>,
        provider_id: &str,
        scim_group: &ScimGroup,
    ) -> Result<ScimGroupDiff, ClefError> {
        let group_id = *self
            .groups
            .get(&(provider_id.to_owned(), scim_group.external_id.clone()))
            .ok_or(ClefError::NotFound)?;

        let current_members: BTreeSet<UserId> = service
            .store()
            .list_group_members(group_id)?
            .into_iter()
            .collect();

        let mut desired_members = BTreeSet::new();
        let mut unresolved_external_ids = Vec::new();
        for ext_id in &scim_group.member_external_ids {
            match self.resolve_user(provider_id, ext_id) {
                Some(binding) if binding.active => {
                    desired_members.insert(binding.user_id);
                }
                Some(_) => {
                    // Inactive users are intentionally omitted from desired membership.
                }
                None => unresolved_external_ids.push(ext_id.clone()),
            }
        }

        let to_add: Vec<UserId> = desired_members
            .difference(&current_members)
            .copied()
            .collect();
        let to_revoke: Vec<UserId> = current_members
            .difference(&desired_members)
            .copied()
            .collect();

        Ok(ScimGroupDiff {
            group_id,
            to_add,
            to_revoke,
            unresolved_external_ids,
        })
    }
}
