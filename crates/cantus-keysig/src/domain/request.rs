//! Evaluation request contexts and auditable decision reports.

use std::collections::BTreeMap;

use cantus_tonic::{GroupId, OctaveId, OpusId, UserId};

/// Authorization decision returned by local policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Access is explicitly permitted.
    Allow,
    /// Access is denied (either by default-deny or an explicit deny rule).
    Deny,
}

/// Authenticated caller context (populated directly from an offline-verified `Clef` `IdentityToken`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalContext {
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Caller's `Opus` identifier.
    pub opus_id: OpusId,
    /// Caller's active `Octave` identifier.
    pub octave_id: OctaveId,
    /// Verified group memberships from `IdentityToken`.
    pub groups: Vec<GroupId>,
    /// Optional caller attributes for ABAC evaluation (e.g., `"department" => "finance"`).
    pub attributes: BTreeMap<String, String>,
}

impl PrincipalContext {
    /// Creates a minimal principal context with no extra attributes.
    pub const fn new(
        user_id: UserId,
        opus_id: OpusId,
        octave_id: OctaveId,
        groups: Vec<GroupId>,
    ) -> Self {
        Self {
            user_id,
            opus_id,
            octave_id,
            groups,
            attributes: BTreeMap::new(),
        }
    }

    /// Shorthand for single-org/single-location apps using `OpusId::DEFAULT` and `OctaveId::DEFAULT`.
    pub const fn in_default_workspace(user_id: UserId, groups: Vec<GroupId>) -> Self {
        Self::new(user_id, OpusId::DEFAULT, OctaveId::DEFAULT, groups)
    }

    /// Fluent helper attaching an ABAC attribute to this principal.
    #[must_use]
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }
}

/// Target resource metadata evaluated against RBAC, ABAC, and `ReBAC` rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceContext {
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Logical resource type (e.g., `"contact"`, `"document"`, `"invoice"`).
    pub resource_type: String,
    /// Opaque string or hex resource identifier (used for `ReBAC` object matching).
    pub resource_id: String,
    /// Optional owning user ID (used by `Condition::ResourceOwnerIsPrincipal`).
    pub owner_id: Option<UserId>,
    /// Optional resource attributes for ABAC evaluation (e.g., `"classification" => "public"`).
    pub attributes: BTreeMap<String, String>,
}

impl ResourceContext {
    /// Creates a minimal resource context.
    pub fn new(
        opus_id: OpusId,
        octave_id: OctaveId,
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
    ) -> Self {
        Self {
            opus_id,
            octave_id,
            resource_type: resource_type.into(),
            resource_id: resource_id.into(),
            owner_id: None,
            attributes: BTreeMap::new(),
        }
    }

    /// Shorthand for single-org/single-location apps using `OpusId::DEFAULT` and `OctaveId::DEFAULT`.
    pub fn in_default_workspace(
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
    ) -> Self {
        Self::new(
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            resource_type,
            resource_id,
        )
    }

    /// Sets the owning `UserId` on this resource.
    #[must_use]
    pub const fn with_owner(mut self, owner_id: UserId) -> Self {
        self.owner_id = Some(owner_id);
        self
    }

    /// Attaches an ABAC attribute to this resource.
    #[must_use]
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }
}

/// Auditable explanation describing why a request was allowed or denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvaluationReason {
    /// No policy or relationship granted access (default-deny).
    DefaultDeny,
    /// Explicitly blocked by a `Deny` policy statement (always overrides any `Allow`).
    ExplicitDeny {
        /// Identifier of the denying policy statement.
        policy_id: String,
    },
    /// Permitted by an `Allow` RBAC/ABAC policy statement.
    AllowedByPolicy {
        /// Identifier of the matching allow policy statement.
        policy_id: String,
    },
    /// Permitted by a direct or inherited `ReBAC` relationship tuple.
    AllowedByRelationship {
        /// Resolved relation name (e.g., `"editor"`, `"viewer"`).
        relation: String,
    },
}

/// Complete auditable result returned by [`crate::PolicyEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationReport {
    /// Final authorization decision.
    pub decision: Decision,
    /// Primary audit reason explaining the decision.
    pub reason: EvaluationReason,
}

impl EvaluationReport {
    /// Returns `true` if `decision == Decision::Allow`.
    pub const fn is_allowed(&self) -> bool {
        matches!(self.decision, Decision::Allow)
    }
}
