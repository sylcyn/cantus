//! Dynamic offline `PolicyEngine` implementing Default-Deny and Explicit-Deny-Always-Wins.

use std::collections::{BTreeMap, BTreeSet};

use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{GroupId, UserId};

use crate::domain::policy::{Effect, PolicyStatement};
use crate::domain::rebac::{EntityRef, RelationshipGraph, RelationshipTuple};
use crate::domain::request::{
    Decision, EvaluationReason, EvaluationReport, PrincipalContext, ResourceContext,
};
use crate::error::KeysigError;

const ENGINE_MAGIC: &[u8; 4] = b"KSIG";
const ENGINE_VERSION: u8 = 1;

/// Fluent builder for constructing a configured offline [`PolicyEngine`] in one chained expression.
#[derive(Debug, Default, Clone)]
pub struct PolicyEngineBuilder {
    engine: PolicyEngine,
    error: Option<KeysigError>,
}

impl PolicyEngineBuilder {
    /// Adds a [`PolicyStatement`] (`Allow` or `Deny`).
    ///
    /// A statement that reuses an id or lists no actions or resource types is not added; the
    /// first such problem is returned by [`Self::build`].
    #[must_use]
    pub fn with_policy(mut self, policy: PolicyStatement) -> Self {
        if let Err(err) = self.engine.try_add_policy(policy)
            && self.error.is_none()
        {
            self.error = Some(err);
        }
        self
    }

    /// Assigns an RBAC role to `user_id`.
    #[must_use]
    pub fn with_user_role(mut self, user_id: UserId, role: impl Into<String>) -> Self {
        self.engine.assign_role_to_user(user_id, role);
        self
    }

    /// Assigns an RBAC role to all members of `group_id`.
    #[must_use]
    pub fn with_group_role(mut self, group_id: GroupId, role: impl Into<String>) -> Self {
        self.engine.assign_role_to_group(group_id, role);
        self
    }

    /// Maps an `action` to a required `ReBAC` relation.
    #[must_use]
    pub fn with_action_relation(
        mut self,
        action: impl Into<String>,
        relation: impl Into<String>,
    ) -> Self {
        self.engine.map_action_to_relation(action, relation);
        self
    }

    /// Declares a `ReBAC` relation implication (e.g., `"owner"` implies `"editor"`).
    #[must_use]
    pub fn with_relation_implication(
        mut self,
        higher_relation: impl Into<String>,
        lower_relation: impl Into<String>,
    ) -> Self {
        self.engine
            .add_relation_implication(higher_relation, lower_relation);
        self
    }

    /// Adds a `ReBAC` relationship tuple.
    #[must_use]
    pub fn with_tuple(mut self, tuple: RelationshipTuple) -> Self {
        self.engine.add_tuple(tuple);
        self
    }

    /// Finalizes and returns the configured [`PolicyEngine`], or the first error raised by a
    /// rejected [`Self::with_policy`] statement.
    pub fn build(self) -> Result<PolicyEngine, KeysigError> {
        match self.error {
            Some(err) => Err(err),
            None => Ok(self.engine),
        }
    }
}

/// Dynamic, strictly offline authorization engine combining RBAC, ABAC, and `ReBAC`.
///
/// Evaluation precedence (default-deny with explicit-deny override):
/// 1. **Explicit Deny Always Wins:** If any `Effect::Deny` policy matches, immediately returns `Deny`.
/// 2. **RBAC / ABAC Allow:** If any `Effect::Allow` policy matches, returns `Allow`.
/// 3. **`ReBAC` Relationship Allow:** If `action` maps to a required relation satisfied in the
///    relationship graph (directly, via group, or via parent inheritance), returns `Allow`.
/// 4. **Default Deny:** Otherwise returns `Deny`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PolicyEngine {
    policies: BTreeMap<String, PolicyStatement>,
    user_roles: BTreeMap<UserId, BTreeSet<String>>,
    group_roles: BTreeMap<GroupId, BTreeSet<String>>,
    action_relations: BTreeMap<String, String>,
    relationships: RelationshipGraph,
}

impl PolicyEngine {
    /// Creates an empty default-deny `PolicyEngine`.
    pub fn new() -> Self {
        Self {
            policies: BTreeMap::new(),
            user_roles: BTreeMap::new(),
            group_roles: BTreeMap::new(),
            action_relations: BTreeMap::new(),
            relationships: RelationshipGraph::new(),
        }
    }

    /// Starts a fluent [`PolicyEngineBuilder`] for chained engine configuration.
    pub fn builder() -> PolicyEngineBuilder {
        PolicyEngineBuilder {
            engine: Self::new(),
            error: None,
        }
    }

    /// Dynamically adds a new [`PolicyStatement`].
    ///
    /// Fails, leaving the engine unchanged, when a policy with the same `id` is already present
    /// ([`KeysigError::DuplicatePolicyId`]) or when the statement lists no actions or no
    /// resource types ([`KeysigError::InvalidPolicy`]).
    pub fn try_add_policy(&mut self, policy: PolicyStatement) -> Result<(), KeysigError> {
        policy.validate()?;
        if self.policies.contains_key(&policy.id) {
            return Err(KeysigError::DuplicatePolicyId(policy.id));
        }
        self.policies.insert(policy.id.clone(), policy);
        Ok(())
    }

    /// Intentionally replaces the policy stored under `policy.id` (or adds it when absent),
    /// returning the statement it replaced. Fails on a statement that lists no actions or no
    /// resource types.
    pub fn replace_policy(
        &mut self,
        policy: PolicyStatement,
    ) -> Result<Option<PolicyStatement>, KeysigError> {
        policy.validate()?;
        Ok(self.policies.insert(policy.id.clone(), policy))
    }

    /// Same as [`Self::try_add_policy`]: fails on a duplicate `id` or a statement that lists no
    /// actions or no resource types. Use [`Self::replace_policy`] to replace a stored policy.
    pub fn add_policy(&mut self, policy: PolicyStatement) -> Result<(), KeysigError> {
        self.try_add_policy(policy)
    }

    /// Dynamically revokes/removes a policy statement by `policy_id`.
    pub fn remove_policy(&mut self, policy_id: &str) -> bool {
        self.policies.remove(policy_id).is_some()
    }

    /// Dynamically assigns an RBAC role to a specific `UserId`.
    pub fn assign_role_to_user(&mut self, user_id: UserId, role: impl Into<String>) {
        self.user_roles
            .entry(user_id)
            .or_default()
            .insert(role.into());
    }

    /// Dynamically drops an RBAC role from a specific `UserId`.
    pub fn revoke_role_from_user(&mut self, user_id: UserId, role: &str) -> bool {
        let (removed, empty) = self
            .user_roles
            .get_mut(&user_id)
            .map_or((false, false), |roles| {
                let r = roles.remove(role);
                (r, roles.is_empty())
            });
        if empty {
            self.user_roles.remove(&user_id);
        }
        removed
    }

    /// Dynamically assigns an RBAC role to all members of `group_id`.
    pub fn assign_role_to_group(&mut self, group_id: GroupId, role: impl Into<String>) {
        self.group_roles
            .entry(group_id)
            .or_default()
            .insert(role.into());
    }

    /// Dynamically drops an RBAC role from `group_id`.
    pub fn revoke_role_from_group(&mut self, group_id: GroupId, role: &str) -> bool {
        let (removed, empty) =
            self.group_roles
                .get_mut(&group_id)
                .map_or((false, false), |roles| {
                    let r = roles.remove(role);
                    (r, roles.is_empty())
                });
        if empty {
            self.group_roles.remove(&group_id);
        }
        removed
    }

    /// Maps an `action` (e.g., `"documents:read"`) to a required `ReBAC` relation (e.g., `"viewer"`).
    pub fn map_action_to_relation(
        &mut self,
        action: impl Into<String>,
        relation: impl Into<String>,
    ) {
        self.action_relations.insert(action.into(), relation.into());
    }

    /// Declares a `ReBAC` relation implication (e.g., `"owner"` implies `"editor"`).
    pub fn add_relation_implication(
        &mut self,
        higher_relation: impl Into<String>,
        lower_relation: impl Into<String>,
    ) {
        self.relationships
            .add_implication(higher_relation, lower_relation);
    }

    /// Dynamically adds a `ReBAC` relationship tuple.
    pub fn add_tuple(&mut self, tuple: RelationshipTuple) {
        self.relationships.add_tuple(tuple);
    }

    /// Dynamically removes a `ReBAC` relationship tuple.
    pub fn remove_tuple(&mut self, tuple: &RelationshipTuple) -> bool {
        self.relationships.remove_tuple(tuple)
    }

    /// Evaluates `(principal, action, resource)` locally and offline, returning an auditable
    /// [`EvaluationReport`].
    pub fn evaluate(
        &self,
        principal: &PrincipalContext,
        action: &str,
        resource: &ResourceContext,
    ) -> EvaluationReport {
        let effective_roles = self.resolve_roles(principal);

        // 1. Explicit Deny ALWAYS overrides any Allow or ReBAC grant.
        for policy in self.policies.values() {
            if policy.effect == Effect::Deny
                && policy.applies(principal, &effective_roles, action, resource)
            {
                return EvaluationReport {
                    decision: Decision::Deny,
                    reason: EvaluationReason::ExplicitDeny {
                        policy_id: policy.id.clone(),
                    },
                };
            }
        }

        // 2. RBAC / ABAC Allow policies.
        for policy in self.policies.values() {
            if policy.effect == Effect::Allow
                && policy.applies(principal, &effective_roles, action, resource)
            {
                return EvaluationReport {
                    decision: Decision::Allow,
                    reason: EvaluationReason::AllowedByPolicy {
                        policy_id: policy.id.clone(),
                    },
                };
            }
        }

        // 3. Zanzibar-style ReBAC relationship traversal.
        if let Some(required_rel) = self.action_relations.get(action) {
            let mut subjects = Vec::with_capacity(1 + principal.groups.len());
            subjects.push(EntityRef::user(principal.user_id));
            for &gid in &principal.groups {
                subjects.push(EntityRef::group(gid));
            }
            let object =
                EntityRef::new(resource.resource_type.clone(), resource.resource_id.clone());
            if self.relationships.check(&subjects, required_rel, &object) {
                return EvaluationReport {
                    decision: Decision::Allow,
                    reason: EvaluationReason::AllowedByRelationship {
                        relation: required_rel.clone(),
                    },
                };
            }
        }

        // 4. Default Deny.
        EvaluationReport {
            decision: Decision::Deny,
            reason: EvaluationReason::DefaultDeny,
        }
    }

    /// Encodes the full policy engine state into canonical binary bytes for `Fermata` sealing or
    /// offline sync via `Cadence`.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, KeysigError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(ENGINE_MAGIC)?;
        enc.write_u8(ENGINE_VERSION);

        let p_count =
            u32::try_from(self.policies.len()).map_err(|_| KeysigError::InvalidEncoding)?;
        enc.write_array_header(p_count);
        for policy in self.policies.values() {
            policy.encode(&mut enc)?;
        }

        let ur_count =
            u32::try_from(self.user_roles.len()).map_err(|_| KeysigError::InvalidEncoding)?;
        enc.write_array_header(ur_count);
        for (uid, roles) in &self.user_roles {
            enc.write_id16(uid.as_bytes());
            encode_role_set(&mut enc, roles)?;
        }

        let gr_count =
            u32::try_from(self.group_roles.len()).map_err(|_| KeysigError::InvalidEncoding)?;
        enc.write_array_header(gr_count);
        for (gid, roles) in &self.group_roles {
            enc.write_id16(gid.as_bytes());
            encode_role_set(&mut enc, roles)?;
        }

        let ar_count =
            u32::try_from(self.action_relations.len()).map_err(|_| KeysigError::InvalidEncoding)?;
        enc.write_array_header(ar_count);
        for (act, rel) in &self.action_relations {
            enc.write_str(act)?;
            enc.write_str(rel)?;
        }

        let imp_count = u32::try_from(self.relationships.implications().len())
            .map_err(|_| KeysigError::InvalidEncoding)?;
        enc.write_array_header(imp_count);
        for (higher, lowers) in self.relationships.implications() {
            enc.write_str(higher)?;
            encode_role_set(&mut enc, lowers)?;
        }

        let t_count = u32::try_from(self.relationships.tuples().len())
            .map_err(|_| KeysigError::InvalidEncoding)?;
        enc.write_array_header(t_count);
        for tuple in self.relationships.tuples() {
            tuple.encode(&mut enc)?;
        }

        Ok(enc.finish())
    }

    /// Decodes a canonical binary [`PolicyEngine`] snapshot.
    ///
    /// A snapshot that repeats a policy id, or holds a statement without actions or resource
    /// types, is rejected rather than loaded with policies missing.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, KeysigError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != ENGINE_MAGIC {
            return Err(KeysigError::InvalidEncoding);
        }
        if dec.read_u8()? != ENGINE_VERSION {
            return Err(KeysigError::InvalidEncoding);
        }

        let mut engine = Self::new();

        let p_count = dec.enter_array()? as usize;
        for _ in 0..p_count {
            engine.try_add_policy(PolicyStatement::decode(&mut dec)?)?;
        }
        dec.exit_array();

        let ur_count = dec.enter_array()? as usize;
        for _ in 0..ur_count {
            let uid = UserId::from_bytes(dec.read_id16()?);
            for role in decode_role_set(&mut dec)? {
                engine.assign_role_to_user(uid, role);
            }
        }
        dec.exit_array();

        let gr_count = dec.enter_array()? as usize;
        for _ in 0..gr_count {
            let gid = GroupId::from_bytes(dec.read_id16()?);
            for role in decode_role_set(&mut dec)? {
                engine.assign_role_to_group(gid, role);
            }
        }
        dec.exit_array();

        let ar_count = dec.enter_array()? as usize;
        for _ in 0..ar_count {
            let act = dec.read_str()?.to_owned();
            let rel = dec.read_str()?.to_owned();
            engine.map_action_to_relation(act, rel);
        }
        dec.exit_array();

        let imp_count = dec.enter_array()? as usize;
        for _ in 0..imp_count {
            let higher = dec.read_str()?.to_owned();
            for lower in decode_role_set(&mut dec)? {
                engine.add_relation_implication(higher.clone(), lower);
            }
        }
        dec.exit_array();

        let t_count = dec.enter_array()? as usize;
        for _ in 0..t_count {
            engine.add_tuple(RelationshipTuple::decode(&mut dec)?);
        }
        dec.exit_array();

        dec.finish()?;
        Ok(engine)
    }

    fn resolve_roles(&self, principal: &PrincipalContext) -> BTreeSet<String> {
        let mut roles = BTreeSet::new();
        if let Some(direct) = self.user_roles.get(&principal.user_id) {
            roles.extend(direct.iter().cloned());
        }
        for gid in &principal.groups {
            if let Some(inherited) = self.group_roles.get(gid) {
                roles.extend(inherited.iter().cloned());
            }
        }
        roles
    }
}

fn encode_role_set(enc: &mut WireEncoder, set: &BTreeSet<String>) -> Result<(), KeysigError> {
    let count = u32::try_from(set.len()).map_err(|_| KeysigError::InvalidEncoding)?;
    enc.write_array_header(count);
    for s in set {
        enc.write_str(s)?;
    }
    Ok(())
}

fn decode_role_set(dec: &mut WireDecoder<'_>) -> Result<Vec<String>, KeysigError> {
    let count = dec.enter_array()? as usize;
    let mut out = Vec::with_capacity(count.min(1_024));
    for _ in 0..count {
        out.push(dec.read_str()?.to_owned());
    }
    dec.exit_array();
    Ok(out)
}
