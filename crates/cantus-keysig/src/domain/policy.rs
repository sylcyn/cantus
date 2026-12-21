//! Fluent RBAC & ABAC policy statements with canonical binary serialization.

use std::collections::BTreeSet;

use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{GroupId, UserId};

use crate::domain::request::{PrincipalContext, ResourceContext};
use crate::error::KeysigError;

const EFFECT_ALLOW: u8 = 0x01;
const EFFECT_DENY: u8 = 0x02;

const MATCH_ANY: u8 = 0x01;
const MATCH_USER: u8 = 0x02;
const MATCH_GROUP: u8 = 0x03;
const MATCH_ROLE: u8 = 0x04;

const COND_OPUS_EQ: u8 = 0x01;
const COND_OCTAVE_EQ: u8 = 0x02;
const COND_OWNER_IS_PRINCIPAL: u8 = 0x03;
const COND_PRINCIPAL_ATTR: u8 = 0x04;
const COND_RESOURCE_ATTR: u8 = 0x05;

/// Policy statement effect (`Deny` always takes precedence over `Allow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    /// Grants access when all matchers and ABAC conditions succeed.
    Allow,
    /// Explicitly blocks access even if other policies or relationships allow it.
    Deny,
}

/// Principal selector inside a [`PolicyStatement`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PrincipalMatcher {
    /// Matches any authenticated principal.
    Any,
    /// Matches one specific `UserId`.
    User(UserId),
    /// Matches any principal belonging to `GroupId`.
    Group(GroupId),
    /// Matches any principal assigned the named RBAC role (directly or via group).
    Role(String),
}

/// Attribute-Based Access Control (ABAC) predicate evaluated offline.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Condition {
    /// Requires `principal.opus_id == resource.opus_id`.
    OpusMatchesResource,
    /// Requires `principal.octave_id == resource.octave_id`.
    OctaveMatchesResource,
    /// Requires `resource.owner_id == Some(principal.user_id)`.
    ResourceOwnerIsPrincipal,
    /// Requires `principal.attributes[key] == value`.
    PrincipalAttrEquals {
        /// Principal attribute key.
        key: String,
        /// Expected attribute value.
        value: String,
    },
    /// Requires `resource.attributes[key] == value`.
    ResourceAttrEquals {
        /// Resource attribute key.
        key: String,
        /// Expected attribute value.
        value: String,
    },
}

impl Condition {
    /// Evaluates this ABAC predicate against `(principal, resource)`.
    pub fn matches(&self, principal: &PrincipalContext, resource: &ResourceContext) -> bool {
        match self {
            Self::OpusMatchesResource => principal.opus_id == resource.opus_id,
            Self::OctaveMatchesResource => principal.octave_id == resource.octave_id,
            Self::ResourceOwnerIsPrincipal => resource.owner_id == Some(principal.user_id),
            Self::PrincipalAttrEquals { key, value } => {
                principal.attributes.get(key).is_some_and(|v| v == value)
            }
            Self::ResourceAttrEquals { key, value } => {
                resource.attributes.get(key).is_some_and(|v| v == value)
            }
        }
    }
}

/// Dynamic authorization policy statement supporting RBAC roles and ABAC conditions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyStatement {
    /// Unique policy statement identifier (used for dynamic revocation and audit logs).
    pub id: String,
    /// `Allow` or `Deny`.
    pub effect: Effect,
    /// Target principal matcher (User, Group, Role, or Any).
    pub principal: PrincipalMatcher,
    /// Permitted/denied action patterns (supports exact match, `"*"`, or prefix `"contacts:*"`).
    pub actions: Vec<String>,
    /// Resource type patterns (supports exact match or `"*"`).
    pub resource_types: Vec<String>,
    /// All ABAC conditions that must hold for this statement to apply.
    pub conditions: Vec<Condition>,
}

impl PolicyStatement {
    /// Begins building an `Effect::Allow` policy statement with identifier `id`.
    pub fn allow(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            effect: Effect::Allow,
            principal: PrincipalMatcher::Any,
            actions: Vec::new(),
            resource_types: vec!["*".to_owned()],
            conditions: Vec::new(),
        }
    }

    /// Begins building an explicit `Effect::Deny` policy statement with identifier `id`.
    pub fn deny(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            effect: Effect::Deny,
            principal: PrincipalMatcher::Any,
            actions: Vec::new(),
            resource_types: vec!["*".to_owned()],
            conditions: Vec::new(),
        }
    }

    /// Scopes this statement to any authenticated principal.
    #[must_use]
    pub fn for_any(mut self) -> Self {
        self.principal = PrincipalMatcher::Any;
        self
    }

    /// Scopes this statement to a specific `UserId`.
    #[must_use]
    pub fn for_user(mut self, user_id: UserId) -> Self {
        self.principal = PrincipalMatcher::User(user_id);
        self
    }

    /// Scopes this statement to members of `group_id`.
    #[must_use]
    pub fn for_group(mut self, group_id: GroupId) -> Self {
        self.principal = PrincipalMatcher::Group(group_id);
        self
    }

    /// Scopes this statement to holders of RBAC `role`.
    #[must_use]
    pub fn for_role(mut self, role: impl Into<String>) -> Self {
        self.principal = PrincipalMatcher::Role(role.into());
        self
    }

    /// Sets action patterns (e.g., `&["contacts:read", "contacts:write"]` or `&["contacts:*"]`).
    ///
    /// At least one pattern is required; a statement without actions is rejected when it is
    /// added to a [`crate::PolicyEngine`]. Use `&["*"]` to cover every action.
    #[must_use]
    pub fn actions(mut self, actions: &[&str]) -> Self {
        self.actions = actions.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Restricts this statement to a specific resource type (e.g., `"contact"`, `"invoice"`).
    #[must_use]
    pub fn on_resource_type(mut self, resource_type: impl Into<String>) -> Self {
        self.resource_types = vec![resource_type.into()];
        self
    }

    /// Restricts this statement to multiple resource types.
    #[must_use]
    pub fn on_resource_types(mut self, resource_types: &[&str]) -> Self {
        self.resource_types = resource_types.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    /// Appends an ABAC [`Condition`] requirement.
    #[must_use]
    pub fn when(mut self, condition: Condition) -> Self {
        self.conditions.push(condition);
        self
    }

    /// Checks that this statement can match something: it must list at least one action
    /// pattern and at least one resource type pattern.
    ///
    /// A statement with an empty list never applies, so a `Deny` written without actions would
    /// silently deny nothing. Matching everything has to be spelled out with the `"*"` wildcard.
    pub fn validate(&self) -> Result<(), KeysigError> {
        if self.actions.is_empty() || self.resource_types.is_empty() {
            return Err(KeysigError::InvalidPolicy(self.id.clone()));
        }
        Ok(())
    }

    /// Evaluates whether this statement applies to `(principal, effective_roles, action, resource)`.
    pub fn applies(
        &self,
        principal: &PrincipalContext,
        effective_roles: &BTreeSet<String>,
        action: &str,
        resource: &ResourceContext,
    ) -> bool {
        let principal_match = match &self.principal {
            PrincipalMatcher::Any => true,
            PrincipalMatcher::User(uid) => principal.user_id == *uid,
            PrincipalMatcher::Group(gid) => principal.groups.contains(gid),
            PrincipalMatcher::Role(role) => effective_roles.contains(role),
        };
        if !principal_match {
            return false;
        }
        if !self.actions.iter().any(|pat| wildcard_matches(pat, action)) {
            return false;
        }
        if !self
            .resource_types
            .iter()
            .any(|pat| wildcard_matches(pat, &resource.resource_type))
        {
            return false;
        }
        self.conditions
            .iter()
            .all(|cond| cond.matches(principal, resource))
    }

    /// Encodes this statement into canonical binary bytes for `Fermata` sealing or `Cadence` sync.
    pub fn encode(&self, enc: &mut WireEncoder) -> Result<(), KeysigError> {
        enc.write_str(&self.id)?;
        enc.write_u8(match self.effect {
            Effect::Allow => EFFECT_ALLOW,
            Effect::Deny => EFFECT_DENY,
        });
        match &self.principal {
            PrincipalMatcher::Any => enc.write_u8(MATCH_ANY),
            PrincipalMatcher::User(uid) => {
                enc.write_u8(MATCH_USER);
                enc.write_id16(uid.as_bytes());
            }
            PrincipalMatcher::Group(gid) => {
                enc.write_u8(MATCH_GROUP);
                enc.write_id16(gid.as_bytes());
            }
            PrincipalMatcher::Role(r) => {
                enc.write_u8(MATCH_ROLE);
                enc.write_str(r)?;
            }
        }
        encode_str_vec(enc, &self.actions)?;
        encode_str_vec(enc, &self.resource_types)?;

        let cond_count =
            u32::try_from(self.conditions.len()).map_err(|_| KeysigError::InvalidEncoding)?;
        enc.write_array_header(cond_count);
        for cond in &self.conditions {
            match cond {
                Condition::OpusMatchesResource => enc.write_u8(COND_OPUS_EQ),
                Condition::OctaveMatchesResource => enc.write_u8(COND_OCTAVE_EQ),
                Condition::ResourceOwnerIsPrincipal => enc.write_u8(COND_OWNER_IS_PRINCIPAL),
                Condition::PrincipalAttrEquals { key, value } => {
                    enc.write_u8(COND_PRINCIPAL_ATTR);
                    enc.write_str(key)?;
                    enc.write_str(value)?;
                }
                Condition::ResourceAttrEquals { key, value } => {
                    enc.write_u8(COND_RESOURCE_ATTR);
                    enc.write_str(key)?;
                    enc.write_str(value)?;
                }
            }
        }
        Ok(())
    }

    /// Decodes a canonical [`PolicyStatement`].
    pub fn decode(dec: &mut WireDecoder<'_>) -> Result<Self, KeysigError> {
        let id = dec.read_str()?.to_owned();
        let effect = match dec.read_u8()? {
            EFFECT_ALLOW => Effect::Allow,
            EFFECT_DENY => Effect::Deny,
            _ => return Err(KeysigError::InvalidEncoding),
        };
        let principal = match dec.read_u8()? {
            MATCH_ANY => PrincipalMatcher::Any,
            MATCH_USER => PrincipalMatcher::User(UserId::from_bytes(dec.read_id16()?)),
            MATCH_GROUP => PrincipalMatcher::Group(GroupId::from_bytes(dec.read_id16()?)),
            MATCH_ROLE => PrincipalMatcher::Role(dec.read_str()?.to_owned()),
            _ => return Err(KeysigError::InvalidEncoding),
        };
        let actions = decode_str_vec(dec)?;
        let resource_types = decode_str_vec(dec)?;

        let cond_count = dec.enter_array()? as usize;
        let mut conditions = Vec::with_capacity(cond_count.min(1_024));
        for _ in 0..cond_count {
            let cond = match dec.read_u8()? {
                COND_OPUS_EQ => Condition::OpusMatchesResource,
                COND_OCTAVE_EQ => Condition::OctaveMatchesResource,
                COND_OWNER_IS_PRINCIPAL => Condition::ResourceOwnerIsPrincipal,
                COND_PRINCIPAL_ATTR => Condition::PrincipalAttrEquals {
                    key: dec.read_str()?.to_owned(),
                    value: dec.read_str()?.to_owned(),
                },
                COND_RESOURCE_ATTR => Condition::ResourceAttrEquals {
                    key: dec.read_str()?.to_owned(),
                    value: dec.read_str()?.to_owned(),
                },
                _ => return Err(KeysigError::InvalidEncoding),
            };
            conditions.push(cond);
        }
        dec.exit_array();

        Ok(Self {
            id,
            effect,
            principal,
            actions,
            resource_types,
            conditions,
        })
    }
}

/// Matches exact strings, `"*"`, or trailing prefix wildcards like `"contacts:*"`.
pub fn wildcard_matches(pattern: &str, candidate: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        candidate.starts_with(prefix)
    } else {
        pattern == candidate
    }
}

fn encode_str_vec(enc: &mut WireEncoder, items: &[String]) -> Result<(), KeysigError> {
    let count = u32::try_from(items.len()).map_err(|_| KeysigError::InvalidEncoding)?;
    enc.write_array_header(count);
    for item in items {
        enc.write_str(item)?;
    }
    Ok(())
}

fn decode_str_vec(dec: &mut WireDecoder<'_>) -> Result<Vec<String>, KeysigError> {
    let count = dec.enter_array()? as usize;
    let mut out = Vec::with_capacity(count.min(1_024));
    for _ in 0..count {
        out.push(dec.read_str()?.to_owned());
    }
    dec.exit_array();
    Ok(out)
}
