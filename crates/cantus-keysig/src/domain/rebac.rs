//! Zanzibar-inspired Relationship-Based Access Control (`ReBAC`) tuple graph with cycle-safe
//! and depth-bounded transitive inheritance (e.g., `user -> editor -> folder -> parent -> doc`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{GroupId, UserId};

use crate::error::KeysigError;

/// Maximum relationship traversal hops (defends against deep or malicious cyclic graphs).
pub const MAX_REBAC_DEPTH: usize = 16;

/// Typed entity reference inside a `ReBAC` tuple (e.g., `user:<hex>`, `folder:tax-2026`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityRef {
    /// Entity type (e.g., `"user"`, `"group"`, `"folder"`, `"document"`).
    pub kind: String,
    /// Entity identifier.
    pub id: String,
}

impl EntityRef {
    /// Creates an entity reference from `(kind, id)`.
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
        }
    }

    /// Convenience helper creating a `"user"` entity reference from a [`UserId`].
    pub fn user(user_id: UserId) -> Self {
        Self::new("user", user_id.to_string())
    }

    /// Convenience helper creating a `"group"` entity reference from a [`GroupId`].
    pub fn group(group_id: GroupId) -> Self {
        Self::new("group", group_id.to_string())
    }

    /// Encodes this entity reference canonically.
    pub fn encode(&self, enc: &mut WireEncoder) -> Result<(), KeysigError> {
        enc.write_str(&self.kind)?;
        enc.write_str(&self.id)?;
        Ok(())
    }

    /// Decodes a canonical entity reference.
    pub fn decode(dec: &mut WireDecoder<'_>) -> Result<Self, KeysigError> {
        let kind = dec.read_str()?.to_owned();
        let id = dec.read_str()?.to_owned();
        Ok(Self { kind, id })
    }
}

/// Directed relationship tuple: `subject` has `relation` on `object`.
///
/// Examples:
/// * `(user:alice, "editor", folder:2026)`
/// * `(folder:2026, "parent", document:w2)`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelationshipTuple {
    /// Acting subject (user, group, or parent container).
    pub subject: EntityRef,
    /// Relationship name (e.g., `"owner"`, `"editor"`, `"viewer"`, `"parent"`).
    pub relation: String,
    /// Target object.
    pub object: EntityRef,
}

impl RelationshipTuple {
    /// Creates a new relationship tuple.
    pub fn new(subject: EntityRef, relation: impl Into<String>, object: EntityRef) -> Self {
        Self {
            subject,
            relation: relation.into(),
            object,
        }
    }

    /// Encodes this tuple canonically.
    pub fn encode(&self, enc: &mut WireEncoder) -> Result<(), KeysigError> {
        self.subject.encode(enc)?;
        enc.write_str(&self.relation)?;
        self.object.encode(enc)?;
        Ok(())
    }

    /// Decodes a canonical tuple.
    pub fn decode(dec: &mut WireDecoder<'_>) -> Result<Self, KeysigError> {
        let subject = EntityRef::decode(dec)?;
        let relation = dec.read_str()?.to_owned();
        let object = EntityRef::decode(dec)?;
        Ok(Self {
            subject,
            relation,
            object,
        })
    }
}

/// In-memory cycle-safe `ReBAC` tuple graph supporting relation implication and parent traversal.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RelationshipGraph {
    tuples: BTreeSet<RelationshipTuple>,
    /// Implied hierarchy: `granted_relation -> [implied_relations]` (e.g. `"owner" -> ["editor"]`).
    implications: BTreeMap<String, BTreeSet<String>>,
    /// Parent edge relation name used for hierarchical container inheritance (default: `"parent"`).
    parent_relation: String,
}

impl RelationshipGraph {
    /// Creates an empty relationship graph using `"parent"` as the hierarchical container edge.
    pub fn new() -> Self {
        Self {
            tuples: BTreeSet::new(),
            implications: BTreeMap::new(),
            parent_relation: "parent".to_owned(),
        }
    }

    /// Inserts a relationship tuple dynamically at runtime.
    pub fn add_tuple(&mut self, tuple: RelationshipTuple) {
        self.tuples.insert(tuple);
    }

    /// Removes a relationship tuple dynamically at runtime.
    pub fn remove_tuple(&mut self, tuple: &RelationshipTuple) -> bool {
        self.tuples.remove(tuple)
    }

    /// Declares that holding `higher_relation` implies `lower_relation`
    /// (e.g., `"owner"` implies `"editor"`, `"editor"` implies `"viewer"`).
    pub fn add_implication(
        &mut self,
        higher_relation: impl Into<String>,
        lower_relation: impl Into<String>,
    ) {
        self.implications
            .entry(higher_relation.into())
            .or_default()
            .insert(lower_relation.into());
    }

    /// Checks whether any subject in `subjects` (e.g., `[user:alice, group:eng]`) holds
    /// `required_relation` on `object` directly, via implied relations, or via ancestor containers.
    pub fn check(
        &self,
        subjects: &[EntityRef],
        required_relation: &str,
        object: &EntityRef,
    ) -> bool {
        let acceptable_relations = self.relations_implying(required_relation);

        // BFS upward from `object` across `parent` edges with explicit cycle & depth bounds.
        let mut visited: BTreeSet<EntityRef> = BTreeSet::new();
        let mut queue: VecDeque<(EntityRef, usize)> = VecDeque::new();
        visited.insert(object.clone());
        queue.push_back((object.clone(), 0));

        while let Some((current_obj, depth)) = queue.pop_front() {
            // Check direct subject/group grants on `current_obj`.
            for subj in subjects {
                for rel in &acceptable_relations {
                    let probe = RelationshipTuple {
                        subject: subj.clone(),
                        relation: rel.clone(),
                        object: current_obj.clone(),
                    };
                    if self.tuples.contains(&probe) {
                        return true;
                    }
                }
            }

            if depth >= MAX_REBAC_DEPTH {
                continue;
            }

            // Enqueue any parent container `P` where `(P, parent_relation, current_obj)` exists.
            for tuple in &self.tuples {
                if tuple.relation == self.parent_relation
                    && tuple.object == current_obj
                    && visited.insert(tuple.subject.clone())
                {
                    queue.push_back((tuple.subject.clone(), depth + 1));
                }
            }
        }

        false
    }

    /// Returns all tuples currently stored in this graph.
    pub const fn tuples(&self) -> &BTreeSet<RelationshipTuple> {
        &self.tuples
    }

    /// Returns all relation implications currently configured.
    pub const fn implications(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.implications
    }

    /// Computes all relations that directly or transitively imply `target_relation` (including itself).
    fn relations_implying(&self, target_relation: &str) -> BTreeSet<String> {
        let mut valid = BTreeSet::new();
        valid.insert(target_relation.to_owned());

        loop {
            let before = valid.len();
            let mut to_add = Vec::new();
            for (higher, lowers) in &self.implications {
                if lowers.iter().any(|l| valid.contains(l)) && !valid.contains(higher) {
                    to_add.push(higher.clone());
                }
            }
            for item in to_add {
                valid.insert(item);
            }
            if valid.len() == before {
                break;
            }
        }
        valid
    }
}
