//! `cantus-keysig` — Strictly optional offline authorization policy engine (RBAC / ABAC / `ReBAC`).
//!
//! Depends solely on `cantus-tonic` so simple applications using `Clef` group membership checks
//! never compile or ship a policy engine unless they opt in.

pub mod domain;
pub mod error;
pub mod service;

pub use cantus_tonic::{GroupId, OctaveId, OpusId, UserId};
pub use domain::policy::{Condition, Effect, PolicyStatement, PrincipalMatcher};
pub use domain::rebac::{EntityRef, MAX_REBAC_DEPTH, RelationshipGraph, RelationshipTuple};
pub use domain::request::{
    Decision, EvaluationReason, EvaluationReport, PrincipalContext, ResourceContext,
};
pub use error::KeysigError;
pub use service::engine::{PolicyEngine, PolicyEngineBuilder};
