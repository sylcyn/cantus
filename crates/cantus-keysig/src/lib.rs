//! `cantus-keysig` — Offline authorization policy engine (RBAC / ABAC / `ReBAC`).
//!
//! Direct `cantus-clef` users can omit Keysig. `cantus-ffi` always depends on it.
//! Applications choose where to evaluate policies and enforce the resulting decisions.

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
