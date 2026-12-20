//! Verification suite for `cantus-keysig` covering RBAC, ABAC, `ReBAC`, Explicit-Deny precedence,
//! cycle protection, dynamic runtime grant/revoke, and canonical binary persistence.

use cantus_keysig::{
    Condition, Decision, EntityRef, EvaluationReason, GroupId, KeysigError, OctaveId, OpusId,
    PolicyEngine, PolicyStatement, PrincipalContext, RelationshipTuple, ResourceContext, UserId,
};

#[test]
fn rbac_abac_and_dynamic_policy_add_drop() -> Result<(), KeysigError> {
    let opus = OpusId::DEFAULT;
    let octave_seattle = OctaveId::from_bytes([0x01; 16]);
    let octave_austin = OctaveId::from_bytes([0x02; 16]);
    let alice_id = UserId::from_bytes([0xa1; 16]);
    let finance_group = GroupId::from_bytes([0xf1; 16]);

    let mut engine = PolicyEngine::new();
    engine.assign_role_to_group(finance_group, "accountant");
    engine.add_policy(
        PolicyStatement::allow("accountant-octave-invoices")
            .for_role("accountant")
            .actions(&["invoices:*"])
            .on_resource_type("invoice")
            .when(Condition::OpusMatchesResource)
            .when(Condition::OctaveMatchesResource),
    )?;

    let alice = PrincipalContext::new(alice_id, opus, octave_seattle, vec![finance_group]);
    let seattle_invoice = ResourceContext::new(opus, octave_seattle, "invoice", "inv-100");
    let austin_invoice = ResourceContext::new(opus, octave_austin, "invoice", "inv-200");

    // Allowed inside Seattle Octave via group-inherited role + wildcard action
    let rep = engine.evaluate(&alice, "invoices:export", &seattle_invoice);
    assert_eq!(rep.decision, Decision::Allow);
    assert_eq!(
        rep.reason,
        EvaluationReason::AllowedByPolicy {
            policy_id: "accountant-octave-invoices".to_owned()
        }
    );

    // Denied across Octave boundary (ABAC condition fails)
    let cross_octave = engine.evaluate(&alice, "invoices:export", &austin_invoice);
    assert_eq!(cross_octave.decision, Decision::Deny);
    assert_eq!(cross_octave.reason, EvaluationReason::DefaultDeny);

    // Dynamic permission drop immediately denies previously allowed access
    assert!(engine.revoke_role_from_group(finance_group, "accountant"));
    assert_eq!(
        engine
            .evaluate(&alice, "invoices:export", &seattle_invoice)
            .decision,
        Decision::Deny
    );
    Ok(())
}

#[test]
fn explicit_deny_overrides_both_rbac_allow_and_rebac_inheritance() -> Result<(), KeysigError> {
    let opus = OpusId::DEFAULT;
    let octave = OctaveId::DEFAULT;
    let alice_id = UserId::from_bytes([0xa1; 16]);
    let eng_group = GroupId::from_bytes([0xe1; 16]);

    let mut engine = PolicyEngine::new();
    engine.map_action_to_relation("docs:read", "viewer");
    engine.map_action_to_relation("docs:edit", "editor");
    engine.add_relation_implication("owner", "editor");
    engine.add_relation_implication("editor", "viewer");

    // Transitive ReBAC: group:eng -> owner -> folder:root -> parent -> folder:q4 -> parent -> doc:plan
    let root = EntityRef::new("folder", "root");
    let q4 = EntityRef::new("folder", "q4");
    let plan = EntityRef::new("document", "plan");
    engine.add_tuple(RelationshipTuple::new(
        EntityRef::group(eng_group),
        "owner",
        root.clone(),
    ));
    engine.add_tuple(RelationshipTuple::new(root.clone(), "parent", q4.clone()));
    engine.add_tuple(RelationshipTuple::new(q4.clone(), "parent", plan.clone()));
    // Introduce a deliberate cycle (`q4 -> parent -> root`) to prove cycle-safe termination!
    engine.add_tuple(RelationshipTuple::new(q4, "parent", root));

    let alice = PrincipalContext::new(alice_id, opus, octave, vec![eng_group]);
    let doc_res =
        ResourceContext::new(opus, octave, "document", "plan").with_attr("locked", "true");

    // Alice inherits `viewer` through `owner -> editor -> viewer` across 2 parent folders
    let allowed = engine.evaluate(&alice, "docs:read", &doc_res);
    assert_eq!(allowed.decision, Decision::Allow);
    assert_eq!(
        allowed.reason,
        EvaluationReason::AllowedByRelationship {
            relation: "viewer".to_owned()
        }
    );

    // Add explicit Deny for locked documents on `docs:edit` -> MUST override ReBAC `owner`!
    engine.add_policy(
        PolicyStatement::deny("deny-edit-locked")
            .actions(&["docs:edit"])
            .on_resource_type("document")
            .when(Condition::ResourceAttrEquals {
                key: "locked".to_owned(),
                value: "true".to_owned(),
            }),
    )?;

    let denied = engine.evaluate(&alice, "docs:edit", &doc_res);
    assert_eq!(denied.decision, Decision::Deny);
    assert_eq!(
        denied.reason,
        EvaluationReason::ExplicitDeny {
            policy_id: "deny-edit-locked".to_owned()
        }
    );
    // Reading is still allowed
    assert!(engine.evaluate(&alice, "docs:read", &doc_res).is_allowed());

    // Canonical binary snapshot round-trip preserves identical evaluation results
    let bytes = engine.to_canonical_bytes()?;
    let restored = PolicyEngine::from_canonical_bytes(&bytes)?;
    assert_eq!(restored, engine);
    assert_eq!(restored.evaluate(&alice, "docs:edit", &doc_res), denied);
    assert!(
        restored
            .evaluate(&alice, "docs:read", &doc_res)
            .is_allowed()
    );
    Ok(())
}

#[test]
fn fluent_policy_engine_builder_and_default_workspace_helpers() -> Result<(), KeysigError> {
    let alice = UserId::from_bytes([0xa1; 16]);
    let bob = UserId::from_bytes([0xb2; 16]);

    let engine = PolicyEngine::builder()
        .with_user_role(alice, "admin")
        .with_policy(
            PolicyStatement::allow("allow-admin")
                .for_role("admin")
                .actions(&["vault:*"])
                .on_resource_type("note"),
        )
        .with_policy(
            PolicyStatement::allow("allow-public-read")
                .for_any()
                .actions(&["vault:read"])
                .on_resource_type("note")
                .when(Condition::ResourceAttrEquals {
                    key: "visibility".to_owned(),
                    value: "public".to_owned(),
                }),
        )
        .build()?;

    let alice_ctx = PrincipalContext::in_default_workspace(alice, vec![]);
    let bob_ctx = PrincipalContext::in_default_workspace(bob, vec![]);
    let public_note =
        ResourceContext::in_default_workspace("note", "n-1").with_attr("visibility", "public");
    let private_note = ResourceContext::in_default_workspace("note", "n-2");

    assert!(
        engine
            .evaluate(&alice_ctx, "vault:delete", &private_note)
            .is_allowed()
    );
    assert!(
        engine
            .evaluate(&bob_ctx, "vault:read", &public_note)
            .is_allowed()
    );
    assert!(
        !engine
            .evaluate(&bob_ctx, "vault:read", &private_note)
            .is_allowed()
    );
    Ok(())
}

/// Encodes an engine snapshot holding exactly `policies` and nothing else.
fn snapshot_with_policies(policies: &[PolicyStatement]) -> Result<Vec<u8>, KeysigError> {
    let mut enc = cantus_tonic::codec::WireEncoder::new();
    enc.write_bytes(b"KSIG")?;
    enc.write_u8(1);
    enc.write_array_header(
        u32::try_from(policies.len()).map_err(|_| KeysigError::InvalidEncoding)?,
    );
    for policy in policies {
        policy.encode(&mut enc)?;
    }
    for _ in 0..5 {
        enc.write_array_header(0);
    }
    Ok(enc.finish())
}

#[test]
fn duplicate_policy_ids_are_rejected_on_add_builder_and_decode() -> Result<(), KeysigError> {
    let principal = PrincipalContext::in_default_workspace(UserId::from_bytes([0xa1; 16]), vec![]);
    let note = ResourceContext::in_default_workspace("note", "n-1");
    let deny = || PolicyStatement::deny("rule-1").actions(&["vault:delete"]);
    let allow = || PolicyStatement::allow("rule-1").actions(&["vault:delete"]);

    let mut engine = PolicyEngine::new();
    engine.try_add_policy(deny())?;
    // A second statement under the same id must not silently erase the deny.
    assert_eq!(
        engine.try_add_policy(allow()),
        Err(KeysigError::DuplicatePolicyId("rule-1".to_owned()))
    );
    assert_eq!(
        engine.evaluate(&principal, "vault:delete", &note).decision,
        Decision::Deny
    );

    // Replacement is available, but only when asked for by name.
    assert_eq!(engine.replace_policy(allow())?, Some(deny()));
    assert!(
        engine
            .evaluate(&principal, "vault:delete", &note)
            .is_allowed()
    );
    assert_eq!(
        engine.replace_policy(PolicyStatement::allow("rule-2").actions(&["*"]))?,
        None
    );

    assert_eq!(
        PolicyEngine::builder()
            .with_policy(deny())
            .with_policy(allow())
            .build(),
        Err(KeysigError::DuplicatePolicyId("rule-1".to_owned()))
    );

    // A snapshot repeating an id is refused instead of collapsing to the last statement.
    assert_eq!(
        PolicyEngine::from_canonical_bytes(&snapshot_with_policies(&[deny(), allow()])?),
        Err(KeysigError::DuplicatePolicyId("rule-1".to_owned()))
    );
    let single = PolicyEngine::from_canonical_bytes(&snapshot_with_policies(&[deny()])?)?;
    assert_eq!(
        single.to_canonical_bytes()?,
        snapshot_with_policies(&[deny()])?
    );
    Ok(())
}

#[test]
fn policy_without_actions_or_resource_types_is_rejected() -> Result<(), KeysigError> {
    let principal = PrincipalContext::in_default_workspace(UserId::from_bytes([0xa1; 16]), vec![]);
    let note = ResourceContext::in_default_workspace("note", "n-1");
    let invalid = || Err(KeysigError::InvalidPolicy("lockdown".to_owned()));

    // A deny written without actions would deny nothing; it is refused up front.
    let no_actions = PolicyStatement::deny("lockdown");
    assert_eq!(no_actions.validate(), invalid());
    let no_types = PolicyStatement::deny("lockdown")
        .actions(&["*"])
        .on_resource_types(&[]);
    assert_eq!(no_types.validate(), invalid());

    let mut engine = PolicyEngine::new();
    assert_eq!(engine.try_add_policy(no_actions.clone()), invalid());
    assert_eq!(engine.try_add_policy(no_types.clone()), invalid());
    assert_eq!(
        engine.replace_policy(no_actions.clone()).map(|_| ()),
        invalid()
    );
    assert_eq!(
        PolicyEngine::builder()
            .with_policy(no_actions.clone())
            .build()
            .map(|_| ()),
        invalid()
    );
    assert_eq!(
        PolicyEngine::from_canonical_bytes(&snapshot_with_policies(std::slice::from_ref(
            &no_actions
        ))?)
        .map(|_| ()),
        invalid()
    );
    assert_eq!(engine.add_policy(no_actions), invalid());
    assert_eq!(engine, PolicyEngine::new());

    // The explicit wildcard is the way to cover everything.
    engine.try_add_policy(PolicyStatement::deny("lockdown").actions(&["*"]))?;
    let report = engine.evaluate(&principal, "vault:read", &note);
    assert_eq!(
        report.reason,
        EvaluationReason::ExplicitDeny {
            policy_id: "lockdown".to_owned()
        }
    );
    Ok(())
}
