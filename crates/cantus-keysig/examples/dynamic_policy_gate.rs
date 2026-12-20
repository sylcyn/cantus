//! Minimal one-shot example: Strictly optional offline RBAC / ABAC / `ReBAC` policy gate
//! with Octave isolation, dynamic role drop, folder inheritance, and explicit-deny precedence.
//!
//! Run with:
//! `cargo run -p cantus-keysig --example dynamic_policy_gate`

use cantus_keysig::{
    Condition, Decision, EntityRef, GroupId, KeysigError, OctaveId, OpusId, PolicyEngine,
    PolicyStatement, PrincipalContext, RelationshipTuple, ResourceContext, UserId,
};

fn main() -> Result<(), KeysigError> {
    let opus = OpusId::DEFAULT;
    let home = OctaveId::from_bytes([0x01; 16]);
    let office = OctaveId::from_bytes([0x02; 16]);
    let alice_id = UserId::from_bytes([0xa1; 16]);
    let editors_group = GroupId::from_bytes([0xe1; 16]);

    let mut engine = PolicyEngine::new();

    // 1. Dynamic RBAC + ABAC Octave boundary rule.
    engine.assign_role_to_group(editors_group, "editor");
    engine.add_policy(
        PolicyStatement::allow("editor-same-octave-notes")
            .for_role("editor")
            .actions(&["notes:*"])
            .on_resource_type("note")
            .when(Condition::OpusMatchesResource)
            .when(Condition::OctaveMatchesResource),
    )?;

    let alice = PrincipalContext::new(alice_id, opus, home, vec![editors_group]);
    let home_note = ResourceContext::new(opus, home, "note", "grocery-list");
    let office_note = ResourceContext::new(opus, office, "note", "q4-budget");

    let r_home = engine.evaluate(&alice, "notes:edit", &home_note);
    let r_office = engine.evaluate(&alice, "notes:edit", &office_note);
    assert_eq!(r_home.decision, Decision::Allow);
    assert_eq!(r_office.decision, Decision::Deny);
    println!(
        "RBAC+ABAC: home note={:?}, office note={:?}",
        r_home.reason, r_office.reason
    );

    // 2. ReBAC transitive folder ownership (`group -> owner -> folder:root -> parent -> doc:plan`).
    engine.map_action_to_relation("docs:read", "viewer");
    engine.map_action_to_relation("docs:edit", "editor");
    engine.add_relation_implication("owner", "editor");
    engine.add_relation_implication("editor", "viewer");

    let root = EntityRef::new("folder", "root");
    let plan = EntityRef::new("document", "plan");
    engine.add_tuple(RelationshipTuple::new(
        EntityRef::group(editors_group),
        "owner",
        root.clone(),
    ));
    engine.add_tuple(RelationshipTuple::new(root, "parent", plan));

    let locked_plan =
        ResourceContext::new(opus, home, "document", "plan").with_attr("locked", "true");
    assert!(
        engine
            .evaluate(&alice, "docs:read", &locked_plan)
            .is_allowed()
    );

    // 3. Explicit Deny overrides both RBAC wildcard allows AND ReBAC ownership.
    engine.add_policy(
        PolicyStatement::deny("deny-edit-locked")
            .actions(&["docs:edit"])
            .on_resource_type("document")
            .when(Condition::ResourceAttrEquals {
                key: "locked".to_owned(),
                value: "true".to_owned(),
            }),
    )?;
    let locked_edit = engine.evaluate(&alice, "docs:edit", &locked_plan);
    assert_eq!(locked_edit.decision, Decision::Deny);
    println!("Explicit-Deny over ReBAC owner: {:?}", locked_edit.reason);

    // 4. Instant runtime role drop & canonical binary persistence round-trip.
    assert!(engine.revoke_role_from_group(editors_group, "editor"));
    assert_eq!(
        engine.evaluate(&alice, "notes:edit", &home_note).decision,
        Decision::Deny
    );

    let snapshot = engine.to_canonical_bytes()?;
    let restored = PolicyEngine::from_canonical_bytes(&snapshot)?;
    assert_eq!(restored, engine);
    println!(
        "Dynamic role revoked & {} bytes of policy state round-tripped cleanly.",
        snapshot.len()
    );
    Ok(())
}
