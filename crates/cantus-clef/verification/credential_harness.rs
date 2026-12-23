//! Run with standalone Kani from this directory. Use the exact Clef decision source.
#[path = "../src/domain/credential_policy.rs"]
mod policy;
use policy::{Action, Key, Method, Request, Slot, State};

fn slot() -> Slot {
    if kani::any() {
        Slot::First
    } else {
        Slot::Second
    }
}
fn key() -> Key {
    if kani::any() {
        Key::Active
    } else if kani::any() {
        Key::Pending
    } else {
        Key::Absent
    }
}
fn method() -> Method {
    if kani::any() {
        Method::Password
    } else {
        Method::Passkey(slot())
    }
}
fn action() -> Action {
    match kani::any::<u8>() {
        0 => Action::Begin(slot()),
        1 => Action::Cancel(slot()),
        2 => Action::Activate(slot()),
        3 => Action::Remove(slot()),
        4 => Action::RotateKit,
        5 => Action::ConfirmKit,
        6 => Action::RemovePassword,
        7 => Action::RestorePassword,
        _ => Action::Recover(method()),
    }
}
fn request(s: State) -> Request {
    Request {
        account: if kani::any() { s.account } else { 1 },
        revision: if kani::any() { s.revision } else { kani::any() },
        action: action(),
        age_seconds: kani::any(),
        sign_in: if kani::any() { Some(method()) } else { None },
        unlocked_by: if kani::any() { Some(slot()) } else { None },
        kit_reentered: if kani::any() {
            Some(s.kit)
        } else {
            kani::any()
        },
        replacement_opened: if kani::any() { Some(method()) } else { None },
    }
}

fn check(s: &mut State, r: Request) {
    let before = *s;
    let accepted = s.apply(r).is_ok();
    assert!(s.password || s.keys[0] == Key::Active || s.keys[1] == Key::Active);
    if !accepted {
        assert!(*s == before);
        return;
    }
    assert!(s.account == before.account && r.account == before.account);
    assert!(r.revision == before.revision && s.revision > before.revision);
    assert!(r.age_seconds < 300);
    if r.action == Action::RemovePassword {
        assert!(!s.password && before.password);
        assert!(r.kit_reentered == Some(before.kit));
        assert!(
            matches!(r.sign_in, Some(Method::Passkey(Slot::First)))
                && before.keys[0] == Key::Active
                && r.unlocked_by == Some(Slot::First)
                || matches!(r.sign_in, Some(Method::Passkey(Slot::Second)))
                    && before.keys[1] == Key::Active
                    && r.unlocked_by == Some(Slot::Second)
        );
    }
    if matches!(r.action, Action::RotateKit | Action::Recover(_)) {
        assert!(!s.confirmed && s.kit > before.kit);
    }
    if matches!(r.action, Action::Recover(_)) {
        assert!(r.kit_reentered == Some(before.kit));
    }
    if let Action::Activate(slot) = r.action {
        assert!(
            before.keys[slot as usize] == Key::Pending
                && r.replacement_opened == Some(Method::Passkey(slot))
        );
    }
}

#[kani::proof]
fn credential_transition() {
    let mut s = State {
        account: 0,
        revision: kani::any(),
        kit: kani::any(),
        session_epoch: kani::any(),
        confirmed: kani::any(),
        password: kani::any(),
        keys: [key(), key()],
    };
    kani::assume(s.kit <= s.revision && s.session_epoch <= s.revision);
    kani::assume(s.password || s.keys[0] == Key::Active || s.keys[1] == Key::Active);
    let r = request(s);
    let prior = s;
    check(&mut s, r);
    kani::cover!(
        s != prior && r.action == Action::RemovePassword,
        "password removed"
    );
    kani::cover!(
        s != prior && matches!(r.action, Action::Recover(_)),
        "recovered"
    );
    kani::cover!(
        s == prior && r.action == Action::RemovePassword && prior.password && prior.confirmed,
        "refused with confirmation flag"
    );
}

#[kani::proof]
fn concurrent_removals() {
    let mut s = State {
        account: 0,
        revision: 0,
        kit: 0,
        session_epoch: 0,
        confirmed: false,
        password: false,
        keys: [Key::Active; 2],
    };
    let first = slot();
    let second = if first == Slot::First {
        Slot::Second
    } else {
        Slot::First
    };
    let a = Request {
        action: Action::Remove(first),
        sign_in: Some(Method::Passkey(first)),
        unlocked_by: Some(first),
        account: 0,
        revision: 0,
        age_seconds: 0,
        kit_reentered: None,
        replacement_opened: None,
    };
    let b = Request {
        action: Action::Remove(second),
        sign_in: Some(Method::Passkey(second)),
        unlocked_by: Some(second),
        ..a
    };
    assert!(s.decide(a).is_ok() && s.decide(b).is_ok());
    assert!(s.apply(a).is_ok());
    let after = s;
    assert!(s.apply(b) == Err(policy::Refusal::Stale));
    assert!(
        s.apply(Request {
            revision: after.revision,
            ..b
        }) == Err(policy::Refusal::LastMethod)
    );
    assert!(s == after && s.keys[second as usize] == Key::Active);
}

#[kani::proof]
#[kani::unwind(5)]
fn credential_sequence() {
    let mut s = State {
        account: 0,
        revision: 0,
        kit: 0,
        session_epoch: 0,
        confirmed: false,
        password: true,
        keys: [Key::Absent; 2],
    };
    for _ in 0..4 {
        let r = request(s);
        check(&mut s, r);
    }
    kani::cover!(
        !s.password && s.revision == 4,
        "four committed actions ending passwordless"
    );
}
