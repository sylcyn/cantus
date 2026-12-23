//! Independent expectation table and lifecycle witnesses for the M2 pilot.
use super::credential_policy::{Action, Key, Method, Refusal, Request, Slot, State};
use proptest::prelude::*;

const FIRST: Slot = Slot::First;
const SECOND: Slot = Slot::Second;

fn initial() -> State {
    State {
        account: 7,
        revision: 0,
        password: true,
        keys: [Key::Absent; 2],
        kit: 0,
        confirmed: false,
        session_epoch: 0,
    }
}

// Construct a valid proof where possible, then perturb individual facts.
fn request(s: State, action: Action) -> Request {
    let slot = if s.keys[0] == Key::Active {
        FIRST
    } else {
        SECOND
    };
    let passkey = !s.password || action == Action::RemovePassword;
    let replacement_opened = match action {
        Action::Activate(k) => Some(Method::Passkey(k)),
        Action::RestorePassword => Some(Method::Password),
        Action::Recover(m) => Some(m),
        _ => None,
    };
    Request {
        account: s.account,
        revision: s.revision,
        action,
        age_seconds: 0,
        sign_in: Some(if passkey {
            Method::Passkey(slot)
        } else {
            Method::Password
        }),
        unlocked_by: passkey.then_some(slot),
        kit_reentered: Some(s.kit),
        replacement_opened,
    }
}

fn apply(s: &mut State, action: Action) -> Result<(), Refusal> {
    s.apply(request(*s, action))
}

#[test]
fn enrolment_and_last_method() -> Result<(), Refusal> {
    let mut s = initial();
    apply(&mut s, Action::Begin(FIRST))?;
    assert_eq!(apply(&mut s, Action::RemovePassword), Err(Refusal::Proof));
    apply(&mut s, Action::Cancel(FIRST))?;
    assert!(apply(&mut s, Action::Activate(FIRST)).is_err());
    for k in [FIRST, SECOND] {
        apply(&mut s, Action::Begin(k))?;
        let mut wrong = request(s, Action::Activate(k));
        wrong.replacement_opened = None;
        assert_eq!(s.apply(wrong), Err(Refusal::Proof));
        apply(&mut s, Action::Activate(k))?;
    }
    apply(&mut s, Action::RemovePassword)?;
    apply(&mut s, Action::Remove(FIRST))?;
    assert_eq!(
        apply(&mut s, Action::Remove(SECOND)),
        Err(Refusal::LastMethod)
    );
    apply(&mut s, Action::RestorePassword)?;
    apply(&mut s, Action::Remove(SECOND))?;
    assert!(s.has_method());
    Ok(())
}

#[test]
fn kit_flag_is_not_proof_and_freshness_is_exclusive() -> Result<(), Refusal> {
    let mut s = initial();
    apply(&mut s, Action::Begin(FIRST))?;
    apply(&mut s, Action::Activate(FIRST))?;
    apply(&mut s, Action::ConfirmKit)?;
    let r = request(s, Action::RemovePassword);
    for invalid in [
        Request {
            kit_reentered: None,
            ..r
        },
        Request {
            unlocked_by: Some(SECOND),
            ..r
        },
        Request {
            sign_in: Some(Method::Password),
            ..r
        },
        Request {
            age_seconds: 300,
            ..r
        },
        Request { account: 99, ..r },
    ] {
        let before = s;
        assert!(s.apply(invalid).is_err());
        assert_eq!(s, before);
    }
    apply(&mut s, Action::RotateKit)?;
    assert!(!s.confirmed);
    assert_eq!(s.apply(r), Err(Refusal::Stale));
    assert!(
        s.apply(Request {
            revision: s.revision,
            ..r
        })
        .is_err()
    );
    s.apply(Request {
        age_seconds: 299,
        ..request(s, Action::RemovePassword)
    })?;
    assert!(!s.password);
    Ok(())
}

#[test]
fn recovery_replaces_old_methods_and_rejects_replay() -> Result<(), Refusal> {
    for m in [Method::Password, Method::Passkey(SECOND)] {
        let mut s = initial();
        apply(&mut s, Action::Begin(FIRST))?;
        apply(&mut s, Action::Activate(FIRST))?;
        apply(&mut s, Action::RemovePassword)?;
        let r = Request {
            sign_in: None,
            unlocked_by: None,
            ..request(s, Action::Recover(m))
        };
        assert!(
            s.apply(Request {
                replacement_opened: None,
                ..r
            })
            .is_err()
        );
        s.apply(r)?;
        assert_eq!(s.keys[0], Key::Absent);
        assert!(s.usable(m));
        assert_eq!(s.kit, s.session_epoch);
        assert_eq!(s.apply(r), Err(Refusal::Stale));
        assert!(
            s.apply(Request {
                revision: s.revision,
                ..r
            })
            .is_err()
        );
    }
    let mut exhausted = State {
        revision: u64::MAX,
        ..initial()
    };
    assert_eq!(
        apply(&mut exhausted, Action::RotateKit),
        Err(Refusal::Exhausted)
    );
    Ok(())
}

// Minimized counterexample from the Proptest mutation trial.
#[test]
fn password_recovery_issues_an_unconfirmed_kit() -> Result<(), Refusal> {
    let mut s = initial();
    let r = Request {
        sign_in: None,
        ..request(s, Action::Recover(Method::Password))
    };
    s.apply(r)?;
    assert!(!s.confirmed);
    assert_eq!(s.kit, 1);
    assert_eq!(s.session_epoch, 1);
    Ok(())
}

#[test]
fn competing_removals_revalidate_at_commit() -> Result<(), Refusal> {
    for (a, b) in [(FIRST, SECOND), (SECOND, FIRST)] {
        let mut s = State {
            password: false,
            keys: [Key::Active; 2],
            ..initial()
        };
        let first = request(s, Action::Remove(a));
        let second = request(s, Action::Remove(b));
        assert!(s.decide(first).is_ok() && s.decide(second).is_ok());
        s.apply(first)?;
        let durable = s;
        assert_eq!(s.apply(second), Err(Refusal::Stale));
        assert_eq!(apply(&mut s, Action::Remove(b)), Err(Refusal::LastMethod));
        assert_eq!(s, durable);
    }
    Ok(())
}

// Use a set of usable methods rather than the implementation's postcondition.
fn expected(s: State, r: Request) -> Option<State> {
    let mut methods = Vec::new();
    if s.password {
        methods.push(Method::Password);
    }
    for slot in [FIRST, SECOND] {
        if s.keys[slot as usize] == Key::Active {
            methods.push(Method::Passkey(slot));
        }
    }
    let identity = r.sign_in.is_some_and(|m| {
        methods.contains(&m)
            && (m == Method::Password || r.unlocked_by.map(Method::Passkey) == Some(m))
    });
    let kit = r.kit_reentered == Some(s.kit);
    let allowed = match r.action {
        Action::Begin(k) => identity && s.keys[k as usize] == Key::Absent,
        Action::Cancel(k) => identity && s.keys[k as usize] == Key::Pending,
        Action::Activate(k) => {
            identity
                && s.keys[k as usize] == Key::Pending
                && r.replacement_opened == Some(Method::Passkey(k))
        }
        Action::Remove(k) => identity && methods.contains(&Method::Passkey(k)) && methods.len() > 1,
        Action::ConfirmKit => identity && kit,
        Action::RotateKit => identity,
        Action::RemovePassword => {
            identity && kit && s.password && r.sign_in != Some(Method::Password)
        }
        Action::RestorePassword => {
            identity && !s.password && r.replacement_opened == Some(Method::Password)
        }
        Action::Recover(m) => kit && r.replacement_opened == Some(m),
    };
    if !allowed || r.age_seconds > 299 || (r.account, r.revision) != (s.account, s.revision) {
        return None;
    }
    let mut next = State {
        revision: s.revision.checked_add(1)?,
        ..s
    };
    match r.action {
        Action::Begin(k) => next.keys[k as usize] = Key::Pending,
        Action::Activate(k) => next.keys[k as usize] = Key::Active,
        Action::Cancel(k) | Action::Remove(k) => next.keys[k as usize] = Key::Absent,
        Action::ConfirmKit => next.confirmed = true,
        Action::RemovePassword => next.password = false,
        Action::RestorePassword => next.password = true,
        Action::RotateKit => {}
        Action::Recover(method) => {
            next.password = method == Method::Password;
            next.keys = [FIRST, SECOND].map(|k| {
                if Method::Passkey(k) == method {
                    Key::Active
                } else {
                    Key::Absent
                }
            });
        }
    }
    if matches!(
        r.action,
        Action::Remove(_) | Action::RemovePassword | Action::RestorePassword | Action::Recover(_)
    ) {
        next.session_epoch = next.revision;
    }
    if matches!(r.action, Action::RotateKit | Action::Recover(_)) {
        next.kit = next.revision;
        next.confirmed = false;
    }
    Some(next)
}

fn command(index: u8, slot: Slot) -> Action {
    match index {
        0 => Action::Begin(slot),
        1 => Action::Activate(slot),
        2 => Action::Cancel(slot),
        3 => Action::Remove(slot),
        4 => Action::RemovePassword,
        5 => Action::RestorePassword,
        6 => Action::RotateKit,
        7 => Action::ConfirmKit,
        8 => Action::Recover(Method::Password),
        _ => Action::Recover(Method::Passkey(slot)),
    }
}

fn scenario(start: u8) -> State {
    match start {
        0 => initial(),
        1 => State {
            keys: [Key::Active, Key::Pending],
            ..initial()
        },
        2 => State {
            password: false,
            keys: [Key::Active; 2],
            ..initial()
        },
        _ => State {
            password: false,
            keys: [Key::Absent, Key::Active],
            ..initial()
        },
    }
}

fn perturb(mut r: Request, slot: Slot, fault: u8) -> Request {
    match fault {
        0 => r.age_seconds = 299,
        1 => r.age_seconds = 300,
        2 => r.age_seconds = 301,
        3 => r.account = 8,
        4 => r.revision = r.revision.wrapping_sub(1),
        5 => r.kit_reentered = None,
        6 => r.kit_reentered = Some(r.kit_reentered.unwrap_or_default().wrapping_sub(1)),
        7 => r.sign_in = None,
        8 => r.unlocked_by = None,
        9 => r.replacement_opened = None,
        10 => r.unlocked_by = Some(slot),
        11 => r.sign_in = Some(Method::Passkey(slot)),
        _ => {}
    }
    r
}

fn step() -> impl Strategy<Value = (Action, Slot, u8, u8)> {
    (0u8..10, any::<bool>(), 0u8..20, 0u8..10).prop_map(|(op, second, fault, delivery)| {
        let slot = if second { SECOND } else { FIRST };
        (command(op, slot), slot, fault, delivery)
    })
}

proptest! {
    #[test]
    fn lifecycle_matches_table(
        start in 0u8..4,
        steps in proptest::collection::vec(step(), 1..=32)
    ) {
        let mut s = scenario(start);
        let mut last = None;
        for (action, slot, fault, delivery) in steps {
            let mut r = perturb(request(s, action), slot, fault);
            if delivery == 0 {
                r = last.unwrap_or(r);
            }
            let before = s;
            let predicted = expected(s, r);
            if delivery == 1 {
                // Interrupted before commit.
                prop_assert_eq!(s.decide(r).ok(), predicted);
                prop_assert_eq!(s, before);
            } else {
                let accepted = s.apply(r).is_ok();
                prop_assert_eq!(accepted, predicted.is_some());
                prop_assert_eq!(s, predicted.unwrap_or(before));
                if accepted && delivery == 2 {
                    // Reply lost after commit.
                    let committed = s;
                    prop_assert_eq!(s.apply(r), Err(Refusal::Stale));
                    prop_assert_eq!(s, committed);
                }
            }
            prop_assert!(s.has_method());
            last = Some(r);
        }
    }
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_commit_boundary() -> Result<(), Box<dyn std::error::Error>> {
    // Synthetic two-key projection. No production Clef tables or credentials.
    use rusqlite::{Connection, params};
    let file = std::env::temp_dir().join(format!(
        "cantus-m2-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    drop(std::fs::File::create_new(&file)?);
    let mut db = Connection::open(&file)?;
    db.execute_batch("CREATE TABLE lifecycle (rev INTEGER PRIMARY KEY, first_active INTEGER, second_active INTEGER, epoch INTEGER);
        INSERT INTO lifecycle VALUES (0,1,1,0)")?;
    let snapshot = scenario(2);
    let remove_a = request(snapshot, Action::Remove(FIRST));
    let remove_b = request(snapshot, Action::Remove(SECOND));
    let update = |conn: &Connection, r: Request| -> Result<usize, Box<dyn std::error::Error>> {
        let state = snapshot.decide(r).map_err(|_| "unexpected refusal")?;
        Ok(conn.execute(
            "UPDATE lifecycle SET rev=?1,first_active=?2,second_active=?3,epoch=?4 WHERE rev=?5",
            params![
                i64::try_from(state.revision)?,
                state.keys[0] == Key::Active,
                state.keys[1] == Key::Active,
                i64::try_from(state.session_epoch)?,
                i64::try_from(r.revision)?
            ],
        )?)
    };
    let read = |conn: &Connection| {
        conn.query_row(
            "SELECT rev,first_active,second_active,epoch FROM lifecycle",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
    };
    {
        let tx = db.transaction()?;
        assert_eq!(update(&tx, remove_a)?, 1);
        // Dropping the transaction before commit must restore the whole row.
    }
    drop(db);
    let mut db = Connection::open(&file)?;
    assert_eq!(read(&db)?, (0, true, true, 0));
    let tx = db.transaction()?;
    assert_eq!(update(&tx, remove_a)?, 1);
    tx.commit()?;
    drop(db);
    let reopened = Connection::open(&file)?;
    assert_eq!(update(&reopened, remove_a)?, 0);
    assert_eq!(update(&reopened, remove_b)?, 0);
    assert_eq!(read(&reopened)?, (1, false, true, 1));
    drop(reopened);
    std::fs::remove_file(file)?;
    Ok(())
}
