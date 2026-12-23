//! Run with standalone Kani from this directory. Use the exact Clef commit rule.
#[path = "../src/domain/recovery_policy.rs"]
mod policy;
use policy::{Account, Attempt, Refusal};

fn account() -> Account {
    Account {
        revision: kani::any(),
        session_generation: kani::any(),
        recovery_generation: kani::any(),
        credential_version: kani::any(),
        disabled: kani::any(),
        second_factor: kani::any(),
    }
}

fn attempt() -> Attempt {
    Attempt {
        revision: kani::any(),
        recovery_generation: kani::any(),
        opened_ms: kani::any(),
        deadline_ms: kani::any(),
    }
}

/// Every account, attempt and clock value.
#[kani::proof]
fn recovery_commit() {
    let (before, attempt, now): (_, _, u64) = (account(), attempt(), kani::any());
    let result = before.recover(attempt, now);
    kani::cover!(result.is_ok());
    kani::cover!(result == Err(Refusal::Exhausted));
    let Ok(after) = result else { return };
    assert!(!before.disabled && !before.second_factor);
    assert!(!after.disabled && !after.second_factor);
    assert!(attempt.revision == before.revision);
    assert!(attempt.recovery_generation == before.recovery_generation);
    assert!(attempt.opened_ms <= now && now < attempt.deadline_ms);
    let top = i64::MAX.unsigned_abs();
    assert!(after.revision == before.revision + 1 && after.revision <= top);
    assert!(after.session_generation == before.session_generation + 1);
    assert!(after.session_generation <= top);
    assert!(after.recovery_generation == before.recovery_generation + 1);
    assert!(after.recovery_generation <= top);
    assert!(after.credential_version == before.credential_version + 1);
    assert!(after.credential_version <= top);
}

/// Two attempts proved against the same state, committed in either order, plus a replay.
#[kani::proof]
fn one_of_two_recoveries_wins() {
    let start = account();
    let proved = || Attempt {
        revision: start.revision,
        recovery_generation: start.recovery_generation,
        ..attempt()
    };
    let (first, second) = (proved(), proved());
    let Ok(after) = start.recover(first, kani::any()) else {
        return;
    };
    kani::cover!();
    let now = kani::any();
    assert!(after.recover(second, now).is_err());
    assert!(after.recover(first, now).is_err());
}
