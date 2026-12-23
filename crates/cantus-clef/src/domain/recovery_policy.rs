//! The account recovery commit rule. Both stores evaluate it inside the write transaction.
//! It has no dependencies, so the Kani harness checks this exact file.

/// Account facts reread inside the commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
    pub revision: u64,
    pub session_generation: u64,
    pub recovery_generation: u64,
    pub credential_version: u64,
    pub disabled: bool,
    pub second_factor: bool,
}

/// What the server recorded when the current recovery key was proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub revision: u64,
    pub recovery_generation: u64,
    pub opened_ms: u64,
    pub deadline_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Expired,
    Stale,
    Ineligible,
    Exhausted,
}

/// Next value of an account counter. SQLite integers are signed, so both stores stop there.
pub const fn advance(counter: u64) -> Option<u64> {
    if counter < i64::MAX.unsigned_abs() {
        Some(counter + 1)
    } else {
        None
    }
}

/// The deadline itself is too late. A clock behind the opening time is refused.
pub const fn live(opened_ms: u64, now_ms: u64, deadline_ms: u64) -> bool {
    opened_ms <= now_ms && now_ms < deadline_ms
}

impl Account {
    /// The complete next state, or a refusal that changes nothing.
    pub const fn recover(self, attempt: Attempt, now_ms: u64) -> Result<Self, Refusal> {
        if !live(attempt.opened_ms, now_ms, attempt.deadline_ms) {
            return Err(Refusal::Expired);
        }
        if attempt.revision != self.revision
            || attempt.recovery_generation != self.recovery_generation
        {
            return Err(Refusal::Stale);
        }
        if self.disabled || self.second_factor {
            return Err(Refusal::Ineligible);
        }
        match (
            advance(self.revision),
            advance(self.session_generation),
            advance(self.recovery_generation),
            advance(self.credential_version),
        ) {
            (
                Some(revision),
                Some(session_generation),
                Some(recovery_generation),
                Some(credential_version),
            ) => Ok(Self {
                revision,
                session_generation,
                recovery_generation,
                credential_version,
                disabled: false,
                second_factor: false,
            }),
            _ => Err(Refusal::Exhausted),
        }
    }
}
