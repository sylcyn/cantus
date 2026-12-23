//! M2 decision pilot. Only test builds include this model until the real store
//! can check the revision and persist all effects inside one transaction.
//! Two slots are a verification bound, not a product limit.

pub const FRESH_SECONDS: u16 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    First,
    Second,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Absent,
    Pending,
    Active,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub account: u64,
    pub revision: u64,
    pub password: bool,
    pub keys: [Key; 2],
    pub kit: u64,
    pub confirmed: bool,
    pub session_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Password,
    Passkey(Slot),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Begin(Slot),
    Cancel(Slot),
    Activate(Slot),
    Remove(Slot),
    ConfirmKit,
    RotateKit,
    RemovePassword,
    RestorePassword,
    Recover(Method),
}

/// Facts verified by the caller, never supplied directly by a client.
/// Age is the oldest required proof's age. Missing or expired sessions supply
/// no sign-in. A replacement credential must independently open the data.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub account: u64,
    pub revision: u64,
    pub action: Action,
    pub age_seconds: u16,
    pub sign_in: Option<Method>,
    pub unlocked_by: Option<Slot>,
    pub kit_reentered: Option<u64>,
    pub replacement_opened: Option<Method>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Stale,
    Expired,
    Proof,
    InvalidChange,
    LastMethod,
    Exhausted,
}

impl State {
    pub fn usable(&self, method: Method) -> bool {
        match method {
            Method::Password => self.password,
            Method::Passkey(slot) => self.keys[slot as usize] == Key::Active,
        }
    }

    pub fn has_method(&self) -> bool {
        self.password || self.keys[0] == Key::Active || self.keys[1] == Key::Active
    }

    /// Evaluate against the current snapshot inside the commit boundary.
    pub fn decide(&self, request: Request) -> Result<Self, Refusal> {
        use Action::{
            Activate, Begin, Cancel, ConfirmKit, Recover, Remove, RemovePassword, RestorePassword,
            RotateKit,
        };
        if request.account != self.account || request.revision != self.revision {
            return Err(Refusal::Stale);
        }
        if request.age_seconds >= FRESH_SECONDS {
            return Err(Refusal::Expired);
        }
        let kit = request.kit_reentered == Some(self.kit);
        if !matches!(request.action, Recover(_)) {
            match request.sign_in {
                Some(Method::Passkey(slot)) if request.unlocked_by != Some(slot) => {
                    return Err(Refusal::Proof);
                }
                Some(method) if self.usable(method) => {}
                _ => return Err(Refusal::Proof),
            }
        }
        let mut next = *self;
        next.revision = self.revision.checked_add(1).ok_or(Refusal::Exhausted)?;
        match request.action {
            Begin(s) if self.keys[s as usize] == Key::Absent => {
                next.keys[s as usize] = Key::Pending;
            }
            Cancel(s) if self.keys[s as usize] == Key::Pending => {
                next.keys[s as usize] = Key::Absent;
            }
            Activate(s) if self.keys[s as usize] == Key::Pending => {
                if request.replacement_opened != Some(Method::Passkey(s)) {
                    return Err(Refusal::Proof);
                }
                next.keys[s as usize] = Key::Active;
            }
            Remove(s) if self.keys[s as usize] == Key::Active => {
                next.keys[s as usize] = Key::Absent;
                next.session_epoch = next.revision;
            }
            ConfirmKit if kit => next.confirmed = true,
            RotateKit => next.rotate(),
            RemovePassword if self.password => {
                if !kit || !matches!(request.sign_in, Some(Method::Passkey(_))) {
                    return Err(Refusal::Proof);
                }
                next.password = false;
                next.session_epoch = next.revision;
            }
            RestorePassword
                if !self.password && request.replacement_opened == Some(Method::Password) =>
            {
                next.password = true;
                next.session_epoch = next.revision;
            }
            Recover(method) if kit && request.replacement_opened == Some(method) => {
                next.keys = [Key::Absent; 2];
                next.password = method == Method::Password;
                if let Method::Passkey(s) = method {
                    next.keys[s as usize] = Key::Active;
                }
                next.rotate();
                next.session_epoch = next.revision;
            }
            _ => return Err(Refusal::InvalidChange),
        }
        if !next.has_method() {
            return Err(Refusal::LastMethod);
        }
        Ok(next)
    }

    fn rotate(&mut self) {
        self.kit = self.revision;
        self.confirmed = false;
    }

    pub fn apply(&mut self, request: Request) -> Result<(), Refusal> {
        *self = self.decide(request)?;
        Ok(())
    }
}
