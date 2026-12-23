//! Enrolment and recovery operations that have not committed yet.
//!
//! They live only in this process. A restart, a shutdown or a closed connection cancels them, so
//! once reconciliation finds neither a receipt nor a live operation, nothing can commit later.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cantus_clef::{
    BlindRegistrationPayload, BlindRegistrationStartRequest, BlindRegistrationStartResponse,
    ClefError, ClefStore, OpaqueLoginFinish, OpaqueLoginRequest, OpaqueRegistrationRequest,
    PasswordCredentialRecord, RecoveryAccount, RecoveryPurpose, RecoveryReceipt, RecoveryRecord,
    RecoveryTransition, SecurityEvent,
};
use cantus_fermata::{VerifyingKey, random_array};
use cantus_tonic::{OctaveId, OpusId, UserId};

use super::{
    ConnSession, EchoSharedState, PeerRates, REGISTRATION_FAILED_MSG, RegistrationGrant,
    authorize_registration, commit_registration,
};
use crate::error::EchoError;
use crate::protocol::{
    EchoResponse, ProofChallenge, ProofPurpose, RecoveryCandidate, RecoveryGrant, RecoveryStatus,
    TransportSecurity,
};
use crate::recovery::{
    Current, Header, Pins, approve_message, authorise_message, enrol_fingerprint, enrol_message,
    reconcile_message, recover_fingerprint,
};

const PROOF_TTL_MS: u64 = 120_000;
const OPERATION_TTL_MS: u64 = 5 * 60 * 1_000;
const MAX_ENROLMENTS: usize = 4_096;
const MAX_RECOVERIES: usize = 1_024;
const MAX_RECOVERIES_PER_ACCOUNT: usize = 2;
/// Far above a real sealed master key.
const MAX_SEALED_KEY_LEN: usize = 4_096;
const REFUSED: &str = "recovery refused";

/// A challenge given to one connection for one named operation.
pub(super) struct HeldProof {
    purpose: ProofPurpose,
    operation: [u8; 16],
    locator: [u8; 32],
    issued_ms: u64,
    proof: ProofChallenge,
}

struct Staged {
    transition: RecoveryTransition,
    header: Header,
    challenge_id: [u8; 16],
    sealed_trial: Vec<u8>,
    issued_ms: u64,
    approval: ProofChallenge,
}

enum Step {
    Enrol {
        request: BlindRegistrationStartRequest,
        user_id: UserId,
        grant: RegistrationGrant,
        proof: ProofChallenge,
    },
    Recover {
        account: Box<RecoveryAccount>,
        staged: Option<Box<Staged>>,
    },
}

struct Operation {
    /// Declared when the operation opened. The only key that may finish or reconcile it.
    key: VerifyingKey,
    opened_ms: u64,
    deadline_ms: u64,
    step: Step,
}

impl Operation {
    const fn live(&self, now_ms: u64) -> bool {
        self.opened_ms <= now_ms && now_ms < self.deadline_ms
    }

    const fn recovers(&self) -> bool {
        matches!(self.step, Step::Recover { .. })
    }
}

#[derive(Default)]
struct Operations {
    closed: bool,
    live: BTreeMap<[u8; 16], Operation>,
}

impl Operations {
    /// Admit one more operation. A full enrolment pool drops its oldest entry, because anyone
    /// with an invite can fill it. A full recovery pool refuses, because entries need a key.
    fn open(&mut self, id: [u8; 16], operation: Operation, now_ms: u64) -> bool {
        self.live.retain(|_, op| op.live(now_ms));
        if self.closed || self.live.contains_key(&id) {
            return false;
        }
        let recovers = operation.recovers();
        let same_kind = self.live.values().filter(|op| op.recovers() == recovers);
        if let Step::Recover { account, .. } = &operation.step {
            let user = account.user.user_id;
            let of_account = self
                .live
                .values()
                .filter(|op| matches!(&op.step, Step::Recover { account, .. } if account.user.user_id == user))
                .count();
            if of_account >= MAX_RECOVERIES_PER_ACCOUNT || same_kind.count() >= MAX_RECOVERIES {
                return false;
            }
        } else if same_kind.count() >= MAX_ENROLMENTS
            && let Some(oldest) = self
                .live
                .iter()
                .filter(|(_, op)| !op.recovers())
                .min_by_key(|(_, op)| op.opened_ms)
                .map(|(id, _)| *id)
        {
            self.live.remove(&oldest);
        }
        self.live.insert(id, operation);
        true
    }
}

pub(super) struct RecoveryDesk {
    // ponytail: one lock, held across the commit so that commit, cancel and shutdown can't
    // interleave. Lock per operation if recovery traffic ever matters.
    operations: Mutex<Operations>,
    begins: PeerRates,
    failures: PeerRates,
}

impl Default for RecoveryDesk {
    fn default() -> Self {
        Self {
            operations: Mutex::default(),
            begins: PeerRates::new(10, 60_000),
            failures: PeerRates::new(5, 5 * 60 * 1_000),
        }
    }
}

impl RecoveryDesk {
    fn lock(&self) -> MutexGuard<'_, Operations> {
        // A panic mid-commit rolled back its transaction and its operation was already removed.
        self.operations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Cancel everything and refuse new work. Waits for a commit that already started.
    pub fn close(&self) {
        let mut operations = self.lock();
        operations.closed = true;
        operations.live.clear();
    }

    pub fn cancel(&self, id: &[u8; 16]) {
        self.lock().live.remove(id);
    }
}

fn refused() -> EchoResponse {
    EchoResponse::Error(REFUSED.to_owned())
}

/// Accounts and their recovery need an authenticated server and enforced sessions.
pub(super) fn protected(state: &EchoSharedState) -> bool {
    state.security == TransportSecurity::FermataChannel && state.require_session_auth
}

pub(super) fn pins(state: &EchoSharedState) -> Pins {
    Pins {
        node: state.node_identity.verifying_key(),
        authority: state.clef.authority_verifying_key(),
    }
}

fn challenge(now_ms: u64, ttl_ms: u64) -> Result<ProofChallenge, EchoError> {
    Ok(ProofChallenge {
        nonce: random_array()?,
        expires_at_ms: now_ms.saturating_add(ttl_ms),
    })
}

/// Each connection works on one operation. A new one cancels the last.
fn replace_operation(state: &EchoSharedState, conn: &mut ConnSession<'_>, id: [u8; 16]) {
    if let Some(old) = conn.operation.replace(id) {
        state.recovery.cancel(&old);
    }
}

pub(super) fn begin_enrolment(
    state: &EchoSharedState,
    conn: &mut ConnSession<'_>,
    request: BlindRegistrationStartRequest,
    invite: Option<&[u8; 32]>,
    operation: [u8; 16],
    key: VerifyingKey,
    now_ms: u64,
) -> EchoResponse {
    let grant = match authorize_registration(
        state,
        conn,
        invite,
        request.opus_id,
        request.octave_id,
        now_ms,
    ) {
        Ok(grant) => grant,
        Err(message) => return EchoResponse::Error(message),
    };
    // Begin persists nothing and answers the same way whether or not the username is taken.
    // Workspace rows a founding registration needs are created when it commits.
    let started = match grant {
        RegistrationGrant::Member => state.clef.begin_blind_registration(&request),
        RegistrationGrant::Invite(_) | RegistrationGrant::NewOpus => {
            state.clef.begin_blind_registration_unscoped(&request)
        }
    };
    let (response, proof) = match (started, challenge(now_ms, OPERATION_TTL_MS)) {
        (Ok(response), Ok(proof)) => (response, proof),
        (Err(e), _) => return EchoResponse::Error(e.to_string()),
        (_, Err(e)) => return EchoResponse::Error(e.to_string()),
    };
    let opened = state.recovery.lock().open(
        operation,
        Operation {
            key,
            opened_ms: now_ms,
            deadline_ms: proof.expires_at_ms,
            step: Step::Enrol {
                request,
                user_id: response.user_id,
                grant,
                proof,
            },
        },
        now_ms,
    );
    if !opened {
        return EchoResponse::Error(REGISTRATION_FAILED_MSG.to_owned());
    }
    replace_operation(state, conn, operation);
    EchoResponse::BlindRegistrationStart(response, proof)
}

/// Everything a client sends to finish an enrolment.
pub(super) struct Enrolment {
    pub operation: [u8; 16],
    pub payload: Box<BlindRegistrationPayload>,
    pub recovery: RecoveryCandidate,
    pub invite: Option<[u8; 32]>,
    pub signature: [u8; 64],
}

pub(super) fn finish_enrolment(
    state: &EchoSharedState,
    conn: &mut ConnSession<'_>,
    request: &Enrolment,
    now_ms: u64,
) -> EchoResponse {
    let failed = || EchoResponse::Error(REGISTRATION_FAILED_MSG.to_owned());
    let user = &request.payload.user;
    let grant = match authorize_registration(
        state,
        conn,
        request.invite.as_ref(),
        user.opus_id,
        user.octave_id,
        now_ms,
    ) {
        Ok(grant) => grant,
        Err(message) => return EchoResponse::Error(message),
    };
    if conn.operation != Some(request.operation) {
        return failed();
    }
    conn.operation = None;
    let mut operations = state.recovery.lock();
    let Some(operation) = operations.live.remove(&request.operation) else {
        return failed();
    };
    let committed = check_enrolment(state, &operation, &grant, request, now_ms).and_then(
        |(record, receipt)| {
            commit_registration(state, &grant, &request.payload, (&record, &receipt), now_ms)?;
            Ok(receipt)
        },
    );
    match settle(state, &request.operation, committed) {
        Settled::Committed(receipt) => {
            drop(operations);
            state.notify(&receipt);
            EchoResponse::RecoveryStatus(RecoveryStatus::Committed {
                receipt,
                active: true,
            })
        }
        Settled::Unknown => EchoResponse::RecoveryStatus(RecoveryStatus::Unknown),
        Settled::Refused => {
            // One generic answer for every failure (a taken username included). A failed
            // commit leaves the invite usable but is charged to it, so one invite only
            // buys a few attempts.
            if let RegistrationGrant::Invite(hash) = &grant {
                let _ = state.relay.charge_invite_failure(hash);
            }
            failed()
        }
    }
}

fn check_enrolment(
    state: &EchoSharedState,
    operation: &Operation,
    grant: &RegistrationGrant,
    request: &Enrolment,
    now_ms: u64,
) -> Result<(RecoveryRecord, RecoveryReceipt), ClefError> {
    let Step::Enrol {
        request: start,
        user_id,
        grant: begun,
        proof,
    } = &operation.step
    else {
        return Err(ClefError::Unauthorized);
    };
    let (user, credential) = (&request.payload.user, &request.payload.credential);
    let consistent = operation.live(now_ms)
        && begun == grant
        && user.user_id == *user_id
        && credential.user_id == *user_id
        && user.opus_id == start.opus_id
        && user.octave_id == start.octave_id
        && user.username_lookup_hash == start.username_lookup_hash
        && user.recovery_wrapped_umk.is_empty()
        && credential.credential_version == 1
        && credential.encrypted_umk.len() <= MAX_SEALED_KEY_LEN
        && request.recovery.envelope.len() <= MAX_SEALED_KEY_LEN;
    if !consistent {
        return Err(ClefError::Unauthorized);
    }
    let header = Header {
        purpose: RecoveryPurpose::Enrol,
        operation: request.operation,
        pins: pins(state),
        opus: user.opus_id,
        octave: user.octave_id,
        user: *user_id,
        locator: request.recovery.locator,
        generation: 1,
    };
    let fingerprint = enrol_fingerprint(&request.payload, &request.recovery, &operation.key)
        .map_err(|_| ClefError::Unauthorized)?;
    let message = enrol_message(&header, &operation.key, &fingerprint, proof)
        .map_err(|_| ClefError::Unauthorized)?;
    operation.key.verify(&message, &request.signature)?;
    Ok((
        RecoveryRecord {
            user_id: *user_id,
            locator: request.recovery.locator,
            generation: 1,
            verifying_key: operation.key,
            envelope: request.recovery.envelope.clone(),
            operation_id: request.operation,
        },
        RecoveryReceipt {
            operation_id: request.operation,
            purpose: RecoveryPurpose::Enrol,
            user_id: *user_id,
            fingerprint,
            verifying_key: operation.key,
            generation: 1,
            committed_at_ms: now_ms,
        },
    ))
}

enum Settled {
    Committed(RecoveryReceipt),
    Refused,
    Unknown,
}

/// A store error can follow a commit that reached the disk, so the receipt decides.
fn settle(
    state: &EchoSharedState,
    operation: &[u8; 16],
    result: Result<RecoveryReceipt, ClefError>,
) -> Settled {
    match result {
        Ok(receipt) => Settled::Committed(receipt),
        Err(ClefError::Storage(_)) => match state.clef.store().get_recovery_receipt(operation) {
            Ok(Some(receipt)) => Settled::Committed(receipt),
            Ok(None) => Settled::Refused,
            Err(_) => Settled::Unknown,
        },
        Err(_) => Settled::Refused,
    }
}

pub(super) fn begin_proof(
    state: &EchoSharedState,
    conn: &mut ConnSession<'_>,
    peer_tag: Option<&[u8]>,
    purpose: ProofPurpose,
    operation: [u8; 16],
    locator: [u8; 32],
    now_ms: u64,
) -> EchoResponse {
    conn.proof = None;
    if !protected(state) || !state.recovery.begins.admit(peer_tag, now_ms) {
        return refused();
    }
    let Ok(proof) = challenge(now_ms, PROOF_TTL_MS) else {
        return refused();
    };
    conn.proof = Some(HeldProof {
        purpose,
        operation,
        locator,
        issued_ms: now_ms,
        proof,
    });
    EchoResponse::ProofChallenge(proof)
}

/// Use up the connection's challenge.
fn take_proof(conn: &mut ConnSession<'_>, purpose: ProofPurpose, now_ms: u64) -> Option<HeldProof> {
    conn.proof.take().filter(|held| {
        held.purpose == purpose && held.issued_ms <= now_ms && now_ms < held.proof.expires_at_ms
    })
}

pub(super) fn authorise(
    state: &EchoSharedState,
    conn: &mut ConnSession<'_>,
    peer_tag: Option<&[u8]>,
    next_key: VerifyingKey,
    password: &OpaqueRegistrationRequest,
    signature: &[u8; 64],
    now_ms: u64,
) -> EchoResponse {
    let Some(held) = take_proof(conn, ProofPurpose::Recover, now_ms) else {
        return refused();
    };
    // Per peer, so someone who has seen the locator can't keep the owner out from elsewhere.
    let guess = [held.locator.as_slice(), peer_tag.unwrap_or_default()].concat();
    if state.recovery.failures.exhausted(&guess, now_ms) {
        return refused();
    }
    let Some((account, start)) = prove_current(state, &held, &next_key, password, signature) else {
        state.recovery.failures.count(&guess, now_ms);
        return refused();
    };
    let grant = RecoveryGrant {
        envelope: account.recovery.envelope.clone(),
        username_lookup_hash: account.user.username_lookup_hash,
        credential_version: account.credential_version,
        revision: account.user.revision,
        start,
    };
    // Counted from the challenge, so waiting before the first proof buys no extra time.
    let opened = state.recovery.lock().open(
        held.operation,
        Operation {
            key: next_key,
            opened_ms: held.issued_ms,
            deadline_ms: held.issued_ms.saturating_add(OPERATION_TTL_MS),
            step: Step::Recover {
                account: Box::new(account),
                staged: None,
            },
        },
        now_ms,
    );
    if !opened {
        return refused();
    }
    replace_operation(state, conn, held.operation);
    EchoResponse::RecoveryAuthorised(Box::new(grant))
}

/// Check the current key's signature. Unknown accounts do the same work against a key that
/// signs nothing here, and every refusal looks alike.
fn prove_current(
    state: &EchoSharedState,
    held: &HeldProof,
    next_key: &VerifyingKey,
    password: &OpaqueRegistrationRequest,
    signature: &[u8; 64],
) -> Option<(RecoveryAccount, BlindRegistrationStartResponse)> {
    let pins = pins(state);
    let account = state
        .clef
        .store()
        .find_recovery_account(&held.locator)
        .ok()?;
    let (current, key) = account.as_ref().map_or_else(
        || {
            (
                Current {
                    pins,
                    opus: OpusId::DEFAULT,
                    octave: OctaveId::DEFAULT,
                    user: UserId::from_bytes([0; 16]),
                    locator: &held.locator,
                    generation: 0,
                },
                pins.node,
            )
        },
        |account| {
            (
                Current::stored(pins, account),
                account.recovery.verifying_key,
            )
        },
    );
    let message =
        authorise_message(&current, &held.operation, next_key, password, &held.proof).ok()?;
    let signed = key.verify(&message, signature).is_ok();
    let account = account.filter(|a| {
        signed && !a.user.disabled && !a.second_factor && a.recovery.verifying_key != *next_key
    })?;
    let start = state
        .clef
        .evaluate_replacement_password(&account.user, password)
        .ok()?;
    Some((account, start))
}

pub(super) fn stage(
    state: &EchoSharedState,
    conn: &ConnSession<'_>,
    credential: PasswordCredentialRecord,
    recovery: RecoveryCandidate,
    trial: &OpaqueLoginRequest,
    now_ms: u64,
) -> EchoResponse {
    let mut operations = state.recovery.lock();
    let Some((id, operation)) = conn
        .operation
        .and_then(|id| Some((id, operations.live.get_mut(&id)?)))
    else {
        return refused();
    };
    stage_operation(state, id, operation, credential, recovery, trial, now_ms)
        .unwrap_or_else(refused)
}

fn stage_operation(
    state: &EchoSharedState,
    id: [u8; 16],
    operation: &mut Operation,
    credential: PasswordCredentialRecord,
    recovery: RecoveryCandidate,
    trial: &OpaqueLoginRequest,
    now_ms: u64,
) -> Option<EchoResponse> {
    let live = operation.live(now_ms);
    let Step::Recover { account, staged } = &mut operation.step else {
        return None;
    };
    let user = &account.user;
    let generation = account.recovery.generation.checked_add(1)?;
    let acceptable = live
        && staged.is_none()
        && credential.user_id == user.user_id
        && Some(credential.credential_version) == account.credential_version.checked_add(1)
        && credential.argon2_params == state.clef.argon2_params()
        && credential.encrypted_umk.len() <= MAX_SEALED_KEY_LEN
        && recovery.envelope.len() <= MAX_SEALED_KEY_LEN
        && recovery.locator != account.recovery.locator;
    if !acceptable {
        return None;
    }
    let fingerprint = recover_fingerprint(&credential, &recovery, &operation.key).ok()?;
    let approval = challenge(
        now_ms,
        PROOF_TTL_MS.min(operation.deadline_ms.saturating_sub(now_ms)),
    )
    .ok()?;
    let (exchange, sealed_trial) = state
        .clef
        .begin_replacement_trial(user, &credential, trial, approval.expires_at_ms)
        .ok()?;
    let header = Header {
        purpose: RecoveryPurpose::Recover,
        operation: id,
        pins: pins(state),
        opus: user.opus_id,
        octave: user.octave_id,
        user: user.user_id,
        locator: recovery.locator,
        generation,
    };
    *staged = Some(Box::new(Staged {
        transition: RecoveryTransition {
            revision: user.revision,
            generation: account.recovery.generation,
            opened_ms: operation.opened_ms,
            deadline_ms: operation.deadline_ms,
            credential,
            recovery: RecoveryRecord {
                user_id: user.user_id,
                locator: recovery.locator,
                generation,
                verifying_key: operation.key,
                envelope: recovery.envelope,
                operation_id: id,
            },
            fingerprint,
        },
        header,
        challenge_id: exchange.challenge_id,
        sealed_trial,
        issued_ms: now_ms,
        approval,
    }));
    Some(EchoResponse::RecoveryStaged(Box::new(exchange), approval))
}

/// The caller holds the server's gate exclusively, so no protected request overlaps the commit.
pub(super) fn commit(
    state: &EchoSharedState,
    conn: &mut ConnSession<'_>,
    peer_tag: Option<&[u8]>,
    trial: &OpaqueLoginFinish,
    [current_signature, next_signature]: [&[u8; 64]; 2],
    now_ms: u64,
) -> EchoResponse {
    let Some(id) = conn.operation.take() else {
        return refused();
    };
    let mut operations = state.recovery.lock();
    // One attempt. Whatever happens next, this operation can't be used again.
    let Some(operation) = operations.live.remove(&id) else {
        return refused();
    };
    let Some(transition) = approved(
        state,
        &operation,
        trial,
        current_signature,
        next_signature,
        now_ms,
    ) else {
        return refused();
    };
    let committed = state
        .clef
        .commit_account_recovery(transition, peer_tag, now_ms);
    match settle(state, &id, committed) {
        Settled::Committed(receipt) => {
            drop(operations);
            // A password thief may have used these up. The owner starts afresh.
            state.passkey_removals.forget(receipt.user_id.as_bytes());
            state.notify(&receipt);
            EchoResponse::RecoveryStatus(RecoveryStatus::Committed {
                receipt,
                active: true,
            })
        }
        Settled::Unknown => EchoResponse::RecoveryStatus(RecoveryStatus::Unknown),
        Settled::Refused => refused(),
    }
}

fn approved<'a>(
    state: &EchoSharedState,
    operation: &'a Operation,
    trial: &OpaqueLoginFinish,
    current_signature: &[u8; 64],
    next_signature: &[u8; 64],
    now_ms: u64,
) -> Option<&'a RecoveryTransition> {
    let Step::Recover {
        account,
        staged: Some(staged),
    } = &operation.step
    else {
        return None;
    };
    if !operation.live(now_ms)
        || now_ms < staged.issued_ms
        || now_ms >= staged.approval.expires_at_ms
    {
        return None;
    }
    state
        .clef
        .finish_replacement_trial(&staged.challenge_id, &staged.sealed_trial, trial)
        .ok()?;
    let message = approve_message(
        &Current::stored(pins(state), account),
        &staged.header,
        &operation.key,
        &staged.transition.fingerprint,
        staged.transition.revision,
        &staged.approval,
    )
    .ok()?;
    account
        .recovery
        .verifying_key
        .verify(&message, current_signature)
        .ok()?;
    operation.key.verify(&message, next_signature).ok()?;
    Some(&staged.transition)
}

pub(super) fn reconcile(
    state: &EchoSharedState,
    conn: &mut ConnSession<'_>,
    signature: &[u8; 64],
    now_ms: u64,
) -> EchoResponse {
    let Some(held) = take_proof(conn, ProofPurpose::Status, now_ms) else {
        return refused();
    };
    let Ok(message) = reconcile_message(pins(state), &held.operation, &held.locator, &held.proof)
    else {
        return refused();
    };
    // Held to the end, so the operation can't commit between the two lookups.
    let mut operations = state.recovery.lock();
    if operations.closed {
        return refused();
    }
    let store = state.clef.store();
    let status = match store.get_recovery_receipt(&held.operation) {
        Err(_) => RecoveryStatus::Unknown,
        Ok(Some(receipt)) => {
            if receipt.verifying_key.verify(&message, signature).is_err() {
                return refused();
            }
            match store.find_recovery_account(&held.locator) {
                Err(_) => RecoveryStatus::Unknown,
                Ok(account) => RecoveryStatus::Committed {
                    active: account.is_some_and(|a| a.recovery.operation_id == held.operation),
                    receipt,
                },
            }
        }
        Ok(None) => match operations.live.get(&held.operation) {
            None => RecoveryStatus::NoRecord,
            Some(operation) => {
                if operation.key.verify(&message, signature).is_err() {
                    return refused();
                }
                operations.live.remove(&held.operation);
                RecoveryStatus::Cancelled
            }
        },
    };
    EchoResponse::RecoveryStatus(status)
}

pub(super) fn event(receipt: &RecoveryReceipt) -> SecurityEvent {
    SecurityEvent {
        purpose: receipt.purpose,
        at_ms: receipt.committed_at_ms,
    }
}
