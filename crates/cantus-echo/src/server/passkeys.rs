//! Passkey steps of one connection.
//!
//! A pending step lives in its connection and is taken out before it is checked, so it works once
//! at most and ends with the connection.

use cantus_clef::webauthn::{Assertion, Authentication, Registration, RelyingParty};
use cantus_clef::{
    ClefError, IdentityClaims, PasskeyCandidate, PasskeyCredentialRecord, PasskeyRegistration,
};
use cantus_tonic::UserId;

use super::{ConnSession, EchoSharedState, authorize_octave, desk};
use crate::passkeys::{Step, context};
use crate::protocol::{EchoResponse, PasskeyProof, PasskeySummary};

/// Every removal makes a recovery in progress stale, so someone who knows the password must not be
/// able to add and remove passkeys without end. Additions are limited by the number an account holds.
pub(super) const MAX_REMOVALS_PER_WINDOW: u32 = 10;
pub(super) const REMOVAL_WINDOW_MS: u64 = 60 * 60 * 1_000;

pub(super) enum Held<'a> {
    Login(Authentication<'a>),
    Create(Registration<'a>, u64),
    Activate(Authentication<'a>, PasskeyCandidate),
}

type Reply = Result<EchoResponse, String>;

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn text(e: ClefError) -> String {
    e.to_string()
}

fn invalid() -> String {
    text(ClefError::PasskeyInvalid)
}

/// Passkeys need a configured domain and, because they release sealed keys, a protected relay.
fn relying_party(state: &EchoSharedState) -> Result<&RelyingParty, String> {
    state
        .passkeys
        .as_ref()
        .filter(|_| desk::protected(state))
        .ok_or_else(|| "this relay does not accept passkeys".to_owned())
}

/// The session's owner.
fn owner(state: &EchoSharedState, conn: &ConnSession<'_>) -> Result<IdentityClaims, String> {
    let claims = conn
        .claims
        .as_ref()
        .ok_or_else(|| "unauthorized: echo session is not authenticated".to_owned())?;
    authorize_octave(state, Some(claims), claims.opus_id, claims.octave_id)?;
    Ok(claims.clone())
}

/// The owner, who must have logged in on this very connection, because other local apps may hold
/// the bearer token.
fn fresh_owner(
    state: &EchoSharedState,
    conn: &ConnSession<'_>,
    now_ms: u64,
) -> Result<UserId, String> {
    let claims = owner(state, conn)?;
    if !conn.has_fresh_login(&claims, now_ms) {
        return Err(
            "unauthorized: changing passkeys requires a login on this connection within the last \
             5 minutes"
                .to_owned(),
        );
    }
    Ok(claims.user_id)
}

fn assertion(proof: &PasskeyProof) -> Assertion<'_> {
    Assertion {
        id: &proof.credential_id,
        user_handle: &proof.user_handle,
        client_data_json: &proof.client_data,
        authenticator_data: &proof.authenticator_data,
        signature: &proof.signature,
    }
}

pub(super) fn begin_login<'a>(
    state: &'a EchoSharedState,
    conn: &mut ConnSession<'a>,
    peer_tag: Option<&[u8]>,
    now_ms: u64,
) -> Reply {
    conn.passkey = None;
    let mut pending = state
        .clef
        .begin_passkey_login(relying_party(state)?, peer_tag, now_ms)
        .map_err(text)?;
    let nonce = pending.bind(&context(Step::Login, &desk::pins(state), None));
    conn.passkey = Some(Held::Login(pending));
    conn.passkey_login = true;
    Ok(EchoResponse::PasskeyChallenge(nonce))
}

pub(super) fn finish_login(
    state: &EchoSharedState,
    conn: &mut ConnSession<'_>,
    peer_tag: Option<&[u8]>,
    proof: &PasskeyProof,
    now_ms: u64,
) -> Reply {
    let Some(Held::Login(pending)) = conn.passkey.take() else {
        return Err(invalid());
    };
    let session = state
        .clef
        .finish_passkey_login(
            relying_party(state)?,
            pending,
            &assertion(proof),
            peer_tag,
            now_ms,
        )
        .map_err(text)?;
    conn.set_login(session.token.claims.clone(), now_ms);
    Ok(EchoResponse::AuthenticatedSession(session))
}

pub(super) fn begin_registration<'a>(
    state: &'a EchoSharedState,
    conn: &mut ConnSession<'a>,
    now_ms: u64,
) -> Reply {
    conn.passkey = None;
    let rp = relying_party(state)?;
    let owner = fresh_owner(state, conn, now_ms)?;
    let (mut pending, revision) = state
        .clef
        .begin_passkey_registration(rp, owner, now_ms)
        .map_err(text)?;
    let nonce = pending.bind(&context(Step::Create, &desk::pins(state), Some(owner)));
    conn.passkey = Some(Held::Create(pending, revision));
    Ok(EchoResponse::PasskeyChallenge(nonce))
}

pub(super) fn stage<'a>(
    state: &'a EchoSharedState,
    conn: &mut ConnSession<'a>,
    request: PasskeyRegistration,
    now_ms: u64,
) -> Reply {
    let Some(Held::Create(pending, revision)) = conn.passkey.take() else {
        return Err(invalid());
    };
    let owner = fresh_owner(state, conn, now_ms)?;
    let candidate = state
        .clef
        .stage_passkey(pending, request, revision, now_ms)
        .map_err(text)?;
    // The connection may have switched accounts since it began.
    if candidate.owner() != owner {
        return Err(invalid());
    }
    let mut pending = relying_party(state)?
        .authenticate(Some(owner), now_ms)
        .map_err(text)?;
    let nonce = pending.bind(&context(Step::Activate, &desk::pins(state), Some(owner)));
    conn.passkey = Some(Held::Activate(pending, candidate));
    Ok(EchoResponse::PasskeyChallenge(nonce))
}

pub(super) fn activate(
    state: &EchoSharedState,
    conn: &mut ConnSession<'_>,
    proof: &PasskeyProof,
    now_ms: u64,
) -> Reply {
    let Some(Held::Activate(pending, candidate)) = conn.passkey.take() else {
        return Err(invalid());
    };
    if candidate.owner() != fresh_owner(state, conn, now_ms)? {
        return Err(invalid());
    }
    state
        .clef
        .activate_passkey(candidate, pending, &assertion(proof), now_ms)
        .map_err(text)?;
    Ok(EchoResponse::OkEmpty)
}

pub(super) fn list(state: &EchoSharedState, conn: &ConnSession<'_>) -> Reply {
    let owner = owner(state, conn)?.user_id;
    let records = state.clef.list_passkeys(owner).map_err(text)?;
    let summary = |record: PasskeyCredentialRecord| PasskeySummary {
        credential_id: record.credential_id,
        sealed_label: record.sealed_label,
    };
    Ok(EchoResponse::Passkeys(
        records.into_iter().map(summary).collect(),
    ))
}

/// The caller holds the server's gate exclusively, so no request outlives the session it checked.
pub(super) fn remove(
    state: &EchoSharedState,
    conn: &ConnSession<'_>,
    credential_id: &[u8],
    now_ms: u64,
) -> Reply {
    let owner = fresh_owner(state, conn, now_ms)?;
    if state.passkey_removals.exhausted(owner.as_bytes(), now_ms) {
        return Err(text(ClefError::RateLimited));
    }
    if !state
        .clef
        .remove_passkey(owner, credential_id)
        .map_err(text)?
    {
        return Err(text(ClefError::NotFound));
    }
    state.passkey_removals.count(owner.as_bytes(), now_ms);
    Ok(EchoResponse::OkEmpty)
}
