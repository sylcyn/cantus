//! Client side of passkey sign-in and enrolment.
//!
//! Methods that begin a step return the challenge to sign. It is derived from the relay key pinned
//! on this connection, so what the authenticator signs is useless to any other relay.

use cantus_clef::webauthn::bound_challenge;
use cantus_clef::{AuthenticatedSession, PasskeyRegistration};
use cantus_tonic::UserId;

use crate::client::EchoClient;
use crate::error::EchoError;
use crate::protocol::{EchoRequest, EchoResponse, PasskeyProof, PasskeySummary};
use crate::recovery::Pins;

const CONTEXT_LABEL: &[u8] = b"cantus.echo.passkey.v1";

#[derive(Clone, Copy)]
pub(crate) enum Step {
    Login = 1,
    Create = 2,
    Activate = 3,
}

/// What a passkey challenge is bound to. The step decides whether a user follows.
pub(crate) fn context(step: Step, pins: &Pins, user: Option<UserId>) -> Vec<u8> {
    let mut out = CONTEXT_LABEL.to_vec();
    out.push(step as u8);
    out.extend(pins.node.as_bytes());
    out.extend(pins.authority.as_bytes());
    if let Some(user) = user {
        out.extend(user.as_bytes());
    }
    out
}

fn unexpected() -> EchoError {
    EchoError::Protocol("unexpected passkey response".to_owned())
}

impl EchoClient {
    fn passkey_step(
        &self,
        request: &EchoRequest,
        step: Step,
        user: Option<UserId>,
    ) -> Result<[u8; 32], EchoError> {
        let pins = self.pins()?;
        match self.call(request)? {
            EchoResponse::PasskeyChallenge(nonce) => {
                Ok(bound_challenge(&nonce, &context(step, &pins, user)))
            }
            _ => Err(unexpected()),
        }
    }

    fn passkey_change(&self, request: &EchoRequest) -> Result<(), EchoError> {
        match self.call(request)? {
            EchoResponse::OkEmpty => Ok(()),
            _ => Err(unexpected()),
        }
    }

    /// Begin a sign-in with whichever passkey the user picks. Returns the challenge to sign.
    pub fn begin_passkey_login(&self) -> Result<[u8; 32], EchoError> {
        self.passkey_step(&EchoRequest::BeginPasskeyLogin, Step::Login, None)
    }

    /// Finish the sign-in. The session carries the master key sealed under the passkey's PRF
    /// output. The caller must still check the token's signature and account.
    pub fn finish_passkey_login(
        &self,
        proof: PasskeyProof,
    ) -> Result<AuthenticatedSession, EchoError> {
        match self.call(&EchoRequest::FinishPasskeyLogin(Box::new(proof)))? {
            EchoResponse::AuthenticatedSession(session) => Ok(session),
            _ => Err(unexpected()),
        }
    }

    /// The account's passkeys, oldest first.
    pub fn list_passkeys(&self) -> Result<Vec<PasskeySummary>, EchoError> {
        match self.call(&EchoRequest::ListPasskeys)? {
            EchoResponse::Passkeys(passkeys) => Ok(passkeys),
            _ => Err(unexpected()),
        }
    }

    /// Begin creating a passkey for `user`, who must have logged in on this connection within the
    /// last five minutes. Returns the creation challenge.
    pub fn begin_passkey_registration(&self, user: UserId) -> Result<[u8; 32], EchoError> {
        self.passkey_step(
            &EchoRequest::BeginPasskeyRegistration,
            Step::Create,
            Some(user),
        )
    }

    /// Submit the created credential. Returns the challenge it must sign to become active.
    pub fn stage_passkey(
        &self,
        user: UserId,
        request: PasskeyRegistration,
    ) -> Result<[u8; 32], EchoError> {
        self.passkey_step(
            &EchoRequest::StagePasskey(Box::new(request)),
            Step::Activate,
            Some(user),
        )
    }

    /// Store the staged credential. If the reply is lost, list the passkeys to see whether it was.
    pub fn activate_passkey(&self, proof: PasskeyProof) -> Result<(), EchoError> {
        self.passkey_change(&EchoRequest::ActivatePasskey(Box::new(proof)))
    }

    /// Remove a passkey. This ends every online session of the account, including this one.
    /// Offline access already granted to a device lasts until it expires.
    pub fn remove_passkey(&self, credential_id: &[u8]) -> Result<(), EchoError> {
        self.passkey_change(&EchoRequest::RemovePasskey {
            credential_id: credential_id.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cantus_fermata::VerifyingKey;

    #[test]
    fn every_part_of_the_context_counts() {
        let pins = |node: u8, authority: u8| Pins {
            node: VerifyingKey::from_bytes([node; 32]),
            authority: VerifyingKey::from_bytes([authority; 32]),
        };
        let user = |tag: u8| Some(UserId::from_bytes([tag; 16]));
        let all = [
            context(Step::Login, &pins(1, 2), None),
            context(Step::Login, &pins(3, 2), None),
            context(Step::Login, &pins(1, 3), None),
            context(Step::Create, &pins(1, 2), user(1)),
            context(Step::Create, &pins(1, 2), user(2)),
            context(Step::Activate, &pins(1, 2), user(1)),
        ];
        let distinct: std::collections::BTreeSet<_> = all.iter().collect();
        assert_eq!(distinct.len(), all.len());
    }
}
