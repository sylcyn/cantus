//! Disposable P-256 key generated with Node crypto. Each row after the
//! fmt=none attestation is independently signed over authData || SHA256(JSON).
//! Columns: case, repeated challenge byte, JSON, authData, DER signature.
//! No private key or physical device material is needed.
#![allow(clippy::unwrap_used)]
use super::*;

const FIXTURES: &str = include_str!("synthetic.txt");
const OWNER: UserId = UserId::from_bytes([2; 16]);
const ID: &[u8] = &[1; 16];
const START: u64 = 100;

fn rp() -> RelyingParty {
    RelyingParty::new("example.test").unwrap()
}

fn attestation() -> Vec<u8> {
    B64.decode(FIXTURES.split_whitespace().nth(1).unwrap())
        .unwrap()
}

fn creation(nonce: &[u8]) -> String {
    format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"https://example.test"}}"#,
        B64.encode(nonce)
    )
}

fn enrolled(rp: &RelyingParty) -> Credential {
    let pending = rp.register(OWNER, START).unwrap();
    let json = creation(pending.challenge());
    pending
        .finish(ID, json.as_bytes(), &attestation(), START)
        .unwrap()
}

struct Sample {
    nonce: [u8; 32],
    json: Vec<u8>,
    auth: Vec<u8>,
    sig: Vec<u8>,
}

impl Sample {
    fn read(name: &str) -> Self {
        let row = FIXTURES
            .lines()
            .find(|l| l.split_whitespace().next() == Some(name))
            .unwrap();
        let mut fields = row.split_whitespace().skip(1);
        let nonce = [fields.next().unwrap().parse().unwrap(); 32];
        let mut decode = || B64.decode(fields.next().unwrap()).unwrap();
        Self {
            nonce,
            json: decode(),
            auth: decode(),
            sig: decode(),
        }
    }

    fn assertion(&self) -> Assertion<'_> {
        Assertion {
            id: ID,
            user_handle: &[2; 16],
            client_data_json: &self.json,
            authenticator_data: &self.auth,
            signature: &self.sig,
        }
    }

    fn pending<'a>(&self, rp: &'a RelyingParty) -> Authentication<'a> {
        let mut ceremony = rp.authenticate(None, START).unwrap();
        // Only the test module can substitute a recorded challenge.
        ceremony.pending.nonce = self.nonce;
        ceremony
    }

    fn verify(&self, rp: &RelyingParty, key: &mut Credential) -> Result<UserId, ClefError> {
        self.pending(rp).finish(key, &self.assertion(), START)
    }
}

#[test]
fn registration_binds_origin_type_challenge_id_and_expiry() {
    let rp = rp();
    let att = attestation();
    let register = |id: &[u8], data: &[u8], from: &str, to: &str, now| {
        let pending = rp.register(OWNER, START).unwrap();
        let json = creation(pending.challenge()).replace(from, to);
        pending.finish(id, json.as_bytes(), data, now)
    };
    assert!(register(ID, &att, "", "", START + CREATE_TTL_MS - 1).is_ok());
    assert!(register(ID, &att, "", "", START + CREATE_TTL_MS).is_err());
    assert!(register(ID, &att, "create", "get", START).is_err());
    assert!(register(ID, &att, "example.test", "other.test", START).is_err());
    assert!(register(ID, &att, "challenge", "different", START).is_err());
    assert!(register(&[4; 16], &att, "", "", START).is_err());
    assert!(register(ID, &att[..att.len() - 1], "", "", START).is_err());
    assert!(register(ID, &vec![0; MAX_ATTESTATION + 1], "", "", START).is_err());
    let mut wrong_alg = att.clone();
    let alg = wrong_alg.len() - 77 + 4;
    wrong_alg[alg] = 0x27; // EdDSA on an EC2 key
    assert!(register(ID, &wrong_alg, "", "", START).is_err());
    let mut absent = att.clone();
    let flags = absent.len() - 148 + 32;
    absent[flags] &= !1;
    assert!(register(ID, &absent, "", "", START).is_err());
    let mut unverified = att;

    unverified[flags] &= !4;
    assert!(register(ID, &unverified, "", "", START).is_err());
}

#[test]
fn creation_response_cannot_be_reused_with_a_fresh_challenge() {
    let rp = rp();
    let first = rp.register(OWNER, START).unwrap();
    let json = creation(first.challenge());
    let att = attestation();
    assert!(first.finish(ID, json.as_bytes(), &att, START).is_ok());
    let next = rp.register(OWNER, START).unwrap();
    assert!(next.finish(ID, json.as_bytes(), &att, START).is_err());
}

#[test]
fn synced_zero_counters_and_strict_positive_progression() {
    let rp = rp();
    let mut key = enrolled(&rp);
    for name in ["zero", "again", "advance"] {
        assert_eq!(Sample::read(name).verify(&rp, &mut key).unwrap(), OWNER);
    }
    assert_eq!(key.counter(), 4);
    for name in ["equal", "lower", "reset"] {
        assert!(Sample::read(name).verify(&rp, &mut key).is_err(), "{name}");
        assert_eq!(key.counter(), 4);
    }
    assert!(Sample::read("higher").verify(&rp, &mut key).is_ok());
    assert_eq!(key.counter(), 5);
}

#[test]
fn signed_invalid_inputs_do_not_advance_the_counter() {
    let rp = rp();
    let mut key = enrolled(&rp);
    for name in [
        "presence",
        "verification",
        "backup",
        "invalidBackup",
        "attested",
        "origin",
        "cross",
        "type",
        "rp",
        "missingExtension",
        "trailing",
    ] {
        assert!(Sample::read(name).verify(&rp, &mut key).is_err(), "{name}");
        assert_eq!(key.counter(), 0);
    }
}

#[test]
fn stale_or_replayed_assertions_never_produce_an_owner() {
    let rp = rp();
    let mut key = enrolled(&rp);
    let sample = Sample::read("zero");
    let assertion = sample.assertion();
    for now in [START - 1, START + TTL_MS, u64::MAX] {
        assert!(
            sample
                .pending(&rp)
                .finish(&mut key, &assertion, now)
                .is_err()
        );
    }
    assert!(
        sample
            .pending(&rp)
            .finish(&mut key, &assertion, START + TTL_MS - 1)
            .is_ok()
    );
    // The previous pending value moved into finish. A new one must refuse
    // identical signed bytes, even though the counter remains zero.
    assert!(
        rp.authenticate(None, START)
            .unwrap()
            .finish(&mut key, &assertion, START)
            .is_err()
    );
}

#[test]
fn owner_lookup_signature_and_extension_bytes_are_bound() {
    let rp = rp();
    let mut key = enrolled(&rp);
    let sample = Sample::read("advance");
    let mut pending = sample.pending(&rp);
    pending.owner = Some(UserId::from_bytes([9; 16]));
    assert!(
        pending
            .finish(&mut key, &sample.assertion(), START)
            .is_err()
    );
    let mut altered = sample.auth.clone();
    *altered.last_mut().unwrap() ^= 1;
    let mut sig = sample.sig.clone();
    *sig.last_mut().unwrap() ^= 1;
    for invalid in [
        Assertion {
            id: &[9; 16],
            ..sample.assertion()
        },
        Assertion {
            user_handle: &[9; 16],
            ..sample.assertion()
        },
        Assertion {
            user_handle: &[],
            ..sample.assertion()
        },
        Assertion {
            signature: &sig,
            ..sample.assertion()
        },
        Assertion {
            authenticator_data: &altered,
            ..sample.assertion()
        },
        Assertion {
            authenticator_data: &[0; MAX_AUTH_DATA + 1],
            ..sample.assertion()
        },
        Assertion {
            client_data_json: &[0; MAX_CLIENT_DATA + 1],
            ..sample.assertion()
        },
    ] {
        assert!(
            sample
                .pending(&rp)
                .finish(&mut key, &invalid, START)
                .is_err()
        );
        assert_eq!(key.counter(), 0);
    }
    let mut pending = sample.pending(&rp);
    pending.owner = Some(OWNER);
    assert_eq!(
        pending
            .finish(&mut key, &sample.assertion(), START)
            .unwrap(),
        OWNER
    );
}

#[test]
fn configuration_requires_an_exact_dns_host() {
    for host in [
        "",
        "https://example.test",
        "127.0.0.1",
        "example.test/",
        "Example.test",
        ".test",
        "a..test",
        "example.test:443",
        "-a.test",
    ] {
        assert!(RelyingParty::new(host).is_err(), "{host}");
    }
}
