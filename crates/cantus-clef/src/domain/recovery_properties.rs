//! Account recovery commits checked on both stores against an independent expectation.
use std::sync::{Arc, Mutex, PoisonError};

use cantus_fermata::{
    Argon2Params, HybridKeyPair, OpaqueRegistrationRecord, SigningKeyPair, VerifyingKey,
};
use cantus_tonic::{OctaveId, OpusId, UserId};
use proptest::prelude::*;

use super::auth::{
    LoginChallenge, PasskeyCredentialRecord, PasswordCredentialRecord, StoredOpaqueChallenge,
    TotpCredentialRecord,
};
use super::entities::{OctaveRecord, OpusRecord, UserRecord};
use super::recovery::{
    MAX_RECEIPTS_PER_USER, RECEIPT_RETENTION_MS, RecoveryAccount, RecoveryPurpose, RecoveryReceipt,
    RecoveryRecord, RecoveryTransition, SecurityEvent,
};
use super::recovery_policy::{Account, Attempt, Refusal, advance};
use crate::adapters::memory::MemoryClefStore;
use crate::adapters::sqlite::SqliteClefStore;
use crate::error::ClefError;
use crate::ports::store::ClefStore;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const USER: UserId = UserId::from_bytes([7; 16]);
const T0: u64 = 1_000_000;
const TTL: u64 = 300_000;

const fn key(tag: u8) -> VerifyingKey {
    VerifyingKey::from_bytes([tag; 32])
}

fn credential(version: u64) -> PasswordCredentialRecord {
    PasswordCredentialRecord {
        user_id: USER,
        argon2_params: Argon2Params::INTERACTIVE,
        opaque_record: OpaqueRegistrationRecord {
            client_public_key: [1; 32],
            masking_key: [2; 32],
            envelope_nonce: [3; 32],
            envelope_auth_tag: [4; 32],
        },
        encrypted_umk: version.to_be_bytes().to_vec(),
        credential_version: version,
    }
}

fn record(tag: u8, generation: u64) -> RecoveryRecord {
    RecoveryRecord {
        user_id: USER,
        locator: [tag; 32],
        generation,
        verifying_key: key(tag),
        envelope: vec![tag; 8],
        operation_id: [tag; 16],
    }
}

fn new_user() -> Result<UserRecord> {
    Ok(UserRecord {
        user_id: USER,
        opus_id: OpusId::DEFAULT,
        octave_id: OctaveId::DEFAULT,
        username_lookup_hash: [9; 32],
        encryption_public_key: HybridKeyPair::generate()?.public_key().clone(),
        signing_verifying_key: SigningKeyPair::generate()?.verifying_key(),
        encrypted_profile: vec![5],
        recovery_wrapped_umk: Vec::new(),
        disabled: false,
        min_token_issued_at_ms: 0,
        revision: 0,
        session_generation: 0,
        created_at_ms: T0,
    })
}

fn enrol(store: &dyn ClefStore, user: &UserRecord) -> Result<()> {
    store.create_registration(
        Some(&OpusRecord {
            opus_id: OpusId::DEFAULT,
            authority_verifying_key: key(1),
            encrypted_metadata: Vec::new(),
            created_at_ms: T0,
        }),
        Some(&OctaveRecord {
            octave_id: OctaveId::DEFAULT,
            opus_id: OpusId::DEFAULT,
            escrow_public_key: None,
            encrypted_metadata: Vec::new(),
            created_at_ms: T0,
        }),
        user,
        &credential(1),
        Some((
            &record(1, 1),
            &RecoveryReceipt {
                operation_id: [1; 16],
                purpose: RecoveryPurpose::Enrol,
                user_id: USER,
                fingerprint: [1; 32],
                verifying_key: key(1),
                generation: 1,
                committed_at_ms: T0,
            },
        )),
    )?;
    Ok(())
}

fn passkey() -> PasskeyCredentialRecord {
    PasskeyCredentialRecord {
        credential_id: vec![8; 16],
        user_id: USER,
        rp_id: "example.test".to_owned(),
        public_key: key(8),
        sign_count: 0,
        prf_wrapped_umk: None,
        created_at_ms: T0,
    }
}

fn totp(enabled: bool) -> TotpCredentialRecord {
    TotpCredentialRecord {
        user_id: USER,
        encrypted_secret: vec![6],
        last_used_step: None,
        enabled,
    }
}

fn revision(store: &dyn ClefStore) -> Result<u64> {
    Ok(store.get_user(USER)?.ok_or("no user")?.revision)
}

/// The change a verified client would stage from `seen`.
fn transition(seen: &RecoveryAccount, tag: u8, opened_ms: u64) -> RecoveryTransition {
    RecoveryTransition {
        revision: seen.user.revision,
        generation: seen.recovery.generation,
        opened_ms,
        deadline_ms: opened_ms + TTL,
        credential: credential(seen.credential_version + 1),
        recovery: record(tag, seen.recovery.generation + 1),
        fingerprint: [tag; 32],
    }
}

/// Everything recovery may touch, for before and after comparison.
#[derive(Debug, PartialEq)]
struct Snapshot {
    user: Option<UserRecord>,
    password: Option<PasswordCredentialRecord>,
    totp: Option<TotpCredentialRecord>,
    codes: usize,
    passkey: Option<PasskeyCredentialRecord>,
    recovery: Vec<Option<RecoveryAccount>>,
    receipts: Vec<Option<RecoveryReceipt>>,
    events: Vec<SecurityEvent>,
}

fn snapshot(store: &dyn ClefStore, tags: u8) -> Result<Snapshot> {
    let mut recovery = Vec::new();
    let mut receipts = Vec::new();
    for tag in 1..=tags {
        recovery.push(store.find_recovery_account(&[tag; 32])?);
        receipts.push(store.get_recovery_receipt(&[tag; 16])?);
    }
    Ok(Snapshot {
        user: store.get_user(USER)?,
        password: store.get_password_credential(USER)?,
        totp: store.get_totp_credential(USER)?,
        codes: store.count_totp_recovery_codes(USER)?,
        passkey: store.get_passkey(&passkey().credential_id)?,
        recovery,
        receipts,
        events: store.list_security_events(USER)?,
    })
}

fn seen(store: &dyn ClefStore, tag: u8) -> Result<RecoveryAccount> {
    Ok(store
        .find_recovery_account(&[tag; 32])?
        .ok_or("no recovery account")?)
}

/// Runs `check` on a fresh enrolled account in each store.
fn both(check: impl Fn(&dyn ClefStore) -> Result<()>) -> Result<()> {
    let stores: [Box<dyn ClefStore>; 2] = [
        Box::new(MemoryClefStore::new()),
        Box::new(SqliteClefStore::open_in_memory()?),
    ];
    for store in stores {
        enrol(store.as_ref(), &new_user()?)?;
        check(store.as_ref())?;
    }
    Ok(())
}

#[test]
fn recovery_replaces_every_sign_in_method_once() -> Result<()> {
    both(|store| {
        let before = store.get_user(USER)?.ok_or("no user")?;
        store.save_passkey(&passkey(), revision(store)?)?;
        store.enroll_totp_credential(&totp(false), revision(store)?)?;
        store.replace_totp_recovery_codes(USER, &[[1; 32]], revision(store)?)?;
        store.save_challenge(
            &LoginChallenge {
                challenge_id: [3; 16],
                user_id: USER,
                opus_id: OpusId::DEFAULT,
                octave_id: OctaveId::DEFAULT,
                pw_salt: [0; 16],
                argon2_params: Argon2Params::INTERACTIVE,
                server_nonce: [0; 32],
                session_generation: 0,
                expires_at_ms: T0 + TTL,
            },
            None,
            T0,
        )?;
        store.save_opaque_challenge(
            &StoredOpaqueChallenge {
                challenge_id: [4; 16],
                user_id: USER,
                opus_id: OpusId::DEFAULT,
                octave_id: OctaveId::DEFAULT,
                sealed_state: vec![1],
                session_generation: 0,
                expires_at_ms: T0 + TTL,
            },
            None,
            T0,
        )?;
        let current = seen(store, 1)?;
        assert!(!current.second_factor);
        let change = transition(&current, 2, T0);
        let receipt = store.commit_recovery(&change, T0 + 1)?;
        assert_eq!(
            (receipt.purpose, receipt.generation, receipt.committed_at_ms),
            (RecoveryPurpose::Recover, 2, T0 + 1)
        );
        assert_eq!(store.get_recovery_receipt(&[2; 16])?, Some(receipt));

        // Only the counters move on the account itself.
        let after = store.get_user(USER)?.ok_or("no user")?;
        assert_eq!(after.revision, current.user.revision + 1);
        assert_eq!(after.session_generation, before.session_generation + 1);
        assert_eq!(
            UserRecord {
                revision: before.revision,
                session_generation: before.session_generation,
                ..after
            },
            before
        );
        assert_eq!(store.get_password_credential(USER)?, Some(credential(2)));
        assert_eq!(store.get_passkey(&passkey().credential_id)?, None);
        assert_eq!(store.get_totp_credential(USER)?, None);
        assert_eq!(store.count_totp_recovery_codes(USER)?, 0);
        assert_eq!(store.take_challenge(&[3; 16])?, None);
        assert_eq!(store.take_opaque_challenge(&[4; 16])?, None);
        assert_eq!(store.find_recovery_account(&[1; 32])?, None);
        assert_eq!(store.list_security_events(USER)?.len(), 2);

        // A replay, and a write based on the old revision, change nothing.
        let settled = snapshot(store, 3)?;
        assert_eq!(
            store.commit_recovery(&change, T0 + 2),
            Err(ClefError::StaleRevision)
        );
        assert_eq!(
            store.save_passkey(&passkey(), current.user.revision),
            Err(ClefError::StaleRevision)
        );
        assert_eq!(store.update_user(&before), Err(ClefError::StaleRevision));
        assert_eq!(snapshot(store, 3)?, settled);
        Ok(())
    })
}

#[test]
fn deadline_and_forged_transitions_are_refused() -> Result<()> {
    both(|store| {
        let current = seen(store, 1)?;
        let good = transition(&current, 2, T0);
        let before = snapshot(store, 2)?;
        for now in [T0 - 1, T0 + TTL, T0 + TTL + 1] {
            assert_eq!(
                store.commit_recovery(&good, now),
                Err(ClefError::Unauthorized)
            );
        }
        let edits: [fn(&mut RecoveryTransition); 8] = [
            |t| t.credential.credential_version += 1,
            |t| t.credential.credential_version -= 1,
            |t| t.recovery.generation += 1,
            |t| t.recovery.locator = [1; 32],
            |t| t.recovery.verifying_key = key(1),
            |t| t.credential.user_id = UserId::from_bytes([8; 16]),
            |t| t.recovery.user_id = UserId::from_bytes([8; 16]),
            |t| t.recovery.operation_id = [1; 16],
        ];
        for edit in edits {
            let mut bad = good.clone();
            edit(&mut bad);
            assert!(store.commit_recovery(&bad, T0).is_err());
        }
        assert_eq!(snapshot(store, 2)?, before);
        store.commit_recovery(&good, T0 + TTL - 1)?;
        Ok(())
    })
}

#[test]
fn old_receipts_go_but_the_active_one_stays() -> Result<()> {
    both(|store| {
        let most = u8::try_from(MAX_RECEIPTS_PER_USER)?;
        for tag in 2..=most + 3 {
            let change = transition(&seen(store, tag - 1)?, tag, T0 + u64::from(tag));
            store.commit_recovery(&change, T0 + u64::from(tag))?;
        }
        let kept = |store: &dyn ClefStore| -> Result<Vec<u8>> {
            let mut kept = Vec::new();
            for tag in 1..=most + 4 {
                if store.get_recovery_receipt(&[tag; 16])?.is_some() {
                    kept.push(tag);
                }
            }
            Ok(kept)
        };
        assert_eq!(kept(store)?, (4..=most + 3).collect::<Vec<_>>());
        let late = T0 + 1_000 + RECEIPT_RETENTION_MS;
        store.commit_recovery(&transition(&seen(store, most + 3)?, most + 4, late), late)?;
        assert_eq!(kept(store)?, [most + 4]);
        Ok(())
    })
}

#[test]
fn a_full_set_of_passkeys_stops_changing_the_account() -> Result<()> {
    both(|store| {
        let numbered = |n: usize| -> Result<PasskeyCredentialRecord> {
            Ok(PasskeyCredentialRecord {
                credential_id: vec![u8::try_from(n)?; 16],
                ..passkey()
            })
        };
        for n in 0..crate::MAX_PASSKEYS_PER_USER {
            store.save_passkey(&numbered(n)?, revision(store)?)?;
        }
        let change = transition(&seen(store, 1)?, 2, T0);
        assert_eq!(
            store.save_passkey(&numbered(200)?, revision(store)?),
            Err(ClefError::TooManyPasskeys)
        );
        store.commit_recovery(&change, T0)?;
        store.save_passkey(&numbered(200)?, revision(store)?)?;
        Ok(())
    })
}

#[test]
fn account_writes_wait_for_another_process() -> Result<()> {
    let path = std::env::temp_dir().join(format!(
        "cantus-clef-{}.sqlite",
        UserId::from_bytes(cantus_fermata::random_array()?)
    ));
    let store = SqliteClefStore::open_file(&path)?;
    enrol(&store, &new_user()?)?;
    let mut other = rusqlite::Connection::open(&path)?;
    other.execute_batch("CREATE TABLE other (n INTEGER)")?;
    // `write` starts while another connection is halfway through its own change.
    let mut during = |write: &dyn Fn() -> Result<()>| -> Result<()> {
        other.execute_batch("BEGIN IMMEDIATE; INSERT INTO other VALUES (1)")?;
        let other = &mut other;
        std::thread::scope(|scope| {
            let release = scope.spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                other.execute_batch("COMMIT")
            });
            let written = write();
            release.join().map_err(|_| "panicked")??;
            written
        })
    };
    let user = store.get_user(USER)?.ok_or("no user")?;
    during(&|| Ok(store.update_user(&user)?))?;
    let change = transition(&seen(&store, 1)?, 2, T0);
    during(&|| Ok(store.commit_recovery(&change, T0).map(|_| ())?))?;
    drop((store, other));
    std::fs::remove_file(&path)?;
    Ok(())
}

#[test]
fn a_failed_write_rolls_back_the_whole_recovery() -> Result<()> {
    let shared = Arc::new(Mutex::new(rusqlite::Connection::open_in_memory()?));
    let store = SqliteClefStore::from_shared(Arc::clone(&shared))?;
    enrol(&store, &new_user()?)?;
    store.save_passkey(&passkey(), revision(&store)?)?;
    let sql = |text: &str| {
        shared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .execute_batch(text)
    };
    let change = transition(&seen(&store, 1)?, 2, T0);
    let before = snapshot(&store, 2)?;
    for point in [
        "UPDATE ON clef_users",
        "UPDATE ON clef_password_credentials",
        "DELETE ON clef_passkey_credentials",
        "UPDATE ON clef_recovery",
        "INSERT ON clef_recovery_receipts",
        "INSERT ON clef_security_events",
    ] {
        sql(&format!(
            "CREATE TRIGGER fault BEFORE {point} BEGIN SELECT RAISE(ABORT, 'fault'); END"
        ))?;
        assert!(store.commit_recovery(&change, T0).is_err(), "{point}");
        sql("DROP TRIGGER fault")?;
        assert_eq!(snapshot(&store, 2)?, before, "{point}");
    }
    store.commit_recovery(&change, T0)?;
    Ok(())
}

#[test]
fn counters_stop_instead_of_wrapping() {
    let top = i64::MAX.unsigned_abs();
    assert_eq!(advance(top - 1), Some(top));
    assert_eq!(advance(top), None);
    assert_eq!(advance(u64::MAX), None);
    let full = Account {
        revision: 1,
        session_generation: top,
        recovery_generation: 1,
        credential_version: 1,
        disabled: false,
        second_factor: false,
    };
    let attempt = Attempt {
        revision: 1,
        recovery_generation: 1,
        opened_ms: 0,
        deadline_ms: 1,
    };
    assert_eq!(full.recover(attempt, 0), Err(Refusal::Exhausted));
}

#[derive(Debug, Clone, Copy)]
enum Step {
    /// Prove the current key and prepare a change from what is stored now.
    Prove,
    /// Commit the `n`th prepared change this long after it was opened.
    Commit(usize, u64),
    SetDisabled(bool),
    AddPasskey,
    RemovePasskey,
    Totp(bool),
    RemoveTotp,
}

fn step() -> impl Strategy<Value = Step> {
    let age = prop_oneof![
        4 => 0..TTL,
        1 => Just(TTL - 1),
        1 => Just(TTL),
        1 => TTL..TTL * 2,
    ];
    prop_oneof![
        4 => Just(Step::Prove),
        5 => (0usize..4, age).prop_map(|(n, age)| Step::Commit(n, age)),
        1 => any::<bool>().prop_map(Step::SetDisabled),
        1 => Just(Step::AddPasskey),
        1 => Just(Step::RemovePasskey),
        1 => any::<bool>().prop_map(Step::Totp),
        1 => Just(Step::RemoveTotp),
    ]
}

/// What the test itself believes, tracked without the production rule.
#[derive(Default)]
struct Expected {
    /// Raised by every accepted write.
    writes: u64,
    recoveries: u64,
    disabled: bool,
    totp_enabled: bool,
    /// Each prepared change with the write count it was based on.
    prepared: Vec<(RecoveryTransition, u64)>,
    active_tag: u8,
}

fn run(store: &dyn ClefStore, user: &UserRecord, steps: &[Step]) -> Result<Vec<Snapshot>> {
    enrol(store, user)?;
    let mut model = Expected {
        active_tag: 1,
        ..Expected::default()
    };
    let mut tag = 1;
    let mut trace = Vec::new();
    for step in steps {
        let rev = revision(store)?;
        let before = snapshot(store, tag)?;
        let accepted = match *step {
            Step::Prove => {
                tag += 1;
                let change = transition(&seen(store, model.active_tag)?, tag, T0);
                model.prepared.push((change, model.writes));
                false
            }
            Step::Commit(n, age) => {
                let Some((change, based_on)) = model.prepared.get(n) else {
                    continue;
                };
                let allowed = *based_on == model.writes
                    && !model.disabled
                    && !model.totp_enabled
                    && age < TTL;
                let result = store.commit_recovery(change, T0 + age);
                assert_eq!(result.is_ok(), allowed, "{step:?}");
                if allowed {
                    model.active_tag = change.recovery.locator[0];
                    model.recoveries += 1;
                }
                allowed
            }
            Step::SetDisabled(disabled) => {
                let mut user = store.get_user(USER)?.ok_or("no user")?;
                user.disabled = disabled;
                store.update_user(&user)?;
                model.disabled = disabled;
                true
            }
            Step::AddPasskey => {
                // A credential ID can be registered once.
                let result = store.save_passkey(&passkey(), rev);
                assert_eq!(result.is_ok(), before.passkey.is_none());
                result.is_ok()
            }
            Step::RemovePasskey => store.delete_passkey(USER, &passkey().credential_id, rev)?,
            Step::Totp(enabled) => {
                store.save_totp_credential(&totp(enabled), rev)?;
                model.totp_enabled = enabled;
                true
            }
            Step::RemoveTotp => {
                let removed = store.delete_totp_credential(USER, rev)?;
                model.totp_enabled = false;
                removed
            }
        };
        let after = snapshot(store, tag)?;
        if accepted {
            model.writes += 1;
        } else if !matches!(step, Step::Prove) {
            assert_eq!(after, before, "{step:?}");
        }
        let user = after.user.as_ref().ok_or("no user")?;
        assert_eq!(user.revision > rev, accepted, "{step:?}");
        assert_eq!(user.session_generation, model.recoveries);
        assert_eq!(after.recovery.iter().flatten().count(), 1);
        trace.push(after);
    }
    Ok(trace)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]
    #[test]
    fn stores_agree_with_the_expected_rule(steps in proptest::collection::vec(step(), 1..=24)) {
        let failed = |e: Box<dyn std::error::Error>| TestCaseError::fail(e.to_string());
        let user = new_user().map_err(failed)?;
        let memory = run(&MemoryClefStore::new(), &user, &steps).map_err(failed)?;
        let sqlite = SqliteClefStore::open_in_memory()
            .map_err(Into::into)
            .and_then(|store| run(&store, &user, &steps))
            .map_err(failed)?;
        prop_assert_eq!(memory, sqlite);
    }
}
