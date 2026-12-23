//! Deterministic in-memory [`ClefStore`] adapter for unit tests and ephemeral workspaces.

use std::collections::BTreeMap;
use std::sync::RwLock;

use cantus_fermata::Argon2Params;
use cantus_tonic::{GroupId, OctaveId, OpusId, UserId};

use crate::domain::auth::{
    LoginChallenge, MAX_PASSKEYS_PER_USER, PasskeyCredentialRecord, PasswordCredentialRecord,
    StoredOpaqueChallenge, TotpCredentialRecord,
};
use crate::domain::entities::{GroupRecord, OctaveRecord, OpusRecord, UserRecord};
use crate::domain::recovery::{
    MAX_RECEIPTS_PER_USER, RECEIPT_RETENTION_MS, RecoveryAccount, RecoveryReceipt, RecoveryRecord,
    RecoveryTransition, SecurityEvent,
};
use crate::domain::recovery_policy::advance;
use crate::domain::roster::SignedRosterEvent;
use crate::error::ClefError;
use crate::ports::store::{
    ClefStore, MAX_CHALLENGES_PER_CLIENT, MAX_CHALLENGES_PER_CLIENT_UNDER_PRESSURE,
    MAX_CHALLENGES_PER_USER_CLIENT, MAX_CHALLENGES_TOTAL,
};

/// Hashed client tag recorded with each login challenge (`None` when issued without one).
type ClientTagHash = Option<[u8; 32]>;

/// Applies the [`ClefStore::save_opaque_challenge`] bounds to one challenge table before an
/// insert: purges expired entries, evicts only `(user_id, client)`'s own oldest challenges at the
/// per-pair cap, refuses a client holding too many once the table is over half full, and at the
/// global cap evicts the oldest challenge of the client holding the most.
fn make_room<V>(
    table: &mut BTreeMap<[u8; 16], V>,
    describe: impl Fn(&V) -> (UserId, ClientTagHash, u64),
    user_id: UserId,
    client: ClientTagHash,
    now_ms: u64,
) -> Result<(), ClefError> {
    table.retain(|_, v| describe(v).2 > now_ms);
    let mut own: Vec<([u8; 16], u64)> = table
        .iter()
        .filter_map(|(id, v)| {
            let (uid, tag, expires_at_ms) = describe(v);
            (uid == user_id && tag == client).then_some((*id, expires_at_ms))
        })
        .collect();
    if own.len() >= MAX_CHALLENGES_PER_USER_CLIENT {
        own.sort_by_key(|(_, expires_at_ms)| *expires_at_ms);
        let excess = own.len() - MAX_CHALLENGES_PER_USER_CLIENT + 1;
        for (id, _) in own.iter().take(excess) {
            table.remove(id);
        }
    }
    if let Some(tag_hash) = client {
        let mut by_client: Vec<([u8; 16], u64)> = table
            .iter()
            .filter_map(|(id, v)| {
                let (_, tag, expires_at_ms) = describe(v);
                (tag == Some(tag_hash)).then_some((*id, expires_at_ms))
            })
            .collect();
        if by_client.len() >= MAX_CHALLENGES_PER_CLIENT {
            by_client.sort_by_key(|(_, expires_at_ms)| *expires_at_ms);
            let excess = by_client.len() - MAX_CHALLENGES_PER_CLIENT + 1;
            for (id, _) in by_client.iter().take(excess) {
                table.remove(id);
            }
        }
    }
    let mut per_tag: BTreeMap<ClientTagHash, usize> = BTreeMap::new();
    for v in table.values() {
        *per_tag.entry(describe(v).1).or_insert(0) += 1;
    }
    if table.len() > MAX_CHALLENGES_TOTAL / 2
        && per_tag.get(&client).copied().unwrap_or(0) > MAX_CHALLENGES_PER_CLIENT_UNDER_PRESSURE
    {
        return Err(ClefError::RateLimited);
    }
    if table.len() >= MAX_CHALLENGES_TOTAL {
        let heaviest = per_tag
            .iter()
            .max_by_key(|(_, count)| **count)
            .map(|(tag, _)| *tag);
        let oldest = table
            .iter()
            .filter_map(|(id, v)| {
                let (_, tag, expires_at_ms) = describe(v);
                (Some(tag) == heaviest).then_some((expires_at_ms, *id))
            })
            .min();
        match oldest {
            Some((_, id)) => {
                table.remove(&id);
            }
            None => return Err(ClefError::RateLimited),
        }
    }
    Ok(())
}

#[derive(Default)]
struct InnerState {
    opuses: BTreeMap<OpusId, OpusRecord>,
    octaves: BTreeMap<OctaveId, OctaveRecord>,
    users: BTreeMap<UserId, UserRecord>,
    username_index: BTreeMap<(OpusId, [u8; 32]), UserId>,
    passwords: BTreeMap<UserId, PasswordCredentialRecord>,
    totp: BTreeMap<UserId, TotpCredentialRecord>,
    totp_recovery_codes: BTreeMap<UserId, Vec<[u8; 32]>>,
    passkeys: BTreeMap<Vec<u8>, PasskeyCredentialRecord>,
    challenges: BTreeMap<[u8; 16], (LoginChallenge, ClientTagHash)>,
    opaque_challenges: BTreeMap<[u8; 16], (StoredOpaqueChallenge, ClientTagHash)>,
    recovery: BTreeMap<UserId, RecoveryRecord>,
    receipts: BTreeMap<[u8; 16], RecoveryReceipt>,
    security_events: BTreeMap<UserId, Vec<SecurityEvent>>,
    groups: BTreeMap<GroupId, GroupRecord>,
    group_members: BTreeMap<GroupId, Vec<UserId>>,
    roster_events: BTreeMap<GroupId, Vec<SignedRosterEvent>>,
}

impl InnerState {
    /// Advance an account's revision if `expected` is still current.
    fn advance_revision(&mut self, user_id: UserId, expected: u64) -> Result<(), ClefError> {
        let user = self.users.get_mut(&user_id).ok_or(ClefError::NotFound)?;
        if user.revision != expected {
            return Err(ClefError::StaleRevision);
        }
        user.revision = advance(expected).ok_or(ClefError::CounterExhausted)?;
        Ok(())
    }

    fn put_recovery(&mut self, record: &RecoveryRecord, receipt: &RecoveryReceipt) {
        let user_id = record.user_id;
        let now = receipt.committed_at_ms;
        self.recovery.insert(user_id, record.clone());
        self.receipts.insert(receipt.operation_id, receipt.clone());
        let mut own: Vec<(u64, u64, [u8; 16])> = self
            .receipts
            .values()
            .filter(|r| r.user_id == user_id && r.operation_id != receipt.operation_id)
            .map(|r| (r.committed_at_ms, r.generation, r.operation_id))
            .collect();
        own.sort_unstable();
        let excess = (own.len() + 1).saturating_sub(MAX_RECEIPTS_PER_USER);
        for (i, (at, _, id)) in own.into_iter().enumerate() {
            if i < excess || at.saturating_add(RECEIPT_RETENTION_MS) <= now {
                self.receipts.remove(&id);
            }
        }
        let events = self.security_events.entry(user_id).or_default();
        events.push(SecurityEvent {
            purpose: receipt.purpose,
            at_ms: now,
        });
        let excess = events.len().saturating_sub(MAX_RECEIPTS_PER_USER);
        events.drain(..excess);
    }
}

/// Thread-safe, zero-dependency in-memory implementation of [`ClefStore`].
#[derive(Default)]
pub struct MemoryClefStore {
    state: RwLock<InnerState>,
}

impl MemoryClefStore {
    /// Creates an empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }

    fn read_state(&self) -> Result<std::sync::RwLockReadGuard<'_, InnerState>, ClefError> {
        self.state
            .read()
            .map_err(|_| ClefError::Storage("in-memory lock poisoned".to_owned()))
    }

    fn write_state(&self) -> Result<std::sync::RwLockWriteGuard<'_, InnerState>, ClefError> {
        self.state
            .write()
            .map_err(|_| ClefError::Storage("in-memory lock poisoned".to_owned()))
    }
}

impl ClefStore for MemoryClefStore {
    fn save_opus(&self, opus: &OpusRecord) -> Result<(), ClefError> {
        self.write_state()?
            .opuses
            .insert(opus.opus_id, opus.clone());
        Ok(())
    }

    fn create_opus(&self, opus: &OpusRecord) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        if s.opuses.contains_key(&opus.opus_id) {
            return Err(ClefError::AlreadyExists);
        }
        s.opuses.insert(opus.opus_id, opus.clone());
        Ok(())
    }

    fn get_opus(&self, opus_id: OpusId) -> Result<Option<OpusRecord>, ClefError> {
        Ok(self.read_state()?.opuses.get(&opus_id).cloned())
    }

    fn list_opuses(&self) -> Result<Vec<OpusRecord>, ClefError> {
        Ok(self.read_state()?.opuses.values().cloned().collect())
    }

    fn save_octave(&self, octave: &OctaveRecord) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        if let Some(existing) = s.octaves.get_mut(&octave.octave_id) {
            if existing.opus_id != octave.opus_id {
                return Err(ClefError::AlreadyExists);
            }
            existing
                .escrow_public_key
                .clone_from(&octave.escrow_public_key);
            existing
                .encrypted_metadata
                .clone_from(&octave.encrypted_metadata);
        } else {
            s.octaves.insert(octave.octave_id, octave.clone());
        }
        Ok(())
    }

    fn create_octave(&self, octave: &OctaveRecord) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        if s.octaves.contains_key(&octave.octave_id) {
            return Err(ClefError::AlreadyExists);
        }
        s.octaves.insert(octave.octave_id, octave.clone());
        Ok(())
    }

    fn get_octave(&self, octave_id: OctaveId) -> Result<Option<OctaveRecord>, ClefError> {
        Ok(self.read_state()?.octaves.get(&octave_id).cloned())
    }

    fn list_octaves(&self, opus_id: OpusId) -> Result<Vec<OctaveRecord>, ClefError> {
        Ok(self
            .read_state()?
            .octaves
            .values()
            .filter(|o| o.opus_id == opus_id)
            .cloned()
            .collect())
    }

    fn create_user_with_password(
        &self,
        user: &UserRecord,
        cred: &PasswordCredentialRecord,
    ) -> Result<(), ClefError> {
        self.create_registration(None, None, user, cred, None)
    }

    fn create_registration(
        &self,
        new_opus: Option<&OpusRecord>,
        new_octave: Option<&OctaveRecord>,
        user: &UserRecord,
        cred: &PasswordCredentialRecord,
        recovery: Option<(&RecoveryRecord, &RecoveryReceipt)>,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        let key = (user.opus_id, user.username_lookup_hash);
        if new_opus.is_some_and(|o| s.opuses.contains_key(&o.opus_id))
            || new_octave.is_some_and(|o| s.octaves.contains_key(&o.octave_id))
            || s.username_index.contains_key(&key)
            || s.users.contains_key(&user.user_id)
            || recovery.is_some_and(|(record, receipt)| {
                s.recovery.values().any(|r| r.locator == record.locator)
                    || s.receipts.contains_key(&receipt.operation_id)
            })
        {
            return Err(ClefError::AlreadyExists);
        }
        if let Some(opus) = new_opus {
            s.opuses.insert(opus.opus_id, opus.clone());
        }
        if let Some(octave) = new_octave {
            s.octaves.insert(octave.octave_id, octave.clone());
        }
        s.username_index.insert(key, user.user_id);
        s.users.insert(user.user_id, user.clone());
        s.passwords.insert(cred.user_id, cred.clone());
        if let Some((record, receipt)) = recovery {
            s.put_recovery(record, receipt);
        }
        Ok(())
    }

    fn update_user(&self, user: &UserRecord) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        s.advance_revision(user.user_id, user.revision)?;
        let stored = s.users.get_mut(&user.user_id).ok_or(ClefError::NotFound)?;
        stored.encrypted_profile.clone_from(&user.encrypted_profile);
        stored
            .recovery_wrapped_umk
            .clone_from(&user.recovery_wrapped_umk);
        stored.disabled = user.disabled;
        stored.min_token_issued_at_ms = user.min_token_issued_at_ms;
        Ok(())
    }

    fn get_user(&self, user_id: UserId) -> Result<Option<UserRecord>, ClefError> {
        Ok(self.read_state()?.users.get(&user_id).cloned())
    }

    fn find_user_by_lookup_hash(
        &self,
        opus_id: OpusId,
        lookup_hash: &[u8; 32],
    ) -> Result<Option<UserRecord>, ClefError> {
        let s = self.read_state()?;
        let Some(&uid) = s.username_index.get(&(opus_id, *lookup_hash)) else {
            return Ok(None);
        };
        Ok(s.users.get(&uid).cloned())
    }

    fn get_password_credential(
        &self,
        user_id: UserId,
    ) -> Result<Option<PasswordCredentialRecord>, ClefError> {
        Ok(self.read_state()?.passwords.get(&user_id).cloned())
    }

    fn update_password_credential(
        &self,
        cred: &PasswordCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        s.advance_revision(cred.user_id, revision)?;
        s.passwords.insert(cred.user_id, cred.clone());
        Ok(())
    }

    fn count_password_argon2_params(&self) -> Result<Vec<(Argon2Params, u64)>, ClefError> {
        let s = self.read_state()?;
        let mut counts: BTreeMap<(u32, u32, u32), u64> = BTreeMap::new();
        for cred in s.passwords.values() {
            let p = cred.argon2_params;
            *counts
                .entry((p.memory_kib, p.iterations, p.lanes))
                .or_insert(0) += 1;
        }
        Ok(counts
            .into_iter()
            .map(|((memory_kib, iterations, lanes), n)| {
                (
                    Argon2Params {
                        memory_kib,
                        iterations,
                        lanes,
                    },
                    n,
                )
            })
            .collect())
    }

    fn save_totp_credential(
        &self,
        totp: &TotpCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        s.advance_revision(totp.user_id, revision)?;
        s.totp.insert(totp.user_id, totp.clone());
        Ok(())
    }

    fn enroll_totp_credential(
        &self,
        totp: &TotpCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        if s.totp.get(&totp.user_id).is_some_and(|rec| rec.enabled) {
            return Err(ClefError::AlreadyExists);
        }
        s.advance_revision(totp.user_id, revision)?;
        s.totp.insert(totp.user_id, totp.clone());
        Ok(())
    }

    fn get_totp_credential(
        &self,
        user_id: UserId,
    ) -> Result<Option<TotpCredentialRecord>, ClefError> {
        Ok(self.read_state()?.totp.get(&user_id).cloned())
    }

    fn update_totp_last_step(&self, user_id: UserId, step: u64) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        let rec = s.totp.get_mut(&user_id).ok_or(ClefError::NotFound)?;
        if rec.last_used_step.is_some_and(|last| last >= step) {
            return Err(ClefError::TotpReplayDetected);
        }
        rec.last_used_step = Some(step);
        Ok(())
    }

    fn delete_totp_credential(&self, user_id: UserId, revision: u64) -> Result<bool, ClefError> {
        let mut s = self.write_state()?;
        if !s.totp.contains_key(&user_id) && !s.totp_recovery_codes.contains_key(&user_id) {
            return Ok(false);
        }
        s.advance_revision(user_id, revision)?;
        let existed = s.totp.remove(&user_id).is_some();
        let had_codes = s.totp_recovery_codes.remove(&user_id).is_some();
        Ok(existed || had_codes)
    }

    fn replace_totp_recovery_codes(
        &self,
        user_id: UserId,
        code_hashes: &[[u8; 32]],
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        s.advance_revision(user_id, revision)?;
        s.totp_recovery_codes.insert(user_id, code_hashes.to_vec());
        Ok(())
    }

    fn count_totp_recovery_codes(&self, user_id: UserId) -> Result<usize, ClefError> {
        Ok(self
            .read_state()?
            .totp_recovery_codes
            .get(&user_id)
            .map_or(0, Vec::len))
    }

    fn consume_totp_recovery_code(
        &self,
        user_id: UserId,
        code_hash: &[u8; 32],
    ) -> Result<bool, ClefError> {
        let mut s = self.write_state()?;
        let Some(hashes) = s.totp_recovery_codes.get_mut(&user_id) else {
            return Ok(false);
        };
        let mut matched_idx = None;
        for (idx, stored) in hashes.iter().enumerate() {
            if cantus_tonic::ct_eq(stored, code_hash) {
                matched_idx = Some(idx);
            }
        }
        if let Some(idx) = matched_idx {
            hashes.swap_remove(idx);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn save_passkey(
        &self,
        passkey: &PasskeyCredentialRecord,
        revision: u64,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        if s.passkeys.contains_key(&passkey.credential_id) {
            return Err(ClefError::AlreadyExists);
        }
        let owned = s.passkeys.values().filter(|p| p.user_id == passkey.user_id);
        if owned.count() >= MAX_PASSKEYS_PER_USER {
            return Err(ClefError::TooManyPasskeys);
        }
        s.advance_revision(passkey.user_id, revision)?;
        s.passkeys
            .insert(passkey.credential_id.clone(), passkey.clone());
        Ok(())
    }

    fn get_passkey(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyCredentialRecord>, ClefError> {
        Ok(self.read_state()?.passkeys.get(credential_id).cloned())
    }

    fn list_user_passkeys(
        &self,
        user_id: UserId,
    ) -> Result<Vec<PasskeyCredentialRecord>, ClefError> {
        Ok(self
            .read_state()?
            .passkeys
            .values()
            .filter(|pk| pk.user_id == user_id)
            .cloned()
            .collect())
    }

    fn update_passkey_sign_count(
        &self,
        credential_id: &[u8],
        new_count: u32,
    ) -> Result<bool, ClefError> {
        let mut s = self.write_state()?;
        let rec = s
            .passkeys
            .get_mut(credential_id)
            .ok_or(ClefError::NotFound)?;
        if new_count <= rec.sign_count {
            return Ok(false);
        }
        rec.sign_count = new_count;
        Ok(true)
    }

    fn delete_passkey(
        &self,
        user_id: UserId,
        credential_id: &[u8],
        revision: u64,
    ) -> Result<bool, ClefError> {
        let mut s = self.write_state()?;
        if s.passkeys
            .get(credential_id)
            .is_some_and(|pk| pk.user_id == user_id)
        {
            s.advance_revision(user_id, revision)?;
            s.passkeys.remove(credential_id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn find_recovery_account(
        &self,
        locator: &[u8; 32],
    ) -> Result<Option<RecoveryAccount>, ClefError> {
        let s = self.read_state()?;
        let Some(recovery) = s.recovery.values().find(|r| r.locator == *locator) else {
            return Ok(None);
        };
        let id = recovery.user_id;
        Ok(match (s.users.get(&id), s.passwords.get(&id)) {
            (Some(user), Some(cred)) => Some(RecoveryAccount {
                user: user.clone(),
                recovery: recovery.clone(),
                credential_version: cred.credential_version,
                second_factor: s.totp.get(&id).is_some_and(|t| t.enabled),
            }),
            _ => None,
        })
    }

    fn commit_recovery(
        &self,
        transition: &RecoveryTransition,
        now_ms: u64,
    ) -> Result<RecoveryReceipt, ClefError> {
        let mut s = self.write_state()?;
        let id = transition.recovery.user_id;
        let current = match (s.users.get(&id), s.recovery.get(&id), s.passwords.get(&id)) {
            (Some(user), Some(recovery), Some(cred)) => RecoveryAccount {
                user: user.clone(),
                recovery: recovery.clone(),
                credential_version: cred.credential_version,
                second_factor: s.totp.get(&id).is_some_and(|t| t.enabled),
            },
            _ => return Err(ClefError::Unauthorized),
        };
        let (user, receipt) = transition.plan(&current, now_ms)?;
        if s.receipts.contains_key(&receipt.operation_id)
            || s.recovery
                .values()
                .any(|r| r.locator == transition.recovery.locator)
        {
            return Err(ClefError::AlreadyExists);
        }
        s.users.insert(id, user);
        s.passwords.insert(id, transition.credential.clone());
        s.totp.remove(&id);
        s.totp_recovery_codes.remove(&id);
        s.passkeys.retain(|_, p| p.user_id != id);
        s.challenges.retain(|_, (c, _)| c.user_id != id);
        s.opaque_challenges.retain(|_, (c, _)| c.user_id != id);
        s.put_recovery(&transition.recovery, &receipt);
        Ok(receipt)
    }

    fn get_recovery_receipt(
        &self,
        operation_id: &[u8; 16],
    ) -> Result<Option<RecoveryReceipt>, ClefError> {
        Ok(self.read_state()?.receipts.get(operation_id).cloned())
    }

    fn list_security_events(&self, user_id: UserId) -> Result<Vec<SecurityEvent>, ClefError> {
        Ok(self
            .read_state()?
            .security_events
            .get(&user_id)
            .cloned()
            .unwrap_or_default())
    }

    fn save_challenge(
        &self,
        challenge: &LoginChallenge,
        client_tag_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        let client = client_tag_hash.copied();
        make_room(
            &mut s.challenges,
            |(c, tag)| (c.user_id, *tag, c.expires_at_ms),
            challenge.user_id,
            client,
            now_ms,
        )?;
        s.challenges
            .insert(challenge.challenge_id, (challenge.clone(), client));
        Ok(())
    }

    fn take_challenge(&self, challenge_id: &[u8; 16]) -> Result<Option<LoginChallenge>, ClefError> {
        Ok(self
            .write_state()?
            .challenges
            .remove(challenge_id)
            .map(|(c, _)| c))
    }

    fn save_opaque_challenge(
        &self,
        challenge: &StoredOpaqueChallenge,
        client_tag_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        let client = client_tag_hash.copied();
        make_room(
            &mut s.opaque_challenges,
            |(c, tag)| (c.user_id, *tag, c.expires_at_ms),
            challenge.user_id,
            client,
            now_ms,
        )?;
        s.opaque_challenges
            .insert(challenge.challenge_id, (challenge.clone(), client));
        Ok(())
    }

    fn take_opaque_challenge(
        &self,
        challenge_id: &[u8; 16],
    ) -> Result<Option<StoredOpaqueChallenge>, ClefError> {
        Ok(self
            .write_state()?
            .opaque_challenges
            .remove(challenge_id)
            .map(|(c, _)| c))
    }

    fn save_group_with_event(
        &self,
        group: &GroupRecord,
        members: &[UserId],
        event: &SignedRosterEvent,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        if s.groups.contains_key(&group.group_id) {
            return Err(ClefError::AlreadyExists);
        }
        s.groups.insert(group.group_id, group.clone());
        s.group_members.insert(group.group_id, members.to_vec());
        s.roster_events.insert(group.group_id, vec![event.clone()]);
        Ok(())
    }

    fn get_group(&self, group_id: GroupId) -> Result<Option<GroupRecord>, ClefError> {
        Ok(self.read_state()?.groups.get(&group_id).cloned())
    }

    fn list_user_groups(&self, user_id: UserId) -> Result<Vec<GroupId>, ClefError> {
        let s = self.read_state()?;
        Ok(s.group_members
            .iter()
            .filter_map(|(&gid, members)| members.contains(&user_id).then_some(gid))
            .collect())
    }

    fn list_group_members(&self, group_id: GroupId) -> Result<Vec<UserId>, ClefError> {
        Ok(self
            .read_state()?
            .group_members
            .get(&group_id)
            .cloned()
            .unwrap_or_default())
    }

    fn commit_roster_event(
        &self,
        group_id: GroupId,
        new_epoch: u32,
        members: &[UserId],
        event: &SignedRosterEvent,
    ) -> Result<(), ClefError> {
        let mut s = self.write_state()?;
        let group = s.groups.get_mut(&group_id).ok_or(ClefError::NotFound)?;
        group.current_epoch = new_epoch;
        s.group_members.insert(group_id, members.to_vec());
        s.roster_events
            .entry(group_id)
            .or_default()
            .push(event.clone());
        Ok(())
    }

    fn list_roster_events(&self, group_id: GroupId) -> Result<Vec<SignedRosterEvent>, ClefError> {
        Ok(self
            .read_state()?
            .roster_events
            .get(&group_id)
            .cloned()
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: usize) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&(n as u64).to_be_bytes());
        out
    }

    fn tag(n: usize) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&(n as u64).to_be_bytes());
        out
    }

    type Row = (UserId, ClientTagHash, u64);

    fn describe(row: &Row) -> Row {
        *row
    }

    #[test]
    fn full_challenge_table_displaces_the_heaviest_client_instead_of_refusing()
    -> Result<(), ClefError> {
        let now_ms = 1_000;
        let flood = Some(tag(0));
        let mut table: BTreeMap<[u8; 16], Row> = BTreeMap::new();
        let mut n = 0usize;
        // One flooding tag at its per-client cap, everyone else holding four rows each.
        for _ in 0..MAX_CHALLENGES_PER_CLIENT {
            table.insert(id(n), (UserId::from_bytes(id(n)), flood, 5_000 + n as u64));
            n += 1;
        }
        let mut other = 1usize;
        while table.len() < MAX_CHALLENGES_TOTAL {
            table.insert(id(n), (UserId::from_bytes(id(n)), Some(tag(other)), 9_000));
            n += 1;
            if n.is_multiple_of(4) {
                other += 1;
            }
        }
        let flood_rows = |t: &BTreeMap<[u8; 16], Row>| t.values().filter(|r| r.1 == flood).count();

        // A new client is admitted at the global cap by evicting the flood's oldest row.
        let newcomer = UserId::from_bytes([0xEE; 16]);
        make_room(
            &mut table,
            describe,
            newcomer,
            Some(tag(usize::MAX)),
            now_ms,
        )?;
        assert_eq!(table.len(), MAX_CHALLENGES_TOTAL - 1);
        assert_eq!(flood_rows(&table), MAX_CHALLENGES_PER_CLIENT - 1);
        assert!(!table.contains_key(&id(0)));

        // Over half full, the flooding tag itself is refused more rows.
        assert_eq!(
            make_room(&mut table, describe, newcomer, flood, now_ms),
            Err(ClefError::RateLimited)
        );
        Ok(())
    }
}
