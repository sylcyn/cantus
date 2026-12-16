using System.Text;
using Cantus;
using Cantus.Cadence;
using Cantus.Clef;
using Cantus.Core;
using Cantus.Fermata;
using Cantus.Keysig;

static void Assert(bool cond, string msg)
{
    if (!cond)
    {
        throw new InvalidOperationException($"ASSERTION FAILED: {msg}");
    }
}

// 1. Startup ABI handshake and four-part version verification
CantusRuntime.EnsureAbiCompatible();
Assert(CantusRuntime.AbiVersion == 1, "ABI version must be 1");
string fourPart = CantusRuntime.FourPartVersion();
Assert(fourPart.Split('.').Length == 4, $"Expected 4-part version, got {fourPart}");

// 2. Fermata E2EE Vault + Per-App HKDF Key Isolation + AAD Rollback Defense
byte[] opus = Enumerable.Repeat((byte)0x01, 16).ToArray();
byte[] octaveHome = Enumerable.Repeat((byte)0x10, 16).ToArray();
byte[] octaveOffice = Enumerable.Repeat((byte)0x20, 16).ToArray();
byte[] recordId = Enumerable.Repeat((byte)0xaa, 16).ToArray();

using MasterKeyHandle umk = Vault.GenerateMasterKey();
using AppKeyHandle todoKey = Vault.DeriveAppKey(umk, opus, octaveHome, "todo");
using AppKeyHandle contactsKey = Vault.DeriveAppKey(umk, opus, octaveHome, "contacts");

byte[] plaintext = Encoding.UTF8.GetBytes("Pay mortgage on Friday");
byte[] sealedEnv = Vault.SealForApp(todoKey, opus, octaveHome, recordId, 1, plaintext, PaddingProfile.Bucket4K);
byte[] opened = Vault.OpenForApp(todoKey, opus, octaveHome, recordId, 1, sealedEnv);
Assert(opened.SequenceEqual(plaintext), "Decrypted plaintext mismatch");

// Cross-app isolation: Contacts key must not decrypt To-do record
bool crossAppRejected = false;
try
{
    Vault.OpenForApp(contactsKey, opus, octaveHome, recordId, 1, sealedEnv);
}
catch (CantusException ex) when (ex.Status == CantusStatus.NotFound)
{
    crossAppRejected = true;
}
Assert(crossAppRejected, "Cross-app decryption must fail with NotFound");

// AAD rollback defense: wrong version must fail with DecryptionFailed
bool rollbackRejected = false;
try
{
    Vault.OpenForApp(todoKey, opus, octaveHome, recordId, 2, sealedEnv);
}
catch (CantusException ex) when (ex.Status == CantusStatus.DecryptionFailed)
{
    rollbackRejected = true;
}
Assert(rollbackRejected, "Version rollback must fail with DecryptionFailed");

// 3. Recovery Kit round-trip restores identical isolated AppKey
RecoveryBundle recovery = Vault.CreateRecoveryKit(umk);
using MasterKeyHandle recoveredUmk = Vault.RecoverMasterKey(recovery.PrintableKit, recovery.WrappedMasterKey);
using AppKeyHandle recoveredTodoKey = Vault.DeriveAppKey(recoveredUmk, opus, octaveHome, "todo");
Assert(Vault.OpenForApp(recoveredTodoKey, opus, octaveHome, recordId, 1, sealedEnv).SequenceEqual(plaintext),
    "Recovered master key must open original sealed envelope");

// 4. Keysig offline RBAC / ABAC / Explicit-Deny evaluation
byte[] aliceId = Enumerable.Repeat((byte)0x55, 16).ToArray();
using PolicyEvaluator policy = new();
policy.AssignUserRole(aliceId, "editor");
policy.AddRolePolicy("allow-docs", allow: true, "editor", "docs:*", "document", requireSameOctave: true);

Assert(policy.Evaluate(aliceId, opus, octaveHome, "docs:write", "document", "doc-1", octaveHome),
    "Same-octave editor should be allowed");
Assert(!policy.Evaluate(aliceId, opus, octaveHome, "docs:write", "document", "doc-1", octaveOffice),
    "Cross-octave write must be denied");

policy.AddRolePolicy("deny-delete", allow: false, "editor", "docs:delete", "document", requireSameOctave: false);
Assert(!policy.Evaluate(aliceId, opus, octaveHome, "docs:delete", "document", "doc-1", octaveHome),
    "Explicit deny must override allow wildcard");

policy.RevokeUserRole(aliceId, "editor");
Assert(!policy.Evaluate(aliceId, opus, octaveHome, "docs:write", "document", "doc-1", octaveHome),
    "Revoked role must immediately deny");

// 5. Fermata Stream (0x02) Hybrid PQ continuous ratchet + replay protection
byte[] groupId = Enumerable.Repeat((byte)0x33, 16).ToArray();
var (streamAlice, streamBob) = StreamSession.CreatePair(opus, octaveHome, groupId);
using (streamAlice)
using (streamBob)
{
    byte[] s0 = streamAlice.Seal(Encoding.UTF8.GetBytes("ratchet-0"));
    byte[] s1 = streamAlice.Seal(Encoding.UTF8.GetBytes("ratchet-1"));
    // Out-of-order open: 1 before 0
    Assert(Encoding.UTF8.GetString(streamBob.Open(s1)) == "ratchet-1", "Stream out-of-order 1 failed");
    Assert(Encoding.UTF8.GetString(streamBob.Open(s0)) == "ratchet-0", "Stream out-of-order 0 failed");
    bool replayBlocked = false;
    try { streamBob.Open(s1); }
    catch (CantusException ex) when (ex.Status == CantusStatus.DecryptionFailed) { replayBlocked = true; }
    Assert(replayBlocked, "Stream replay must fail closed");
}

// 6. Clef zero-knowledge register -> login -> offline token verify + Cadence multi-device CRDT sync
ulong t0 = 1_766_000_000_000;
using ClefClient clef = ClefClient.CreateInMemory(fastTestKdf: true);
using RegisteredAccount reg = clef.RegisterUser(
    ClefClient.DefaultId, ClefClient.DefaultId, "dotnet_alice", "Strong!Pass99#DotNet", t0);
using LoginResult login = clef.LoginPassword(
    ClefClient.DefaultId, "dotnet_alice", "Strong!Pass99#DotNet", t0 + 100);
Assert(clef.VerifyToken(login.IdentityTokenBytes, t0 + 150).SequenceEqual(reg.UserId),
    "Clef offline token verification failed");

using AppKeyHandle syncAppKey = Vault.DeriveAppKey(login.MasterKey, ClefClient.DefaultId, ClefClient.DefaultId, "notes");
using BlindRelay relay = new();
byte[] dev1 = Enumerable.Repeat((byte)0x01, 16).ToArray();
byte[] dev2 = Enumerable.Repeat((byte)0x02, 16).ToArray();
using CadenceClient c1 = CadenceClient.CreateInMemory(ClefClient.DefaultId, ClefClient.DefaultId, dev1, t0);
using CadenceClient c2 = CadenceClient.CreateInMemory(ClefClient.DefaultId, ClefClient.DefaultId, dev2, t0);

c1.SetTextField(syncAppKey, recordId, "notes", "title", "DotNet Sovereign Note", t0 + 200);
c1.InsertCollabText(syncAppKey, recordId, "notes", "body", 0, "Hello ", t0 + 210);
c1.SyncWith(relay, "d1", syncAppKey, t0 + 220);
c2.SyncWith(relay, "d2", syncAppKey, t0 + 230);
c2.InsertCollabText(syncAppKey, recordId, "notes", "body", 6, "Cantus!", t0 + 240);
c2.SyncWith(relay, "d2", syncAppKey, t0 + 250);
c1.SyncWith(relay, "d1", syncAppKey, t0 + 260);
Assert(c1.GetTextField(syncAppKey, recordId, "title") == "DotNet Sovereign Note", "Field sync mismatch");
Assert(c1.GetTextField(syncAppKey, recordId, "body") == "Hello Cantus!", "Collab text sync mismatch");

c1.SoftDelete(syncAppKey, recordId, "notes", t0 + 270);
Assert(c1.GetRecordStatus(syncAppKey, recordId) == RecordLifecycleStatus.Trashed, "Expected Trashed");
c1.Restore(syncAppKey, recordId, "notes", t0 + 280);
Assert(c1.GetRecordStatus(syncAppKey, recordId) == RecordLifecycleStatus.Active, "Expected Active");
c1.Shred(syncAppKey, recordId, "notes", t0 + 290);
Assert(c1.GetRecordStatus(syncAppKey, recordId) == RecordLifecycleStatus.Shredded, "Expected Shredded");

Console.WriteLine($"[.NET OK] Cantus {CantusRuntime.VersionInfoString()} verified (Vault, Stream 0x02, Clef, Keysig, Cadence).");
