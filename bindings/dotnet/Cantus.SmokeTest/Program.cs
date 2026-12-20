using System.Text;
using Cantus;
using Cantus.Echo;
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

// 6. Clef zero-knowledge register -> login (async Task-based) -> offline token verify + Cadence multi-device CRDT sync
ulong t0 = 1_766_000_000_000;
bool fastKdfRejected = false;
try { using var _ = ClefClient.CreateInMemory(fastTestKdf: true); }
catch (CantusException ex) when (ex.Status == CantusStatus.InvalidArgument) { fastKdfRejected = true; }
Assert(fastKdfRejected, "Production FFI build must reject fastTestKdf=true");

using ClefClient clef = ClefClient.CreateInMemory(fastTestKdf: false);
using RegisteredAccount reg = await clef.RegisterUserAsync(
    ClefClient.DefaultId, ClefClient.DefaultId, "dotnet_alice", "Strong!Pass99#DotNet", t0);
using LoginResult login = await clef.LoginPasswordAsync(
    ClefClient.DefaultId, "dotnet_alice", "Strong!Pass99#DotNet", t0 + 100);
Assert(clef.VerifyToken(login.IdentityTokenBytes, t0 + 150).SequenceEqual(reg.UserId),
    "Clef offline token verification failed");

// Sealed SQLite Clef: the sidecar key file only opens with the passphrase that created it.
{
    string sealedDb = Path.Combine(Path.GetTempPath(), $"cantus_dotnet_sealed_{Guid.NewGuid():N}.db");
    try
    {
        using (ClefClient.OpenSqliteSealed(sealedDb, "correct horse battery")) { }
        using (ClefClient.OpenSqliteSealed(sealedDb, "correct horse battery")) { }
        bool wrongPassRejected = false;
        try { using var _ = ClefClient.OpenSqliteSealed(sealedDb, "wrong passphrase"); }
        catch (CantusException) { wrongPassRejected = true; }
        Assert(wrongPassRejected, "Sealed Clef key file must reject a wrong passphrase");
        bool unsealedRejected = false;
        try { using var _ = ClefClient.OpenSqlite(sealedDb); }
        catch (CantusException) { unsealedRejected = true; }
        Assert(unsealedRejected, "Unsealed open must not accept a sealed key file");
    }
    finally
    {
        foreach (string suffix in new[] { "", ".keys", "-wal", "-shm" })
        {
            try { File.Delete(sealedDb + suffix); } catch (IOException) { }
        }
    }
}

// Verify CancellationToken short-circuits before entering native KDF
using (CancellationTokenSource cts = new())
{
    cts.Cancel();
    bool canceled = false;
    try
    {
        using var _ = await clef.LoginPasswordAsync(
            ClefClient.DefaultId, "dotnet_alice", "Strong!Pass99#DotNet", t0 + 100, cancellationToken: cts.Token);
    }
    catch (OperationCanceledException)
    {
        canceled = true;
    }
    Assert(canceled, "Canceled LoginPasswordAsync must throw OperationCanceledException");
}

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

// 7. Live encrypted TCP EchoServer + pinned EchoClient (async) + OPAQUE auth + Cadence sync over TCP
using EchoServer EchoServer = EchoServer.StartInMemory("127.0.0.1:0");
using EchoClient EchoClient = await EchoClient.ConnectAsync(EchoServer.LocalAddr, EchoServer.NodeVerifyingKey);
using EchoClient EchoClientB = await EchoClient.ConnectAsync(EchoServer.LocalAddr, EchoServer.NodeVerifyingKey);
Assert(await EchoClient.ServerVersionAsync() == fourPart, "Echo server version mismatch over TCP");

byte[] tcpRec = Enumerable.Repeat((byte)0xbc, 16).ToArray();
using CadenceClient tcpA = CadenceClient.CreateInMemory(ClefClient.DefaultId, ClefClient.DefaultId, dev1, t0);
using CadenceClient tcpB = CadenceClient.CreateInMemory(ClefClient.DefaultId, ClefClient.DefaultId, dev2, t0);
tcpA.SetTextField(syncAppKey, tcpRec, "notes", "title", "TCP Encrypted Sync", t0 + 300);

// Unauthenticated sync must fail closed by default!
bool unauthRejected = false;
try { _ = await tcpA.SyncWithAsync(EchoClient, "tcp-a", syncAppKey, t0 + 305); }
catch (CantusException) { unauthRejected = true; }
Assert(unauthRejected, "Unauthenticated broker sync must fail closed");

using RegisteredAccount echoReg = await EchoClient.RegisterUserAsync(
    ClefClient.DefaultId, ClefClient.DefaultId, "dotnet_tcp_alice", "Strong!Pass99#Broker", t0);
using LoginResult echoLogin = await EchoClient.LoginPasswordAsync(
    ClefClient.DefaultId, "dotnet_tcp_alice", "Strong!Pass99#Broker");
await EchoClientB.AuthenticateAsync(echoLogin.IdentityTokenBytes);

SyncStats pushTcp = await tcpA.SyncWithAsync(EchoClient, "tcp-a", syncAppKey, t0 + 310);
Assert(pushTcp.PushedOps == 1, "Expected 1 op pushed over TCP");
SyncStats pullTcp = await tcpB.SyncWithAsync(EchoClientB, "tcp-b", syncAppKey, t0 + 320);
Assert(pullTcp.AppliedRemoteOps == 1, "Expected 1 op applied over TCP");
Assert(tcpB.GetTextField(syncAppKey, tcpRec, "title") == "TCP Encrypted Sync", "TCP synced field mismatch");

// A second user joins the existing Octave only with a single-use invite.
bool uninvitedRejected = false;
try { using var _ = EchoClientB.RegisterUser(ClefClient.DefaultId, ClefClient.DefaultId, "dotnet_tcp_bob", "Strong!Pass99#Bob", t0 + 330); }
catch (CantusException) { uninvitedRejected = true; }
Assert(uninvitedRejected, "Joining an existing Octave without an invite must be rejected");
byte[] invite = EchoServer.IssueRegistrationInvite(ClefClient.DefaultId, ClefClient.DefaultId, 60_000);
using (RegisteredAccount bobReg = await EchoClientB.RegisterUserAsync(
    ClefClient.DefaultId, ClefClient.DefaultId, "dotnet_tcp_bob", "Strong!Pass99#Bob", t0 + 330, invite: invite))
{
    Assert(bobReg.UserId.Length == 16, "Invited registration must return a user id");
}
bool inviteReuseRejected = false;
try { using var _ = EchoClientB.RegisterUser(ClefClient.DefaultId, ClefClient.DefaultId, "dotnet_tcp_carol", "Strong!Pass99#Bob", t0 + 330, invite); }
catch (CantusException) { inviteReuseRejected = true; }
Assert(inviteReuseRejected, "A registration invite must be single-use");

// 8. Mode 2 cross-process LocalIpcServer / LocalIpcClient per-app isolated descriptors (async) + Revoke + Lock
using LocalIpcServer ipcServer = LocalIpcServer.StartUnlocked(umk, opus, octaveHome, aliceId, t0, 60_000);
byte[] ctrlDesc = ipcServer.TakeControllerDescriptor();
bool secondTakeRejected = false;
try { _ = ipcServer.TakeControllerDescriptor(); }
catch (InvalidOperationException) { secondTakeRejected = true; }
Assert(secondTakeRejected, "Controller descriptor must be exposed once");

using LocalIpcClient ipcCtrl = await LocalIpcClient.ConnectAsync(ctrlDesc);
Array.Clear(ctrlDesc);
using LocalIpcClient ipcTodoClient = await LocalIpcClient.ConnectAsync(ipcServer.IssueAppDescriptor("todo"));
using LocalIpcClient ipcContactsClient = await LocalIpcClient.ConnectAsync(ipcServer.IssueAppDescriptor("contacts"));

// Controller cannot fetch app keys; "todo" cannot fetch "contacts" or lock the daemon!
bool ctrlGrantBlocked = false;
try { using var _ = await ipcCtrl.RequestAppKeyAsync("todo", t0 + 100); }
catch (CantusException ex) when (ex.Status == CantusStatus.DecryptionFailed) { ctrlGrantBlocked = true; }
Assert(ctrlGrantBlocked, "Controller descriptor must not be able to mint app keys by default");

bool crossAppIpcBlocked = false;
try { using var _ = await ipcTodoClient.RequestAppKeyAsync("contacts", t0 + 100); }
catch (CantusException ex) when (ex.Status == CantusStatus.DecryptionFailed) { crossAppIpcBlocked = true; }
Assert(crossAppIpcBlocked, "App-scoped IPC client must not fetch sibling app keys");

bool appLockBlocked = false;
try { ipcTodoClient.Lock(); }
catch (CantusException ex) when (ex.Status == CantusStatus.DecryptionFailed) { appLockBlocked = true; }
Assert(appLockBlocked, "App-scoped IPC client must not lock the vault daemon");

using AppSessionGrant ipcTodo = await ipcTodoClient.RequestAppKeyAsync("todo", t0 + 100);
using AppSessionGrant ipcContacts = await ipcContactsClient.RequestAppKeyAsync("contacts", t0 + 100);
Assert(ipcTodo.TokenBytes.Length > 0, "Expected signed token bytes from IPC");
byte[] ipcOpened = Vault.OpenForApp(ipcTodo.AppKey, opus, octaveHome, recordId, 1, sealedEnv);
Assert(ipcOpened.SequenceEqual(plaintext), "Mode 2 IPC derived AppKey must match direct AppKey");
bool ipcCrossBlocked = false;
try { Vault.OpenForApp(ipcContacts.AppKey, opus, octaveHome, recordId, 1, sealedEnv); }
catch (CantusException ex) when (ex.Status == CantusStatus.NotFound) { ipcCrossBlocked = true; }
Assert(ipcCrossBlocked, "Mode 2 IPC cross-app key must be isolated");
Assert(ipcServer.RevokeAppToken("contacts"), "RevokeAppToken(contacts) must return true");
bool revokedRejected = false;
try { using var _ = ipcContactsClient.RequestAppKey("contacts", t0 + 150); }
catch (CantusException ex) when (ex.Status == CantusStatus.DecryptionFailed) { revokedRejected = true; }
Assert(revokedRejected, "Revoked app token must reject subsequent AppKey requests");
ipcCtrl.Lock();
bool lockedRejected = false;
try { using var _ = ipcTodoClient.RequestAppKey("todo", t0 + 200); }
catch (CantusException ex) when (ex.Status == CantusStatus.DecryptionFailed) { lockedRejected = true; }
Assert(lockedRejected, "Locked Mode 2 IPC daemon must reject AppKey requests");

Console.WriteLine($"[.NET OK] Cantus {CantusRuntime.VersionInfoString()} verified (Vault, Stream 0x02, Clef, Keysig, Cadence, TCP Echo, Mode 2 IPC).");
