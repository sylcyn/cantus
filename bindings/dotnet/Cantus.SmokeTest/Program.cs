using System.Text;
using Cantus;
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

Console.WriteLine($"[.NET OK] Cantus {CantusRuntime.VersionInfoString()} verified.");
