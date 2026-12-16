using System.Text;

namespace Cantus.Core
{
    /// <summary>Diagnostics and ABI compatibility checks for the compiled Cantus native core.</summary>
    public static class CantusRuntime
    {
        public static uint AbiVersion => NativeMethods.cantus_abi_version();

        public static void EnsureAbiCompatible() => NativeMethods.EnsureAbiCompatible();

        public static string FourPartVersion()
        {
            NativeMethods.EnsureAbiCompatible();
            CantusBuffer buf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_version_four_part(ref buf));
            return Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref buf));
        }

        public static string VersionInfoString()
        {
            NativeMethods.EnsureAbiCompatible();
            CantusBuffer buf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_version_info_string(ref buf));
            return Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref buf));
        }
    }
}

namespace Cantus.Fermata
{
    /// <summary>Result of creating a checksummed Personal Recovery Kit wrapping a UserMasterKey.</summary>
    public sealed record RecoveryBundle(string PrintableKit, byte[] WrappedMasterKey);

    /// <summary>Zero-knowledge E2EE Vault operations backed by Rust opaque key handles.</summary>
    public static class Vault
    {
        public static MasterKeyHandle GenerateMasterKey()
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_master_key_generate(out ulong handle));
            return new MasterKeyHandle(handle);
        }

        public static AppKeyHandle DeriveAppKey(
            MasterKeyHandle masterKey,
            byte[] opusId16,
            byte[] octaveId16,
            string appId)
        {
            ValidateId16(opusId16, nameof(opusId16));
            ValidateId16(octaveId16, nameof(octaveId16));
            byte[] appBytes = Encoding.UTF8.GetBytes(appId);
            NativeMethods.CheckStatus(NativeMethods.cantus_master_key_derive_app_key(
                masterKey.RawId,
                opusId16,
                octaveId16,
                appBytes,
                (nuint)appBytes.Length,
                out ulong appHandle));
            return new AppKeyHandle(appHandle);
        }

        public static byte[] SealForApp(
            AppKeyHandle appKey,
            byte[] opusId16,
            byte[] octaveId16,
            byte[] recordId16,
            ulong version,
            byte[] plaintext,
            PaddingProfile padding = PaddingProfile.Bucket4K)
        {
            ValidateId16(opusId16, nameof(opusId16));
            ValidateId16(octaveId16, nameof(octaveId16));
            ValidateId16(recordId16, nameof(recordId16));
            CantusBuffer outEnv = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_vault_seal_for_app(
                appKey.RawId,
                opusId16,
                octaveId16,
                recordId16,
                version,
                plaintext,
                (nuint)plaintext.Length,
                (byte)padding,
                ref outEnv));
            return NativeMethods.TakeAndFree(ref outEnv);
        }

        public static byte[] OpenForApp(
            AppKeyHandle appKey,
            byte[] opusId16,
            byte[] octaveId16,
            byte[] recordId16,
            ulong version,
            byte[] envelope)
        {
            ValidateId16(opusId16, nameof(opusId16));
            ValidateId16(octaveId16, nameof(octaveId16));
            ValidateId16(recordId16, nameof(recordId16));
            CantusBuffer outPt = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_vault_open_for_app(
                appKey.RawId,
                opusId16,
                octaveId16,
                recordId16,
                version,
                envelope,
                (nuint)envelope.Length,
                ref outPt));
            return NativeMethods.TakeAndFree(ref outPt);
        }

        public static RecoveryBundle CreateRecoveryKit(MasterKeyHandle masterKey)
        {
            CantusBuffer printableBuf = default;
            CantusBuffer wrappedBuf = default;
            NativeMethods.CheckStatus(NativeMethods.cantus_recovery_kit_create_and_wrap(
                masterKey.RawId,
                ref printableBuf,
                ref wrappedBuf));
            string printable = Encoding.UTF8.GetString(NativeMethods.TakeAndFree(ref printableBuf));
            byte[] wrapped = NativeMethods.TakeAndFree(ref wrappedBuf);
            return new RecoveryBundle(printable, wrapped);
        }

        public static MasterKeyHandle RecoverMasterKey(string printableKit, byte[] wrappedMasterKey)
        {
            byte[] kitBytes = Encoding.UTF8.GetBytes(printableKit);
            NativeMethods.CheckStatus(NativeMethods.cantus_recovery_kit_unwrap(
                kitBytes,
                (nuint)kitBytes.Length,
                wrappedMasterKey,
                (nuint)wrappedMasterKey.Length,
                out ulong handle));
            return new MasterKeyHandle(handle);
        }

        private static void ValidateId16(byte[] id, string paramName)
        {
            if (id.Length != 16)
            {
                throw new ArgumentException("Identifier must be exactly 16 bytes.", paramName);
            }
        }
    }
}

namespace Cantus.Keysig
{
    /// <summary>Offline dynamic RBAC/ABAC policy engine backed by Rust opaque handles.</summary>
    public sealed class PolicyEvaluator : IDisposable
    {
        private readonly PolicyEngineHandle _handle;

        public PolicyEvaluator()
        {
            NativeMethods.EnsureAbiCompatible();
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_new(out ulong handle));
            _handle = new PolicyEngineHandle(handle);
        }

        public void AssignUserRole(byte[] userId16, string role)
        {
            byte[] roleBytes = Encoding.UTF8.GetBytes(role);
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_assign_user_role(
                _handle.RawId,
                userId16,
                roleBytes,
                (nuint)roleBytes.Length));
        }

        public void RevokeUserRole(byte[] userId16, string role)
        {
            byte[] roleBytes = Encoding.UTF8.GetBytes(role);
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_revoke_user_role(
                _handle.RawId,
                userId16,
                roleBytes,
                (nuint)roleBytes.Length));
        }

        public void AddRolePolicy(
            string policyId,
            bool allow,
            string role,
            string action,
            string resourceType,
            bool requireSameOctave = true)
        {
            byte[] pid = Encoding.UTF8.GetBytes(policyId);
            byte[] roleBytes = Encoding.UTF8.GetBytes(role);
            byte[] actBytes = Encoding.UTF8.GetBytes(action);
            byte[] resBytes = Encoding.UTF8.GetBytes(resourceType);
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_add_role_policy(
                _handle.RawId,
                pid, (nuint)pid.Length,
                allow ? (byte)1 : (byte)0,
                roleBytes, (nuint)roleBytes.Length,
                actBytes, (nuint)actBytes.Length,
                resBytes, (nuint)resBytes.Length,
                requireSameOctave ? (byte)1 : (byte)0));
        }

        public bool Evaluate(
            byte[] userId16,
            byte[] opusId16,
            byte[] principalOctave16,
            string action,
            string resourceType,
            string resourceId,
            byte[] resourceOctave16)
        {
            byte[] act = Encoding.UTF8.GetBytes(action);
            byte[] rType = Encoding.UTF8.GetBytes(resourceType);
            byte[] rId = Encoding.UTF8.GetBytes(resourceId);
            NativeMethods.CheckStatus(NativeMethods.cantus_keysig_evaluate(
                _handle.RawId,
                userId16,
                opusId16,
                principalOctave16,
                act, (nuint)act.Length,
                rType, (nuint)rType.Length,
                rId, (nuint)rId.Length,
                resourceOctave16,
                out byte allowed));
            return allowed != 0;
        }

        public void Dispose() => _handle.Dispose();
    }
}
