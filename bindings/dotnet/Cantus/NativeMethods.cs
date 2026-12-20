using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace Cantus;

[StructLayout(LayoutKind.Sequential)]
internal struct CantusBuffer
{
    public nint Ptr;
    public nuint Len;
    public nuint Cap;
}

internal static class NativeMethods
{
    internal const string LibName = "cantus_ffi";
    internal const uint ExpectedAbiVersion = 1;

    static NativeMethods()
    {
        NativeLibrary.SetDllImportResolver(typeof(NativeMethods).Assembly, ResolveLibrary);
    }

    // The native library is only ever loaded from an absolute path, never by bare name, so the
    // OS library search order (current directory, PATH, LD_LIBRARY_PATH) is never consulted:
    //   1. <AppContext.BaseDirectory>/<file>
    //   2. <AppContext.BaseDirectory>/runtimes/<rid>/native/<file>
    // If neither exists the load fails with DllNotFoundException listing the paths tried.
    //
    // CANTUS_NATIVE_LIB is a development override: when set it must be an absolute path to the
    // library file and replaces the list above. A relative value is rejected, not resolved.
    // Anything able to set this variable for the process chooses the code that gets loaded, so do
    // not set it in production environments.
    private static nint ResolveLibrary(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName != LibName)
        {
            return nint.Zero;
        }

        string? overridePath = Environment.GetEnvironmentVariable("CANTUS_NATIVE_LIB");
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            if (!Path.IsPathFullyQualified(overridePath))
            {
                throw new DllNotFoundException(
                    $"CANTUS_NATIVE_LIB must be an absolute path to the {LibName} library; refusing relative value '{overridePath}'.");
            }

            return NativeLibrary.Load(overridePath);
        }

        string fileName = OperatingSystem.IsWindows()
            ? $"{LibName}.dll"
            : OperatingSystem.IsMacOS()
                ? $"lib{LibName}.dylib"
                : $"lib{LibName}.so";
        string baseDir = Path.GetFullPath(AppContext.BaseDirectory);
        string[] candidates =
        [
            Path.Combine(baseDir, fileName),
            Path.Combine(baseDir, "runtimes", RuntimeInformation.RuntimeIdentifier, "native", fileName),
        ];
        foreach (string candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return NativeLibrary.Load(candidate);
            }
        }

        throw new DllNotFoundException(
            $"Cantus native library '{fileName}' was not found. Paths tried: {string.Join("; ", candidates)}");
    }

    /// <summary>
    /// Encodes a secret string as UTF-8 into an array on the pinned object heap, so the GC never
    /// relocates it (which would leave an uncleared copy behind) while native code reads it.
    /// Callers must clear the returned array in a <c>finally</c> block.
    /// </summary>
    internal static byte[] SecretUtf8(string secret)
    {
        byte[] pinned = GC.AllocateArray<byte>(Encoding.UTF8.GetByteCount(secret), pinned: true);
        Encoding.UTF8.GetBytes(secret, pinned);
        return pinned;
    }

    internal static void EnsureAbiCompatible()
    {
        uint actual = cantus_abi_version();
        if (actual != ExpectedAbiVersion)
        {
            throw new CantusException(
                CantusStatus.InvalidArgument,
                $"Native ABI mismatch: expected {ExpectedAbiVersion}, found {actual}");
        }
    }

    internal static void CheckStatus(int rawStatus)
    {
        var status = (CantusStatus)rawStatus;
        if (status == CantusStatus.Ok)
        {
            return;
        }

        CantusBuffer errBuf = default;
        string detail = string.Empty;
        if (cantus_last_error(ref errBuf) == (int)CantusStatus.Ok)
        {
            detail = Encoding.UTF8.GetString(TakeAndFree(ref errBuf));
        }

        throw new CantusException(status, detail);
    }

    internal static byte[] TakeAndFree(ref CantusBuffer buf)
    {
        try
        {
            if (buf.Ptr == nint.Zero || buf.Len == 0)
            {
                return [];
            }

            int length = checked((int)buf.Len);
            byte[] copy = new byte[length];
            Marshal.Copy(buf.Ptr, copy, 0, length);
            return copy;
        }
        finally
        {
            cantus_buffer_free(ref buf);
        }
    }

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern uint cantus_abi_version();

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_version_four_part(ref CantusBuffer outBuf);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_version_info_string(ref CantusBuffer outBuf);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_last_error(ref CantusBuffer outBuf);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void cantus_buffer_free(ref CantusBuffer buf);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_handle_free(ulong handle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_master_key_generate(out ulong outHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_master_key_derive_app_key(
        ulong masterHandle,
        byte[] opusId16,
        byte[] octaveId16,
        byte[] appIdUtf8,
        nuint appIdLen,
        out ulong outAppHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_vault_seal_for_app(
        ulong appHandle,
        byte[] opusId16,
        byte[] octaveId16,
        byte[] recordId16,
        ulong version,
        byte[] plaintext,
        nuint plaintextLen,
        byte paddingProfile,
        ref CantusBuffer outEnvelope);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_vault_open_for_app(
        ulong appHandle,
        byte[] opusId16,
        byte[] octaveId16,
        byte[] recordId16,
        ulong version,
        byte[] envelope,
        nuint envelopeLen,
        ref CantusBuffer outPlaintext);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_recovery_kit_create_and_wrap(
        ulong masterHandle,
        ref CantusBuffer outPrintableUtf8,
        ref CantusBuffer outWrapped);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_recovery_kit_unwrap(
        byte[] printableUtf8,
        nuint printableLen,
        byte[] wrapped,
        nuint wrappedLen,
        out ulong outMasterHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_keysig_new(out ulong outEngineHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_keysig_assign_user_role(
        ulong engineHandle,
        byte[] userId16,
        byte[] roleUtf8,
        nuint roleLen);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_keysig_revoke_user_role(
        ulong engineHandle,
        byte[] userId16,
        byte[] roleUtf8,
        nuint roleLen);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_keysig_add_role_policy(
        ulong engineHandle,
        byte[] policyIdUtf8,
        nuint policyIdLen,
        byte allow,
        byte[] roleUtf8,
        nuint roleLen,
        byte[] actionUtf8,
        nuint actionLen,
        byte[] resourceTypeUtf8,
        nuint resourceTypeLen,
        byte requireSameOctave);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_keysig_evaluate(
        ulong engineHandle,
        byte[] userId16,
        byte[] opusId16,
        byte[] principalOctave16,
        byte[] actionUtf8,
        nuint actionLen,
        byte[] resourceTypeUtf8,
        nuint resourceTypeLen,
        byte[] resourceIdUtf8,
        nuint resourceIdLen,
        byte[] resourceOctave16,
        out byte outAllowed);

    // Fermata Stream (0x02) Hybrid PQ Continuous Ratchet
    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_stream_create_pair(
        byte[] opusId16,
        byte[] octaveId16,
        byte[] groupId16,
        out ulong outLeaf0Handle,
        out ulong outLeaf1Handle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_stream_seal(
        ulong streamHandle,
        byte[] plaintext,
        nuint plaintextLen,
        byte paddingProfile,
        ref CantusBuffer outEnvelope);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_stream_open(
        ulong streamHandle,
        byte[] envelope,
        nuint envelopeLen,
        ref CantusBuffer outPlaintext);

    // Clef Zero-Knowledge Identity
    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_clef_new_memory(byte fastTestKdf, out ulong outClefHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_clef_open_sqlite(
        byte[] dbPathUtf8,
        nuint dbPathLen,
        byte fastTestKdf,
        out ulong outClefHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_clef_open_sqlite_sealed(
        byte[] dbPathUtf8,
        nuint dbPathLen,
        byte[] passphraseUtf8,
        nuint passphraseLen,
        byte fastTestKdf,
        out ulong outClefHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_clef_register_user(
        ulong clefHandle,
        byte[] opusId16,
        byte[] octaveId16,
        byte[] usernameUtf8,
        nuint usernameLen,
        byte[] passwordUtf8,
        nuint passwordLen,
        ulong nowMs,
        byte[] outUserId16,
        out ulong outMasterHandle,
        ref CantusBuffer outRecoveryKitUtf8);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_clef_login_password(
        ulong clefHandle,
        byte[] opusId16,
        byte[] usernameUtf8,
        nuint usernameLen,
        byte[] passwordUtf8,
        nuint passwordLen,
        long totpCodeI64,
        ulong nowMs,
        ref CantusBuffer outTokenBytes,
        out ulong outMasterHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_clef_verify_token(
        ulong clefHandle,
        byte[] tokenBytes,
        nuint tokenLen,
        ulong nowMs,
        byte[] outUserId16);

    // Cadence Offline-First CRDT Sync Engine
    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_new_memory(
        byte[] opusId16,
        byte[] octaveId16,
        byte[] deviceId16,
        ulong nowMs,
        out ulong outCadenceHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_open_sqlite(
        byte[] dbPathUtf8,
        nuint dbPathLen,
        byte[] opusId16,
        byte[] octaveId16,
        byte[] deviceId16,
        ulong nowMs,
        out ulong outCadenceHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_relay_new(out ulong outRelayHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_set_text_field(
        ulong cadenceHandle,
        ulong appKeyHandle,
        byte[] recordId16,
        byte[] collectionUtf8,
        nuint collectionLen,
        byte[] fieldUtf8,
        nuint fieldLen,
        byte[] valueUtf8,
        nuint valueLen,
        ulong nowMs);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_get_text_field(
        ulong cadenceHandle,
        ulong appKeyHandle,
        byte[] recordId16,
        byte[] fieldUtf8,
        nuint fieldLen,
        ref CantusBuffer outValueUtf8);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_insert_collab_text(
        ulong cadenceHandle,
        ulong appKeyHandle,
        byte[] recordId16,
        byte[] collectionUtf8,
        nuint collectionLen,
        byte[] fieldUtf8,
        nuint fieldLen,
        nuint visiblePos,
        byte[] textUtf8,
        nuint textLen,
        ulong nowMs);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_soft_delete(
        ulong cadenceHandle,
        ulong appKeyHandle,
        byte[] recordId16,
        byte[] collectionUtf8,
        nuint collectionLen,
        ulong nowMs);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_restore(
        ulong cadenceHandle,
        ulong appKeyHandle,
        byte[] recordId16,
        byte[] collectionUtf8,
        nuint collectionLen,
        ulong nowMs);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_shred(
        ulong cadenceHandle,
        ulong appKeyHandle,
        byte[] recordId16,
        byte[] collectionUtf8,
        nuint collectionLen,
        ulong nowMs);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_record_status(
        ulong cadenceHandle,
        ulong appKeyHandle,
        byte[] recordId16,
        out byte outStatus);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_sync_with_relay(
        ulong cadenceHandle,
        ulong relayHandle,
        byte[] cursorUtf8,
        nuint cursorLen,
        ulong appKeyHandle,
        ulong nowMs,
        out ulong outPushed,
        out ulong outApplied);

    // Live Encrypted TCP Echo & Mode 2 Local OS IPC
    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_echo_start_in_memory(
        byte[] bindUtf8,
        nuint bindLen,
        out ulong outEchoHandle,
        ref CantusBuffer outAddrUtf8,
        byte[] outNodeVk32);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_echo_connect(
        byte[] addrUtf8,
        nuint addrLen,
        byte[]? expectedNodeVk32Nullable,
        out ulong outClientHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_echo_client_server_version(
        ulong clientHandle,
        ref CantusBuffer outVersionUtf8);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_echo_issue_registration_invite(
        ulong echoHandle,
        byte[] opusId16,
        byte[] octaveId16,
        ulong ttlMs,
        byte[] outInvite32);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_echo_client_register_user_with_invite(
        ulong clientHandle,
        byte[] opusId16,
        byte[] octaveId16,
        byte[] usernameUtf8,
        nuint usernameLen,
        byte[] passwordUtf8,
        nuint passwordLen,
        byte[]? invite32Nullable,
        ulong nowMs,
        byte[] outUserId16,
        out ulong outMasterHandle,
        ref CantusBuffer outRecoveryKitUtf8);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_echo_client_login_password(
        ulong clientHandle,
        byte[] opusId16,
        byte[] usernameUtf8,
        nuint usernameLen,
        byte[] passwordUtf8,
        nuint passwordLen,
        long totpCodeI64,
        ref CantusBuffer outTokenBytes,
        out ulong outMasterHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_echo_client_authenticate(
        ulong clientHandle,
        byte[] tokenBytes,
        nuint tokenLen);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_cadence_sync_with_echo(
        ulong cadenceHandle,
        ulong EchoClientHandle,
        byte[] cursorUtf8,
        nuint cursorLen,
        ulong appKeyHandle,
        ulong nowMs,
        out ulong outPushed,
        out ulong outApplied);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_ipc_server_start_unlocked(
        ulong masterKeyHandle,
        byte[] opusId16,
        byte[] octaveId16,
        byte[] userId16,
        ulong nowMs,
        ulong ttlMs,
        out ulong outServerHandle,
        ref CantusBuffer outDescriptorBytes);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_ipc_server_issue_app_descriptor(
        ulong serverHandle,
        byte[] appIdUtf8,
        nuint appIdLen,
        ref CantusBuffer outDescriptorBytes);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_ipc_server_revoke_app_token(
        ulong serverHandle,
        byte[] appIdUtf8,
        nuint appIdLen,
        out byte outRevoked);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_ipc_client_connect(
        byte[] descriptorBytes,
        nuint descriptorLen,
        out ulong outClientHandle);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_ipc_client_request_app_key(
        ulong clientHandle,
        byte[] appIdUtf8,
        nuint appIdLen,
        ulong nowMs,
        out ulong outAppKeyHandle,
        ref CantusBuffer outTokenBytes);

    [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int cantus_ipc_client_lock(ulong clientHandle);
}
