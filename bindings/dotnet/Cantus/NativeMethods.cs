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

    private static nint ResolveLibrary(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName != LibName)
        {
            return nint.Zero;
        }

        string? overridePath = Environment.GetEnvironmentVariable("CANTUS_NATIVE_LIB");
        if (!string.IsNullOrWhiteSpace(overridePath) && NativeLibrary.TryLoad(overridePath, out nint handle))
        {
            return handle;
        }

        return NativeLibrary.Load(libraryName, assembly, searchPath);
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
}
