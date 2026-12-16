using System.Runtime.InteropServices;

namespace Cantus;

/// <summary>Base SafeHandle ensuring deterministic zeroizing release of Rust opaque handles.</summary>
public abstract class CantusSafeHandle : SafeHandle
{
    protected CantusSafeHandle(ulong rawHandle)
        : base(nint.Zero, ownsHandle: true)
    {
        SetHandle(unchecked((nint)rawHandle));
    }

    public override bool IsInvalid => handle == nint.Zero;

    internal ulong RawId
    {
        get
        {
            ObjectDisposedException.ThrowIf(IsClosed || IsInvalid, this);
            return unchecked((ulong)handle);
        }
    }

    protected override bool ReleaseHandle()
    {
        ulong id = unchecked((ulong)handle);
        return id == 0 || NativeMethods.cantus_handle_free(id) == (int)CantusStatus.Ok;
    }
}

/// <summary>Typed SafeHandle referencing a root UserMasterKey trapped inside Rust memory.</summary>
public sealed class MasterKeyHandle : CantusSafeHandle
{
    internal MasterKeyHandle(ulong rawHandle) : base(rawHandle) { }
}

/// <summary>Typed SafeHandle referencing a per-app HKDF-isolated AppKey inside Rust memory.</summary>
public sealed class AppKeyHandle : CantusSafeHandle
{
    internal AppKeyHandle(ulong rawHandle) : base(rawHandle) { }
}

/// <summary>Typed SafeHandle referencing an offline Keysig PolicyEngine inside Rust memory.</summary>
public sealed class PolicyEngineHandle : CantusSafeHandle
{
    internal PolicyEngineHandle(ulong rawHandle) : base(rawHandle) { }
}
