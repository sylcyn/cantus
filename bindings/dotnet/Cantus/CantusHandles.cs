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

/// <summary>Typed SafeHandle referencing a Fermata Stream (0x02) Hybrid PQ ratcheting session.</summary>
public sealed class StreamSessionHandle : CantusSafeHandle
{
    internal StreamSessionHandle(ulong rawHandle) : base(rawHandle) { }
}

/// <summary>Typed SafeHandle referencing a Clef zero-knowledge identity service.</summary>
public sealed class ClefHandle : CantusSafeHandle
{
    internal ClefHandle(ulong rawHandle) : base(rawHandle) { }
}

/// <summary>Typed SafeHandle referencing a Cadence offline-first CRDT sync engine.</summary>
public sealed class CadenceHandle : CantusSafeHandle
{
    internal CadenceHandle(ulong rawHandle) : base(rawHandle) { }
}

/// <summary>Typed SafeHandle referencing a blind Cadence relay hub.</summary>
public sealed class BlindRelayHandle : CantusSafeHandle
{
    internal BlindRelayHandle(ulong rawHandle) : base(rawHandle) { }
}
