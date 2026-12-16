namespace Cantus;

/// <summary>Structured status codes returned by the unified native Cantus library.</summary>
public enum CantusStatus
{
    Ok = 0,
    InvalidArgument = 1,
    InvalidHandle = 2,
    CryptoError = 3,
    DecryptionFailed = 4,
    NotFound = 5,
    InternalPanic = 99,
}

/// <summary>Padding strategy hiding payload lengths inside Fermata AEAD ciphertexts.</summary>
public enum PaddingProfile : byte
{
    Exact = 0,
    Bucket256 = 1,
    Bucket4K = 2,
}

/// <summary>Structured exception carrying the native CantusStatus and thread-local error detail.</summary>
public sealed class CantusException : Exception
{
    public CantusStatus Status { get; }

    public CantusException(CantusStatus status, string message)
        : base($"Cantus error ({status}): {message}")
    {
        Status = status;
    }
}
