namespace Bam.Encryption;

/// <summary>
/// What <see cref="AtRestValue.Open"/> found.
/// </summary>
public enum AtRestOpenStatus
{
    /// <summary>The tag verified; the plaintext is available.</summary>
    Opened,

    /// <summary>The tag did not verify: a byte of the value changed, or the key or associated data differ from the
    /// ones it was sealed with.</summary>
    Tampered,

    /// <summary>The first byte names a format version this code doesn't read.</summary>
    WrongVersion,

    /// <summary>The value can't be a sealed value: it is empty, or too short for a header and a tag.</summary>
    Malformed,
}

/// <summary>
/// The result of <see cref="AtRestValue.Open"/>. <see cref="Plaintext"/> is set only when <see cref="Status"/> is
/// <see cref="AtRestOpenStatus.Opened"/>.
/// </summary>
public sealed class AtRestOpenResult
{
    private AtRestOpenResult(AtRestOpenStatus status, byte[]? plaintext, string reason)
    {
        Status = status;
        Plaintext = plaintext;
        Reason = reason;
    }

    /// <summary>What was found.</summary>
    public AtRestOpenStatus Status { get; }

    /// <summary>The plaintext when opened, otherwise null.</summary>
    public byte[]? Plaintext { get; }

    /// <summary>Why it was refused, or an empty string when opened.</summary>
    public string Reason { get; }

    /// <summary>True when <see cref="Status"/> is <see cref="AtRestOpenStatus.Opened"/>.</summary>
    public bool Succeeded => Status == AtRestOpenStatus.Opened;

    internal static AtRestOpenResult Opened(byte[] plaintext) => new AtRestOpenResult(AtRestOpenStatus.Opened, plaintext, string.Empty);

    internal static AtRestOpenResult Tampered() => new AtRestOpenResult(AtRestOpenStatus.Tampered, null, "The tag does not verify.");

    internal static AtRestOpenResult WrongVersion(byte version) => new AtRestOpenResult(AtRestOpenStatus.WrongVersion, null, $"Version {version} is not one this code reads (it reads {AtRestValue.Version}).");

    internal static AtRestOpenResult Malformed(string reason) => new AtRestOpenResult(AtRestOpenStatus.Malformed, null, reason);
}
