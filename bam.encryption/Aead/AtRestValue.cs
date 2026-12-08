using System.Security.Cryptography;

namespace Bam.Encryption;

/// <summary>
/// Seals values for storage with AES-256-GCM (bam.encryption#37): a random nonce for every value, associated data
/// that names where the value belongs, and a versioned format. Use this, not <see cref="AesKey"/>, for data at rest.
/// </summary>
/// <remarks>
/// <para>Format, version 1: <c>version(1) || nonce(12) || ciphertext || tag(16)</c>. The version byte is
/// authenticated too: the GCM associated data is the version byte followed by the caller's associated data, so a
/// value can't be relabelled as another version without failing to open.</para>
/// <para>Associated data should name the value's place, for example the table, the record id and the field. A value
/// copied into another record then opens as <see cref="AtRestOpenStatus.Tampered"/>.</para>
/// <para>The nonce is 12 random bytes from <see cref="RandomNumberGenerator"/>, never a counter, so processes that
/// share a key need no coordination. The price is a limit: keep each key to about 2^32 values
/// (<see cref="ValuesPerKey"/>), after which the chance of a repeated nonce stops being negligible. Rotate the key
/// before then.</para>
/// <para>Keys come from the host, through <see cref="IAtRestKeySource"/>; nothing here creates one.</para>
/// </remarks>
public static class AtRestValue
{
    /// <summary>The format version <see cref="Seal"/> writes and <see cref="Open"/> reads.</summary>
    public const byte Version = 1;

    /// <summary>The bytes before the ciphertext: the version and the nonce.</summary>
    public const int HeaderLength = 1 + AeadKey.NonceLength;

    /// <summary>The shortest sealed value: a header and a tag around an empty plaintext.</summary>
    public const int MinimumLength = HeaderLength + AeadKey.TagLength;

    /// <summary>About how many values one key should seal: 2^32, the usual bound for random 96-bit nonces.</summary>
    public const long ValuesPerKey = 1L << 32;

    /// <summary>
    /// Seals a value under a fresh random nonce.
    /// </summary>
    /// <param name="key">The key, from the host's <see cref="IAtRestKeySource"/>.</param>
    /// <param name="plaintext">The value; may be empty.</param>
    /// <param name="associatedData">Where the value belongs, for example table, record id and field; may be empty,
    /// but then a value can be moved between records unnoticed.</param>
    /// <returns><c>version || nonce || ciphertext || tag</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The key was disposed.</exception>
    public static byte[] Seal(AeadKey key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        Span<byte> nonce = stackalloc byte[AeadKey.NonceLength];
        RandomNumberGenerator.Fill(nonce);
        return Seal(key, nonce, plaintext, associatedData);
    }

    /// <summary>
    /// Seals with a given nonce. Only known-answer tests call this: a nonce must never repeat under one key.
    /// </summary>
    internal static byte[] Seal(AeadKey key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] authenticated = Authenticated(associatedData);
        byte[] sealedData = key.Seal(nonce, plaintext, authenticated);
        byte[] value = new byte[HeaderLength + sealedData.Length];
        value[0] = Version;
        nonce.CopyTo(value.AsSpan(1, AeadKey.NonceLength));
        sealedData.CopyTo(value.AsSpan(HeaderLength));
        return value;
    }

    /// <summary>
    /// Opens a sealed value. Never throws for bad input and never returns anything but the verified plaintext.
    /// </summary>
    /// <param name="key">The key it was sealed with.</param>
    /// <param name="value">The sealed value, as <see cref="Seal(AeadKey, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
    /// returned it.</param>
    /// <param name="associatedData">The associated data it was sealed with.</param>
    /// <returns><see cref="AtRestOpenStatus.Opened"/> with the plaintext; <see cref="AtRestOpenStatus.WrongVersion"/>
    /// for a version this code doesn't read; <see cref="AtRestOpenStatus.Malformed"/> for an empty value or one
    /// shorter than <see cref="MinimumLength"/>; or <see cref="AtRestOpenStatus.Tampered"/> when the tag doesn't
    /// verify (a changed byte, the wrong key, or the wrong associated data).</returns>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The key was disposed.</exception>
    public static AtRestOpenResult Open(AeadKey key, ReadOnlySpan<byte> value, ReadOnlySpan<byte> associatedData)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (value.Length == 0)
        {
            return AtRestOpenResult.Malformed("The value is empty.");
        }
        if (value[0] != Version)
        {
            return AtRestOpenResult.WrongVersion(value[0]);
        }
        if (value.Length < MinimumLength)
        {
            return AtRestOpenResult.Malformed($"The value is {value.Length} bytes, shorter than the {MinimumLength} a version {Version} value needs.");
        }
        AeadOpenResult opened = key.Open(value.Slice(1, AeadKey.NonceLength), value.Slice(HeaderLength), Authenticated(associatedData));
        return opened.Status switch
        {
            AeadOpenStatus.Opened => AtRestOpenResult.Opened(opened.Plaintext!),
            AeadOpenStatus.Tampered => AtRestOpenResult.Tampered(),
            _ => AtRestOpenResult.Malformed(opened.Reason),
        };
    }

    private static byte[] Authenticated(ReadOnlySpan<byte> associatedData)
    {
        byte[] authenticated = new byte[1 + associatedData.Length];
        authenticated[0] = Version;
        associatedData.CopyTo(authenticated.AsSpan(1));
        return authenticated;
    }
}
