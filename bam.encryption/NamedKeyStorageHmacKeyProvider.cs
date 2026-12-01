using System.Security.Cryptography;

namespace Bam.Encryption;

/// <summary>
/// An <see cref="IHmacKeyProvider"/> that persists named HMAC keys in a host-chosen <see cref="INamedKeyStorage"/>
/// instead of the OS user's Bam profile.
/// </summary>
/// <remarks>
/// bam.storage names an opaque store's files with these keys (<c>OpaqueFsKeyValuePairStorage</c>), so the keys have
/// to live with the store. With <see cref="HmacKeyProvider"/> they live in <c>~/.bam/vaults</c>, and a data root read
/// under another user or container home can't find its own entries (bam.encryption#11). A host that keeps its stores
/// under one data directory binds this provider over a <see cref="FileNamedKeyStorage"/> in that directory. A named
/// key is 256 bits, created on first request and returned unchanged by every instance over the same storage.
/// </remarks>
public sealed class NamedKeyStorageHmacKeyProvider : IHmacKeyProvider
{
    /// <summary>The prefix of the stored key names, so HMAC keys never collide with the storage's other keys.</summary>
    public const string KeyNamePrefix = "hmac-key-";

    /// <summary>The length of a key in bytes (256 bits).</summary>
    public const int KeyLength = 32;

    private readonly INamedKeyStorage _storage;
    private readonly object _sync = new object();

    /// <summary>Creates the provider over <paramref name="storage"/>.</summary>
    /// <param name="storage">Where the keys are persisted.</param>
    public NamedKeyStorageHmacKeyProvider(INamedKeyStorage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        _storage = storage;
    }

    /// <inheritdoc />
    public byte[] GetNewHmacKey()
    {
        return RandomNumberGenerator.GetBytes(KeyLength);
    }

    /// <summary>
    /// Returns the key stored under <paramref name="name"/>, creating and persisting a new one the first time.
    /// </summary>
    /// <param name="name">The key's name.</param>
    /// <returns>The 256-bit key.</returns>
    /// <exception cref="InvalidOperationException">A new key could not be persisted, or the stored key has the wrong length.</exception>
    public byte[] GetNamedHmacKey(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        string keyName = KeyNamePrefix + name;
        lock (_sync)
        {
            byte[]? existing = _storage.GetNamedKey(keyName);
            if (existing is { Length: > 0 })
            {
                if (existing.Length != KeyLength)
                {
                    // A truncated or foreign entry would silently rename every file the store writes from here on.
                    throw new InvalidOperationException($"The stored HMAC key '{name}' is {existing.Length} bytes, not {KeyLength}; restore it rather than replacing it.");
                }

                return existing;
            }

            byte[] created = GetNewHmacKey();
            if (!_storage.SaveNamedKey(keyName, created))
            {
                throw new InvalidOperationException($"The HMAC key '{name}' could not be persisted.");
            }

            return created;
        }
    }
}
