using System.Collections.Concurrent;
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
/// key is 256 bits, created on first request and kept in memory after its first good read, since bam.storage asks for it
/// on every store operation.
/// <para>
/// Bind one instance per storage. First creation is coordinated within an instance only: <see cref="INamedKeyStorage"/>
/// has no create-if-absent operation, so a concurrent first request from another instance or process can create a
/// competing key, and whichever save lands last is the one that persists.
/// </para>
/// </remarks>
public sealed class NamedKeyStorageHmacKeyProvider : IHmacKeyProvider
{
    /// <summary>The prefix of the stored key names, so HMAC keys never collide with the storage's other keys.</summary>
    public const string KeyNamePrefix = "hmac-key-";

    /// <summary>The length of a key in bytes (256 bits).</summary>
    public const int KeyLength = 32;

    private readonly INamedKeyStorage _storage;
    private readonly object _sync = new object();
    private readonly ConcurrentDictionary<string, byte[]> _keys = new ConcurrentDictionary<string, byte[]>(StringComparer.Ordinal);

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
    /// <exception cref="InvalidOperationException">
    /// A new key could not be persisted, or the stored entry isn't 32 bytes (an empty entry included).
    /// </exception>
    public byte[] GetNamedHmacKey(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (_keys.TryGetValue(name, out byte[]? known))
        {
            return (byte[])known.Clone();
        }

        string keyName = KeyNamePrefix + name;
        lock (_sync)
        {
            byte[]? existing = _storage.GetNamedKey(keyName);
            byte[] key;
            if (existing is not null)
            {
                if (existing.Length != KeyLength)
                {
                    // Any entry that exists is the store's key, damaged or not: an empty, truncated or foreign one is
                    // refused and left for the operator to restore, since a new key would rename every file the store
                    // writes from here on and orphan the rest.
                    throw new InvalidOperationException($"The stored HMAC key '{name}' is {existing.Length} bytes, not {KeyLength}; restore it rather than replacing it.");
                }

                key = existing;
            }
            else
            {
                key = GetNewHmacKey();
                if (!_storage.SaveNamedKey(keyName, key))
                {
                    throw new InvalidOperationException($"The HMAC key '{name}' could not be persisted.");
                }
            }

            _keys[name] = (byte[])key.Clone();
            return key;
        }
    }
}
