using System.Security.Cryptography;

namespace Bam.Encryption;

/// <summary>
/// An <see cref="IAtRestKeySource"/> over <see cref="INamedKeyStorage"/>, for servers. Keys are stored under
/// <see cref="KeyNamePrefix"/> plus the name, so they never collide with the storage's other keys.
/// </summary>
/// <remarks>
/// <see cref="CreateKey"/> checks and saves under a lock, which makes it safe within one instance.
/// <see cref="INamedKeyStorage"/> has no create-if-absent, so two processes creating the same name at once could
/// each save a key, and the values one sealed would then not open. Create keys as a deployment step, from one place,
/// not lazily from every process that seals.
/// <para>Arrays returned by <see cref="INamedKeyStorage.GetNamedKey"/> and given to
/// <see cref="INamedKeyStorage.SaveNamedKey"/> may be the storage's own (an in-memory storage can keep the reference),
/// so this class never clears them: clearing one would wipe the stored key.</para>
/// </remarks>
public sealed class NamedKeyStorageAtRestKeySource : IAtRestKeySource
{
    /// <summary>The prefix of the stored key names.</summary>
    public const string KeyNamePrefix = "at-rest-key-";

    private readonly INamedKeyStorage _storage;
    private readonly object _sync = new object();

    /// <summary>Creates the source over <paramref name="storage"/>.</summary>
    /// <param name="storage">Where the keys are persisted.</param>
    /// <exception cref="ArgumentNullException"><paramref name="storage"/> is null.</exception>
    public NamedKeyStorageAtRestKeySource(INamedKeyStorage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        _storage = storage;
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException"><paramref name="keyName"/> is null, empty or white space.</exception>
    /// <exception cref="InvalidOperationException">The stored entry isn't 32 bytes. It is left for the operator to
    /// restore: replacing it would leave every value sealed with the real key unopenable.</exception>
    public AeadKey? GetKey(string keyName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        byte[]? stored = _storage.GetNamedKey(KeyNamePrefix + keyName);
        if (stored is null)
        {
            return null;
        }
        if (stored.Length != AeadKey.KeyLength)
        {
            throw new InvalidOperationException($"The stored at-rest key '{keyName}' is {stored.Length} bytes, not {AeadKey.KeyLength}; restore it rather than replacing it.");
        }
        // AeadKey copies the bytes. The array itself may be the storage's own, so it is never cleared here.
        return new AeadKey(stored);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException"><paramref name="keyName"/> is null, empty or white space.</exception>
    /// <exception cref="InvalidOperationException">The new key could not be persisted.</exception>
    public bool CreateKey(string keyName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        string storedName = KeyNamePrefix + keyName;
        lock (_sync)
        {
            if (_storage.GetNamedKey(storedName) is not null)
            {
                return false;
            }
            // Handed over: the storage may keep this very array, so it is not cleared afterwards.
            byte[] key = RandomNumberGenerator.GetBytes(AeadKey.KeyLength);
            if (!_storage.SaveNamedKey(storedName, key))
            {
                throw new InvalidOperationException($"The at-rest key '{keyName}' could not be persisted.");
            }
            return true;
        }
    }
}
