namespace Bam.Encryption;

/// <summary>
/// Where the keys for <see cref="AtRestValue"/> come from. The host supplies it: on MAUI it is backed by
/// SecureStorage, on servers by named-key storage (<see cref="NamedKeyStorageAtRestKeySource"/>).
/// </summary>
/// <remarks>
/// Getting a key never creates one. A key that silently appears when the real one is missing seals values nothing
/// else can open (bam.encryption#30), so a missing key is reported and creating one is a separate, explicit call.
/// </remarks>
public interface IAtRestKeySource
{
    /// <summary>
    /// Returns the key stored under <paramref name="keyName"/>.
    /// </summary>
    /// <param name="keyName">The key's name.</param>
    /// <returns>The key, which the caller disposes, or null when there is no key by that name.</returns>
    AeadKey? GetKey(string keyName);

    /// <summary>
    /// Creates and stores a random key under <paramref name="keyName"/>, unless one is already there.
    /// </summary>
    /// <param name="keyName">The key's name.</param>
    /// <returns>True when a key was created; false when one already existed, which is left as it was.</returns>
    bool CreateKey(string keyName);
}
