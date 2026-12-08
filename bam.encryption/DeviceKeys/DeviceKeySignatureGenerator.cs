using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using X509PublicKey = System.Security.Cryptography.X509Certificates.PublicKey;

namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// An <see cref="X509SignatureGenerator"/> that signs through <see cref="IDeviceKeyStore.SignAsync"/>, so
/// <see cref="CertificateRequest.Create(X500DistinguishedName, X509SignatureGenerator, DateTimeOffset, DateTimeOffset, byte[])"/>
/// can issue a certificate with a key the code can't read, such as one held in a TPM, Secure Enclave or StrongBox
/// (bam.encryption#43). The algorithm is the device keys' only one: ECDSA over P-256 with SHA-256, the signature DER
/// (X9.62), and the <c>ecdsa-with-SHA256</c> algorithm identifier.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="X509SignatureGenerator.SignData"/> is synchronous and <see cref="IDeviceKeyStore.SignAsync"/> is not. The
/// generator bridges them by running the store's call on the thread pool and blocking on it there
/// (<c>Task.Run(...).GetAwaiter().GetResult()</c>). The store's continuation then never needs the caller's
/// synchronization context, so issuing a certificate from a UI thread (MAUI) can't deadlock. The call still blocks the
/// thread that issues the certificate for as long as the store takes, including any user-presence prompt, so issue
/// certificates off the UI thread when the key needs one. <see cref="CancellationToken"/> bounds the wait.
/// </para>
/// <para>
/// A store refusal (a missing key, a cancelled prompt, a platform failure) surfaces as
/// <see cref="DeviceKeySigningException"/>, a <see cref="CryptographicException"/> that carries the store's
/// <see cref="DeviceKeyError"/>, because <see cref="CertificateRequest"/> has no other way to report it.
/// </para>
/// </remarks>
public sealed class DeviceKeySignatureGenerator : X509SignatureGenerator
{
    /// <summary>The object identifier of ecdsa-with-SHA256 (RFC 5758).</summary>
    public const string EcdsaWithSha256Oid = "1.2.840.10045.4.3.2";

    private const string EcPublicKeyOid = "1.2.840.10045.2.1";

    private readonly IDeviceKeyStore _store;
    private readonly DeviceKeyInfo _key;
    private readonly string? _promptReason;
    private readonly CancellationToken _cancellationToken;

    /// <summary>Creates a generator that signs with the device key <paramref name="key"/> describes.</summary>
    /// <param name="store">The store that holds the key.</param>
    /// <param name="key">The key, as the store described it; its <see cref="DeviceKeyInfo.PublicKeySpki"/> becomes the generator's public key.</param>
    /// <param name="promptReason">The reason shown if the key needs a user-presence prompt; optional.</param>
    /// <param name="cancellationToken">Bounds every signature the generator asks the store for.</param>
    /// <exception cref="ArgumentNullException"><paramref name="store"/> or <paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">The key's public key is not a P-256 EC key.</exception>
    public DeviceKeySignatureGenerator(IDeviceKeyStore store, DeviceKeyInfo key, string? promptReason = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(key);
        string? problem = SpkiProblem(key.PublicKeySpki);
        if (problem is not null)
        {
            throw new ArgumentException($"Device key '{key.Id.Scope}/{key.Id.Alias}' can't sign certificates: {problem}", nameof(key));
        }

        _store = store;
        _key = key;
        _promptReason = promptReason;
        _cancellationToken = cancellationToken;
    }

    /// <summary>Gets the device key the generator signs with.</summary>
    public DeviceKeyId KeyId => _key.Id;

    /// <summary>
    /// Looks the key up in <paramref name="store"/> and creates a generator for it, so a caller that holds only the
    /// key's id doesn't have to.
    /// </summary>
    /// <param name="store">The store that holds the key.</param>
    /// <param name="id">The key's id.</param>
    /// <param name="promptReason">The reason shown if the key needs a user-presence prompt; optional.</param>
    /// <param name="cancellationToken">Bounds the lookup and every later signature.</param>
    /// <returns>The generator, or the store's failure; a key that isn't P-256 is <see cref="DeviceKeyErrorCategory.InvalidRequest"/>.</returns>
    public static async Task<DeviceKeyResult<DeviceKeySignatureGenerator>> ForKeyAsync(IDeviceKeyStore store, DeviceKeyId id, string? promptReason = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(id);
        DeviceKeyResult<DeviceKeyInfo> found = await store.GetAsync(id, cancellationToken).ConfigureAwait(false);
        if (!found.Succeeded || found.Value is null)
        {
            DeviceKeyError error = found.Error ?? new DeviceKeyError(DeviceKeyErrorCategory.PlatformFailure, "The store returned no key.");
            return DeviceKeyResult<DeviceKeySignatureGenerator>.Failure(error.Category, error.Message);
        }

        string? problem = SpkiProblem(found.Value.PublicKeySpki);
        if (problem is not null)
        {
            return DeviceKeyResult<DeviceKeySignatureGenerator>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"Device key '{id.Scope}/{id.Alias}' can't sign certificates: {problem}");
        }

        return DeviceKeyResult<DeviceKeySignatureGenerator>.Success(new DeviceKeySignatureGenerator(store, found.Value, promptReason, cancellationToken));
    }

    /// <summary>Returns the DER <c>AlgorithmIdentifier</c> for ecdsa-with-SHA256, which has no parameters.</summary>
    /// <param name="hashAlgorithm">Must be <see cref="HashAlgorithmName.SHA256"/>.</param>
    /// <returns>The encoded identifier.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="hashAlgorithm"/> is not SHA-256.</exception>
    public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm)
    {
        RequireSha256(hashAlgorithm);
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(EcdsaWithSha256Oid);
        }

        return writer.Encode();
    }

    /// <summary>
    /// Signs <paramref name="data"/> (the certificate's to-be-signed bytes) with the device key, through the store.
    /// The store hashes it with SHA-256; the private key never leaves the store.
    /// </summary>
    /// <param name="data">The bytes to sign.</param>
    /// <param name="hashAlgorithm">Must be <see cref="HashAlgorithmName.SHA256"/>.</param>
    /// <returns>The DER ECDSA signature.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="hashAlgorithm"/> is not SHA-256.</exception>
    /// <exception cref="DeviceKeySigningException">The store refused to sign.</exception>
    /// <exception cref="OperationCanceledException">The generator's cancellation token was cancelled.</exception>
    public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        RequireSha256(hashAlgorithm);
        CancellationToken token = _cancellationToken;
        DeviceKeyResult<DeviceKeySignature> signed = Task.Run(() => _store.SignAsync(_key.Id, data, _promptReason, token), token).GetAwaiter().GetResult();
        if (!signed.Succeeded || signed.Value is null)
        {
            DeviceKeyError error = signed.Error ?? new DeviceKeyError(DeviceKeyErrorCategory.PlatformFailure, "The store returned no signature.");
            throw new DeviceKeySigningException(_key.Id, error);
        }

        return signed.Value.Der;
    }

    /// <summary>Builds the public key from the store's SubjectPublicKeyInfo.</summary>
    /// <returns>The public key.</returns>
    protected override X509PublicKey BuildPublicKey()
    {
        return X509PublicKey.CreateFromSubjectPublicKeyInfo(_key.PublicKeySpki, out _);
    }

    private static void RequireSha256(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm != HashAlgorithmName.SHA256)
        {
            throw new ArgumentOutOfRangeException(nameof(hashAlgorithm), hashAlgorithm.Name, "Device keys sign only with SHA-256 (ECDSA P-256).");
        }
    }

    private static string? SpkiProblem(byte[]? spki)
    {
        if (spki is null || spki.Length == 0)
        {
            return "it has no public key.";
        }

        try
        {
            X509PublicKey publicKey = X509PublicKey.CreateFromSubjectPublicKeyInfo(spki, out int read);
            if (read != spki.Length)
            {
                return "its public key has trailing bytes.";
            }

            if (publicKey.Oid.Value != EcPublicKeyOid)
            {
                return $"its public key is not an EC key ({publicKey.Oid.Value}).";
            }

            using ECDsa? ecdsa = publicKey.GetECDsaPublicKey();
            ECParameters parameters = ecdsa!.ExportParameters(false);
            if (parameters.Curve.Oid.Value != DeviceKeyAlgorithm.CurveOid)
            {
                return $"its curve is not {DeviceKeyAlgorithm.Curve} ({parameters.Curve.Oid.Value ?? parameters.Curve.Oid.FriendlyName}).";
            }

            return null;
        }
        catch (CryptographicException ex)
        {
            return $"its public key can't be read ({ex.Message}).";
        }
    }
}

/// <summary>
/// Thrown by <see cref="DeviceKeySignatureGenerator.SignData"/> when the device-key store refuses to sign, carrying the
/// store's <see cref="DeviceKeyError"/> so a caller can tell a cancelled prompt from a missing key.
/// </summary>
public sealed class DeviceKeySigningException : CryptographicException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="keyId">The key that didn't sign.</param>
    /// <param name="error">The store's reason.</param>
    public DeviceKeySigningException(DeviceKeyId keyId, DeviceKeyError error)
        : base($"Device key '{keyId.Scope}/{keyId.Alias}' did not sign ({error.Category}): {error.Message}")
    {
        KeyId = keyId;
        Error = error;
    }

    /// <summary>Gets the key that didn't sign.</summary>
    public DeviceKeyId KeyId { get; }

    /// <summary>Gets the store's reason.</summary>
    public DeviceKeyError Error { get; }
}
