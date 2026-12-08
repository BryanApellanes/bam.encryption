using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using X509PublicKey = System.Security.Cryptography.X509Certificates.PublicKey;

namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// An <see cref="X509SignatureGenerator"/> that signs through <see cref="IDeviceKeyStore.SignAsync"/>, so
/// <see cref="CertificateRequest.Create(X500DistinguishedName, X509SignatureGenerator, DateTimeOffset, DateTimeOffset, byte[])"/>
/// can issue a certificate with a key the code can't read, such as one held in a TPM, Secure Enclave or StrongBox
/// (bam.encryption#43). The algorithm is the device keys' only one: ECDSA over the named curve P-256 with SHA-256, the
/// signature DER (X9.62), and the <c>ecdsa-with-SHA256</c> algorithm identifier.
/// </summary>
/// <remarks>
/// <para>
/// <b>Blocking.</b> <see cref="X509SignatureGenerator.SignData"/> is synchronous and <see cref="IDeviceKeyStore.SignAsync"/>
/// is not, so the generator runs the store's call on the thread pool and blocks the calling thread until it finishes.
/// The store's own continuations then never need the caller's synchronization context. That does not make a UI thread
/// safe: a key whose <see cref="DeviceKeyInfo.Access"/> is not <see cref="DeviceKeyAccess.None"/> shows a user-presence
/// prompt, and on MAUI the prompt needs the very UI thread the call is blocking. So <see cref="SignData"/> refuses, with
/// <see cref="InvalidOperationException"/>, to sign with such a key on a thread that has a
/// <see cref="SynchronizationContext"/>; issue those certificates from a background thread (for example inside
/// <see cref="Task.Run(Action)"/>). A key with no access policy never prompts and may be used from any thread, though the
/// call still blocks for as long as the store takes.
/// </para>
/// <para>
/// <b>Failures.</b> Every store failure, cancellation included (whether the token was cancelled before the call or
/// during it), surfaces as <see cref="DeviceKeySigningException"/>, a <see cref="CryptographicException"/> that carries
/// the store's <see cref="DeviceKeyError"/>, because <see cref="CertificateRequest"/> has no other way to report it. The
/// generator also checks each signature against the key's public key before returning it, so a key re-created under the
/// same id, or a store that broke its contract, fails at issuance and not later when a chain is built.
/// </para>
/// <para>
/// <b>What device keys sign.</b> Device keys sign two kinds of bytes: <see cref="TaggedPayload"/> payloads, which begin
/// with a <c>BAM-</c> tag, and the DER <c>TBSCertificate</c> this generator is given, whose first byte is always
/// <c>0x30</c>. Neither can be read as the other; see <see cref="TaggedPayload"/>.
/// </para>
/// </remarks>
public sealed class DeviceKeySignatureGenerator : X509SignatureGenerator
{
    /// <summary>The object identifier of ecdsa-with-SHA256 (RFC 5758).</summary>
    public const string EcdsaWithSha256Oid = "1.2.840.10045.4.3.2";

    private const string EcPublicKeyOid = "1.2.840.10045.2.1";

    private readonly IDeviceKeyStore _store;
    private readonly DeviceKeyId _id;
    private readonly DeviceKeyAccess _access;
    private readonly byte[] _spki;
    private readonly string? _promptReason;
    private readonly CancellationToken _cancellationToken;

    /// <summary>Creates a generator that signs with the device key <paramref name="key"/> describes.</summary>
    /// <param name="store">The store that holds the key.</param>
    /// <param name="key">The key, as the store described it. The generator keeps its own copy of
    /// <see cref="DeviceKeyInfo.PublicKeySpki"/>, which becomes the generator's public key. Pass the
    /// <see cref="DeviceKeyInfo"/> the store returned (or use <see cref="ForKeyAsync"/>), not one built by hand: the
    /// UI-thread guard in <see cref="SignData"/> relies on its <see cref="DeviceKeyInfo.Access"/>, and a hand-built
    /// one defaults to <see cref="DeviceKeyAccess.None"/>.</param>
    /// <param name="promptReason">The reason shown if the key needs a user-presence prompt; optional.</param>
    /// <param name="cancellationToken">Bounds every signature the generator asks the store for.</param>
    /// <exception cref="ArgumentNullException"><paramref name="store"/> or <paramref name="key"/> is null.</exception>
    /// <exception cref="ArgumentException">The key's public key is not a P-256 EC key on the named curve.</exception>
    public DeviceKeySignatureGenerator(IDeviceKeyStore store, DeviceKeyInfo key, string? promptReason = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(key);
        byte[] spki = key.PublicKeySpki is null ? Array.Empty<byte>() : (byte[])key.PublicKeySpki.Clone();
        string? problem = SpkiProblem(spki);
        if (problem is not null)
        {
            throw new ArgumentException($"Device key '{key.Id.Scope}/{key.Id.Alias}' can't sign certificates: {problem}", nameof(key));
        }

        _store = store;
        _id = key.Id;
        _access = key.Access;
        _spki = spki;
        _promptReason = promptReason;
        _cancellationToken = cancellationToken;
    }

    /// <summary>Gets the device key the generator signs with.</summary>
    public DeviceKeyId KeyId => _id;

    /// <summary>
    /// Looks the key up in <paramref name="store"/> and creates a generator for it, so a caller that holds only the
    /// key's id doesn't have to.
    /// </summary>
    /// <param name="store">The store that holds the key.</param>
    /// <param name="id">The key's id.</param>
    /// <param name="promptReason">The reason shown if the key needs a user-presence prompt; optional.</param>
    /// <param name="cancellationToken">Bounds the lookup and every later signature.</param>
    /// <returns>The generator, or the store's failure; a key that isn't P-256 on the named curve is
    /// <see cref="DeviceKeyErrorCategory.InvalidRequest"/>.</returns>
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
    /// <returns>The DER ECDSA signature, checked against the key's public key.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="hashAlgorithm"/> is not SHA-256.</exception>
    /// <exception cref="InvalidOperationException">The key needs a user-presence prompt and the calling thread has a
    /// <see cref="SynchronizationContext"/>, so blocking it could deadlock the prompt.</exception>
    /// <exception cref="DeviceKeySigningException">The store refused or failed to sign, the signature was cancelled
    /// (<see cref="DeviceKeyErrorCategory.Cancelled"/>), or the signature doesn't verify against the key.</exception>
    public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm)
    {
        ArgumentNullException.ThrowIfNull(data);
        RequireSha256(hashAlgorithm);
        if (_access != DeviceKeyAccess.None && SynchronizationContext.Current is not null)
        {
            throw new InvalidOperationException($"Device key '{_id.Scope}/{_id.Alias}' needs a user-presence prompt ({_access}), and signing blocks this thread, which has a synchronization context (a UI thread?). Issue the certificate from a background thread.");
        }

        CancellationToken token = _cancellationToken;
        DeviceKeyResult<DeviceKeySignature> signed;
        try
        {
            signed = Task.Run(() => _store.SignAsync(_id, data, _promptReason, token)).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            throw new DeviceKeySigningException(_id, new DeviceKeyError(DeviceKeyErrorCategory.Cancelled, "The signature was cancelled."));
        }
        catch (OperationCanceledException ex)
        {
            // The generator's token wasn't cancelled, so the store cancelled something of its own (a timeout, say)
            // and threw instead of returning a failure: report it as the platform failure it is, not a cancelled prompt.
            throw new DeviceKeySigningException(_id, new DeviceKeyError(DeviceKeyErrorCategory.PlatformFailure, $"The store cancelled the signature itself ({ex.Message})."));
        }

        if (!signed.Succeeded || signed.Value is null)
        {
            DeviceKeyError error = signed.Error ?? new DeviceKeyError(DeviceKeyErrorCategory.PlatformFailure, "The store returned no signature.");
            throw new DeviceKeySigningException(_id, error);
        }

        byte[] der = signed.Value.Der;
        if (!Verifies(data, der))
        {
            throw new DeviceKeySigningException(_id, new DeviceKeyError(DeviceKeyErrorCategory.PlatformFailure, "The store's signature doesn't verify against the key's public key; the key may have been replaced under the same id."));
        }

        return der;
    }

    /// <summary>Builds the public key from the SubjectPublicKeyInfo the generator copied when it was created.</summary>
    /// <returns>The public key.</returns>
    protected override X509PublicKey BuildPublicKey()
    {
        return X509PublicKey.CreateFromSubjectPublicKeyInfo(_spki, out _);
    }

    private bool Verifies(byte[] data, byte[]? der)
    {
        if (der is null || der.Length == 0)
        {
            return false;
        }

        try
        {
            using ECDsa publicKey = ECDsa.Create();
            publicKey.ImportSubjectPublicKeyInfo(_spki, out _);
            return publicKey.VerifyData(data, der, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static void RequireSha256(HashAlgorithmName hashAlgorithm)
    {
        if (hashAlgorithm != HashAlgorithmName.SHA256)
        {
            throw new ArgumentOutOfRangeException(nameof(hashAlgorithm), hashAlgorithm.Name, "Device keys sign only with SHA-256 (ECDSA P-256).");
        }
    }

    // Reads the curve from the SubjectPublicKeyInfo itself rather than from a platform key's exported parameters, which
    // can carry no OID for an explicitly-parameterised curve and differ between platforms.
    private static string? SpkiProblem(byte[]? spki)
    {
        if (spki is null || spki.Length == 0)
        {
            return "it has no public key.";
        }

        try
        {
            AsnReader outer = new AsnReader(spki, AsnEncodingRules.DER);
            AsnReader info = outer.ReadSequence();
            if (outer.HasData)
            {
                return "its public key has trailing bytes.";
            }

            AsnReader algorithm = info.ReadSequence();
            string algorithmOid = algorithm.ReadObjectIdentifier();
            if (algorithmOid != EcPublicKeyOid)
            {
                return $"its public key is not an EC key ({algorithmOid}).";
            }

            if (!algorithm.HasData || algorithm.PeekTag() != Asn1Tag.ObjectIdentifier)
            {
                return $"its curve is given as explicit parameters, not the named curve {DeviceKeyAlgorithm.Curve}.";
            }

            string curveOid = algorithm.ReadObjectIdentifier();
            if (curveOid != DeviceKeyAlgorithm.CurveOid)
            {
                return $"its curve is not {DeviceKeyAlgorithm.Curve} ({curveOid}).";
            }

            using ECDsa ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
            return null;
        }
        catch (AsnContentException ex)
        {
            return $"its public key can't be read ({ex.Message}).";
        }
        catch (CryptographicException ex)
        {
            return $"its public key can't be read ({ex.Message}).";
        }
    }
}

/// <summary>
/// Thrown by <see cref="DeviceKeySignatureGenerator.SignData"/> when the device-key store refuses or fails to sign,
/// carrying the store's <see cref="DeviceKeyError"/> so a caller can tell a cancelled prompt from a missing key.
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
