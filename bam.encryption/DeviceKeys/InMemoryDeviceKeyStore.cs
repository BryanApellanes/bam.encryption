using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// A device-key store that keeps keys in process memory and forgets them when disposed. Protection is
/// <see cref="DeviceKeyProtection.Software"/> and the only access policy is <see cref="DeviceKeyAccess.None"/>: there
/// is no prompt to enforce anything stronger. Callers must opt in with
/// <c>MinimumProtection = DeviceKeyProtection.Software</c>. Use it for tests and for demo pages scoped to a single
/// visit, never to hold a key someone depends on.
/// </summary>
public sealed class InMemoryDeviceKeyStore : IDeviceKeyStore, IDisposable
{
    private static readonly IReadOnlyList<DeviceKeyAccess> Supported = Array.AsReadOnly(new[] { DeviceKeyAccess.None });

    private readonly ConcurrentDictionary<DeviceKeyId, Entry> _keys = new ConcurrentDictionary<DeviceKeyId, Entry>();

    private readonly TimeProvider _clock;

    private readonly Func<ECDsa> _keyFactory;

    private volatile bool _disposed;

    /// <summary>
    /// Creates an empty store that uses the system clock.
    /// </summary>
    public InMemoryDeviceKeyStore() : this(TimeProvider.System)
    {
    }

    /// <summary>
    /// Creates an empty store.
    /// </summary>
    /// <param name="clock">The clock that stamps <see cref="DeviceKeyInfo.CreatedUtc"/>.</param>
    public InMemoryDeviceKeyStore(TimeProvider clock) : this(clock, () => ECDsa.Create(ECCurve.NamedCurves.nistP256))
    {
    }

    /// <summary>
    /// Creates an empty store whose keys come from <paramref name="keyFactory"/>, so a test can hand it a key that
    /// pauses while signing (bam.encryption#46).
    /// </summary>
    /// <param name="clock">The clock that stamps <see cref="DeviceKeyInfo.CreatedUtc"/>.</param>
    /// <param name="keyFactory">Makes a new P-256 key for each create.</param>
    internal InMemoryDeviceKeyStore(TimeProvider clock, Func<ECDsa> keyFactory)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _keyFactory = keyFactory ?? throw new ArgumentNullException(nameof(keyFactory));
    }

    /// <inheritdoc />
    public Task<DeviceKeyCapabilities> GetCapabilitiesAsync(CancellationToken cancellationToken = default)
    {
        return Task.FromResult(new DeviceKeyCapabilities
        {
            IsSupported = !_disposed,
            Protection = DeviceKeyProtection.Software,
            SupportedAccess = Supported,
            SupportsAttestation = false,
            Reason = _disposed ? "The store has been disposed." : null,
        });
    }

    /// <inheritdoc />
    public Task<DeviceKeyResult<DeviceKeyInfo>> CreateAsync(DeviceKeyCreateRequest request, CancellationToken cancellationToken = default)
    {
        DeviceKeyResult<DeviceKeyInfo>? refused = DeviceKeyRequests.CheckCreate<DeviceKeyInfo>(request, Supported, DeviceKeyProtection.Software, cancellationToken, _disposed);
        if (refused != null)
        {
            return Task.FromResult(refused);
        }
        DeviceKeyId id = new DeviceKeyId(request.Scope, request.Alias ?? DeviceKeyId.NewAlias());
        ECDsa key = _keyFactory();
        DeviceKeyInfo info = CanonicalSpki.Describe(id, key.ExportSubjectPublicKeyInfo(), _clock.GetUtcNow(), DeviceKeyProtection.Software, request.Access);
        if (!_keys.TryAdd(id, new Entry(key, info)))
        {
            key.Dispose();
            return Task.FromResult(DeviceKeyResult<DeviceKeyInfo>.Failure(DeviceKeyErrorCategory.AlreadyExists, $"A key '{id.Alias}' already exists in scope '{id.Scope}'."));
        }
        return Task.FromResult(DeviceKeyResult<DeviceKeyInfo>.Success(CopyOf(info)));
    }

    /// <inheritdoc />
    public Task<DeviceKeyResult<DeviceKeySignature>> SignAsync(DeviceKeyId id, byte[] data, string? promptReason = null, CancellationToken cancellationToken = default)
    {
        DeviceKeyResult<DeviceKeySignature>? refused = DeviceKeyRequests.CheckSign<DeviceKeySignature>(id, data, cancellationToken, _disposed);
        if (refused != null)
        {
            return Task.FromResult(refused);
        }
        if (!_keys.TryGetValue(id, out Entry? entry))
        {
            return Task.FromResult(DeviceKeyRequests.NotFound<DeviceKeySignature>(id));
        }
        return Task.FromResult(entry.Sign(id, data));
    }

    /// <inheritdoc />
    public Task<DeviceKeyResult<DeviceKeyInfo>> GetAsync(DeviceKeyId id, CancellationToken cancellationToken = default)
    {
        DeviceKeyResult<DeviceKeyInfo>? refused = DeviceKeyRequests.CheckId<DeviceKeyInfo>(id, cancellationToken, _disposed);
        if (refused != null)
        {
            return Task.FromResult(refused);
        }
        return Task.FromResult(_keys.TryGetValue(id, out Entry? entry)
            ? DeviceKeyResult<DeviceKeyInfo>.Success(CopyOf(entry.Info))
            : DeviceKeyRequests.NotFound<DeviceKeyInfo>(id));
    }

    /// <inheritdoc />
    public Task<DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>>> ListAsync(string scope, CancellationToken cancellationToken = default)
    {
        DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>>? refused = DeviceKeyRequests.CheckScope<IReadOnlyList<DeviceKeyInfo>>(scope, cancellationToken, _disposed);
        if (refused != null)
        {
            return Task.FromResult(refused);
        }
        List<DeviceKeyInfo> keys = _keys.Values
            .Select(entry => entry.Info)
            .Where(info => info.Id.Scope.Equals(scope, StringComparison.Ordinal))
            .OrderBy(info => info.CreatedUtc)
            .ThenBy(info => info.Id.Alias, StringComparer.Ordinal)
            .Select(CopyOf)
            .ToList();
        return Task.FromResult(DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>>.Success(keys));
    }

    /// <inheritdoc />
    public Task<DeviceKeyResult<bool>> DeleteAsync(DeviceKeyId id, CancellationToken cancellationToken = default)
    {
        DeviceKeyResult<bool>? refused = DeviceKeyRequests.CheckId<bool>(id, cancellationToken, _disposed);
        if (refused != null)
        {
            return Task.FromResult(refused);
        }
        if (_keys.TryRemove(id, out Entry? entry))
        {
            entry.Retire();
            return Task.FromResult(DeviceKeyResult<bool>.Success(true));
        }
        return Task.FromResult(DeviceKeyResult<bool>.Success(false));
    }

    /// <summary>
    /// Forgets every key.
    /// </summary>
    public void Dispose()
    {
        _disposed = true;
        foreach (DeviceKeyId id in _keys.Keys.ToList())
        {
            if (_keys.TryRemove(id, out Entry? entry))
            {
                entry.Retire();
            }
        }
    }

    /// <summary>
    /// A stored key and its description. Signing with the key and retiring it take the same lock, so a sign and the
    /// disposal of its key never overlap (bam.encryption#46): disposing a native key while another thread signs with
    /// it isn't safe on every platform, and on Linux it failed with exceptions no catch could name.
    /// </summary>
    private sealed class Entry
    {
        private readonly Lock _gate = new Lock();
        private readonly ECDsa _key;
        private bool _retired;

        public Entry(ECDsa key, DeviceKeyInfo info)
        {
            _key = key;
            Info = info;
        }

        public DeviceKeyInfo Info { get; }

        /// <summary>
        /// Signs <paramref name="data"/>. A sign that finds the key already retired reports
        /// <see cref="DeviceKeyErrorCategory.KeyNotFound"/>, as if it had lost the lookup; a key that fails to sign
        /// reports <see cref="DeviceKeyErrorCategory.PlatformFailure"/>, as the TPM store does.
        /// </summary>
        public DeviceKeyResult<DeviceKeySignature> Sign(DeviceKeyId id, byte[] data)
        {
            lock (_gate)
            {
                if (_retired)
                {
                    return DeviceKeyRequests.NotFound<DeviceKeySignature>(id);
                }
                try
                {
                    byte[] der = _key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
                    return DeviceKeyResult<DeviceKeySignature>.Success(new DeviceKeySignature { Id = id, Der = der });
                }
                catch (CryptographicException ex)
                {
                    return DeviceKeyResult<DeviceKeySignature>.Failure(DeviceKeyErrorCategory.PlatformFailure, $"The key did not sign: {ex.Message}");
                }
            }
        }

        /// <summary>Marks the key retired and disposes it, once any sign in progress has finished.</summary>
        public void Retire()
        {
            lock (_gate)
            {
                if (_retired)
                {
                    return;
                }
                _retired = true;
                _key.Dispose();
            }
        }
    }

    /// <summary>
    /// A copy of a stored description, so a caller that changes the returned <see cref="DeviceKeyInfo.PublicKeySpki"/>
    /// bytes can't change what the store reports to the next caller.
    /// </summary>
    private static DeviceKeyInfo CopyOf(DeviceKeyInfo info)
    {
        return new DeviceKeyInfo
        {
            Id = info.Id,
            PublicKeySpki = (byte[])info.PublicKeySpki.Clone(),
            Fingerprint = info.Fingerprint,
            CreatedUtc = info.CreatedUtc,
            Protection = info.Protection,
            Access = info.Access,
            Attestation = info.Attestation,
        };
    }
}
