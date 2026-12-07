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
    public InMemoryDeviceKeyStore(TimeProvider clock)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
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
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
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
        // A sign and the disposal of its key never overlap: disposing a native key while another thread signs with
        // it isn't safe on every platform, and on Linux it failed with exceptions no catch could name
        // (bam.encryption#46). A sign that finds its key already retired reports KeyNotFound, as if it had lost the
        // lookup.
        lock (entry)
        {
            if (entry.Retired)
            {
                return Task.FromResult(DeviceKeyRequests.NotFound<DeviceKeySignature>(id));
            }
            byte[] der = entry.Key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            return Task.FromResult(DeviceKeyResult<DeviceKeySignature>.Success(new DeviceKeySignature { Id = id, Der = der }));
        }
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
    /// A stored key and its description. Signing with it and retiring it both lock the entry, so a key is disposed only
    /// when no sign is using it (bam.encryption#46).
    /// </summary>
    private sealed class Entry
    {
        public Entry(ECDsa key, DeviceKeyInfo info)
        {
            Key = key;
            Info = info;
        }

        public ECDsa Key { get; }

        public DeviceKeyInfo Info { get; }

        /// <summary>Gets whether the key was deleted and disposed. Read under the entry's lock.</summary>
        public bool Retired { get; private set; }

        /// <summary>Marks the key retired and disposes it, after any sign in progress finishes.</summary>
        public void Retire()
        {
            lock (this)
            {
                if (Retired)
                {
                    return;
                }
                Retired = true;
                Key.Dispose();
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
