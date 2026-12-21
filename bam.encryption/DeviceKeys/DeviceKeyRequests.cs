namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// The request checks every <see cref="IDeviceKeyStore"/> makes before doing anything, so all stores, in this assembly
/// and outside it (the native stores in bam.maui), refuse the same requests with the same categories. Each check returns
/// null when the request may proceed, and otherwise the failure the store returns as is. Every check refuses first a
/// cancelled token (<see cref="DeviceKeyErrorCategory.Cancelled"/>) and then a disposed store
/// (<see cref="DeviceKeyErrorCategory.NotSupported"/>).
/// </summary>
public static class DeviceKeyRequests
{
    /// <summary>
    /// Checks a create request. After the common checks, it refuses as <see cref="DeviceKeyErrorCategory.InvalidRequest"/>
    /// a missing request, a scope or alias that isn't a valid name (<see cref="DeviceKeyId.IsValidName"/>; a null alias is
    /// allowed and means generate one), and an undefined access or protection value. It refuses as
    /// <see cref="DeviceKeyErrorCategory.NotSupported"/> an access the store can't enforce and a minimum protection
    /// above the store's.
    /// </summary>
    /// <typeparam name="T">The result type of the store operation.</typeparam>
    /// <param name="request">The create request.</param>
    /// <param name="supported">The access policies this store can enforce.</param>
    /// <param name="protection">The protection this store gives its keys.</param>
    /// <param name="cancellationToken">The operation's cancellation token.</param>
    /// <param name="disposed">Whether the store has been disposed.</param>
    /// <returns>Null when the request may proceed; otherwise the failure to return.</returns>
    public static DeviceKeyResult<T>? CheckCreate<T>(DeviceKeyCreateRequest? request, IReadOnlyList<DeviceKeyAccess> supported, DeviceKeyProtection protection, CancellationToken cancellationToken, bool disposed)
    {
        DeviceKeyResult<T>? common = CheckCommon<T>(cancellationToken, disposed);
        if (common != null)
        {
            return common;
        }
        if (request == null)
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.InvalidRequest, "No create request was given.");
        }
        if (!DeviceKeyId.IsValidName(request.Scope))
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"'{request.Scope}' is not a valid scope.");
        }
        if (request.Alias != null && !DeviceKeyId.IsValidName(request.Alias))
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"'{request.Alias}' is not a valid alias.");
        }
        if (!Enum.IsDefined(request.Access))
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"'{request.Access}' is not an access policy.");
        }
        if (!supported.Contains(request.Access))
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.NotSupported, $"This store cannot enforce access '{request.Access}'.");
        }
        if (!Enum.IsDefined(request.MinimumProtection))
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"'{request.MinimumProtection}' is not a protection level.");
        }
        if (request.MinimumProtection > protection)
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.NotSupported, $"This store gives {protection} protection; the request needs at least {request.MinimumProtection}.");
        }
        return null;
    }

    /// <summary>
    /// Checks a sign request: the key id as <see cref="CheckId{T}"/> does, then refuses empty or missing data as
    /// <see cref="DeviceKeyErrorCategory.InvalidRequest"/>.
    /// </summary>
    /// <typeparam name="T">The result type of the store operation.</typeparam>
    /// <param name="id">The key to sign with.</param>
    /// <param name="data">The bytes to sign.</param>
    /// <param name="cancellationToken">The operation's cancellation token.</param>
    /// <param name="disposed">Whether the store has been disposed.</param>
    /// <returns>Null when the request may proceed; otherwise the failure to return.</returns>
    public static DeviceKeyResult<T>? CheckSign<T>(DeviceKeyId? id, byte[]? data, CancellationToken cancellationToken, bool disposed)
    {
        DeviceKeyResult<T>? checkedId = CheckId<T>(id, cancellationToken, disposed);
        if (checkedId != null)
        {
            return checkedId;
        }
        if (data == null || data.Length == 0)
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.InvalidRequest, "There is nothing to sign.");
        }
        return null;
    }

    /// <summary>
    /// Checks a request naming one key. After the common checks, it refuses a missing or invalid id
    /// (<see cref="DeviceKeyId.IsValid"/>) as <see cref="DeviceKeyErrorCategory.InvalidRequest"/>.
    /// </summary>
    /// <typeparam name="T">The result type of the store operation.</typeparam>
    /// <param name="id">The key the request names.</param>
    /// <param name="cancellationToken">The operation's cancellation token.</param>
    /// <param name="disposed">Whether the store has been disposed.</param>
    /// <returns>Null when the request may proceed; otherwise the failure to return.</returns>
    public static DeviceKeyResult<T>? CheckId<T>(DeviceKeyId? id, CancellationToken cancellationToken, bool disposed)
    {
        DeviceKeyResult<T>? common = CheckCommon<T>(cancellationToken, disposed);
        if (common != null)
        {
            return common;
        }
        if (id == null || !id.IsValid)
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.InvalidRequest, "The key id is not valid.");
        }
        return null;
    }

    /// <summary>
    /// Checks a request naming a scope, such as a listing. After the common checks, it refuses a scope that isn't a valid
    /// name as <see cref="DeviceKeyErrorCategory.InvalidRequest"/>.
    /// </summary>
    /// <typeparam name="T">The result type of the store operation.</typeparam>
    /// <param name="scope">The scope the request names.</param>
    /// <param name="cancellationToken">The operation's cancellation token.</param>
    /// <param name="disposed">Whether the store has been disposed.</param>
    /// <returns>Null when the request may proceed; otherwise the failure to return.</returns>
    public static DeviceKeyResult<T>? CheckScope<T>(string? scope, CancellationToken cancellationToken, bool disposed)
    {
        DeviceKeyResult<T>? common = CheckCommon<T>(cancellationToken, disposed);
        if (common != null)
        {
            return common;
        }
        if (!DeviceKeyId.IsValidName(scope))
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"'{scope}' is not a valid scope.");
        }
        return null;
    }

    /// <summary>The <see cref="DeviceKeyErrorCategory.KeyNotFound"/> failure a store returns when it holds no key with this id.</summary>
    /// <typeparam name="T">The result type of the store operation.</typeparam>
    /// <param name="id">The key that wasn't found.</param>
    /// <returns>The failure, naming the alias and scope.</returns>
    public static DeviceKeyResult<T> NotFound<T>(DeviceKeyId id)
    {
        return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.KeyNotFound, $"No key '{id.Alias}' in scope '{id.Scope}'.");
    }

    private static DeviceKeyResult<T>? CheckCommon<T>(CancellationToken cancellationToken, bool disposed)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.Cancelled, "The operation was cancelled.");
        }
        if (disposed)
        {
            return DeviceKeyResult<T>.Failure(DeviceKeyErrorCategory.NotSupported, "The store has been disposed.");
        }
        return null;
    }
}
