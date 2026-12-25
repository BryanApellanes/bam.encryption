using System.Reflection;
using Bam.Console;
using Bam.Encryption.DeviceKeys;
using Bam.Test;

namespace Bam.Encryption.Tests.Unit;

/// <summary>
/// Pins the shared request checks every <see cref="IDeviceKeyStore"/> applies, and that they stay public, since stores
/// outside this assembly (bam.maui's native stores, bam.maui#27) call them rather than copy them (bam.encryption#70).
/// </summary>
[UnitTestMenu("Device Key Requests Should", Selector = "dkr")]
public class DeviceKeyRequestsShould : UnitTestMenuContainer
{
    private const string Scope = "alice.k7m2q9xz";

    private static readonly DeviceKeyAccess[] Supported = { DeviceKeyAccess.None, DeviceKeyAccess.UserPresence };

    [UnitTest]
    public void StayPublicForStoresOutsideThisAssembly()
    {
        When.A<Type>("reflects over DeviceKeyRequests",
            typeof(DeviceKeyRequests),
            (type) => new VisibilityOutcome(
                type.IsPublic && type.IsAbstract && type.IsSealed,
                new[] { "CheckCreate", "CheckSign", "CheckId", "CheckScope", "NotFound" }
                    .Where(name => type.GetMethod(name, BindingFlags.Public | BindingFlags.Static) == null)
                    .ToList()))
        .TheTest
        .ShouldPass<VisibilityOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("DeviceKeyRequests is a public static class", outcome.PublicStatic);
            because.ItsTrue($"every check is public and static (missing: {string.Join(",", outcome.NotPublic)})", outcome.NotPublic.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseEachBadCreateRequestWithItsCategory()
    {
        When.A<string>("checks a good create request and one bad request per rule",
            Scope,
            (scope) =>
            {
                using CancellationTokenSource cancelled = new CancellationTokenSource();
                cancelled.Cancel();
                DeviceKeyCreateRequest good = new DeviceKeyCreateRequest { Scope = scope, Access = DeviceKeyAccess.UserPresence, MinimumProtection = DeviceKeyProtection.Software };
                return new CreateOutcome(
                    Category(DeviceKeyRequests.CheckCreate<bool>(good, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(good, Supported, DeviceKeyProtection.Hardware, cancelled.Token, false)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(good, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, true)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(null, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(new DeviceKeyCreateRequest { Scope = "Not A Name", MinimumProtection = DeviceKeyProtection.Software }, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(new DeviceKeyCreateRequest { Scope = scope, Alias = "Not A Name", MinimumProtection = DeviceKeyProtection.Software }, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(new DeviceKeyCreateRequest { Scope = scope, Access = (DeviceKeyAccess)99, MinimumProtection = DeviceKeyProtection.Software }, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(new DeviceKeyCreateRequest { Scope = scope, Access = DeviceKeyAccess.Biometry, MinimumProtection = DeviceKeyProtection.Software }, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(new DeviceKeyCreateRequest { Scope = scope, MinimumProtection = (DeviceKeyProtection)99 }, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckCreate<bool>(new DeviceKeyCreateRequest { Scope = scope, MinimumProtection = DeviceKeyProtection.StrongBox }, Supported, DeviceKeyProtection.Hardware, CancellationToken.None, false)));
            })
        .TheTest
        .ShouldPass<CreateOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a good request may proceed ({outcome.Good})", outcome.Good == null);
            because.ItsTrue($"a cancelled token is Cancelled ({outcome.Cancelled})", outcome.Cancelled == DeviceKeyErrorCategory.Cancelled);
            because.ItsTrue($"a disposed store is NotSupported ({outcome.Disposed})", outcome.Disposed == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue($"no request is InvalidRequest ({outcome.NoRequest})", outcome.NoRequest == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"a bad scope is InvalidRequest ({outcome.BadScope})", outcome.BadScope == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"a bad alias is InvalidRequest ({outcome.BadAlias})", outcome.BadAlias == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"an undefined access is InvalidRequest ({outcome.UndefinedAccess})", outcome.UndefinedAccess == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"an access the store can't enforce is NotSupported ({outcome.UnsupportedAccess})", outcome.UnsupportedAccess == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue($"an undefined protection is InvalidRequest ({outcome.UndefinedProtection})", outcome.UndefinedProtection == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"a protection above the store's is NotSupported ({outcome.TooMuchProtection})", outcome.TooMuchProtection == DeviceKeyErrorCategory.NotSupported);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseBadSignIdAndScopeRequests()
    {
        When.A<string>("checks sign, id and scope requests, good and bad, and the not-found failure",
            Scope,
            (scope) =>
            {
                DeviceKeyId id = new DeviceKeyId(scope, "laptop");
                DeviceKeyResult<bool> notFound = DeviceKeyRequests.NotFound<bool>(id);
                return new OtherOutcome(
                    Category(DeviceKeyRequests.CheckSign<bool>(id, new byte[] { 1 }, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckSign<bool>(id, Array.Empty<byte>(), CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckSign<bool>(id, null, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckSign<bool>(new DeviceKeyId(scope, "Not A Name"), new byte[] { 1 }, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckId<bool>(id, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckId<bool>(null, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckScope<bool>(scope, CancellationToken.None, false)),
                    Category(DeviceKeyRequests.CheckScope<bool>("Not A Name", CancellationToken.None, true)),
                    Category(DeviceKeyRequests.CheckScope<bool>("Not A Name", CancellationToken.None, false)),
                    notFound.Succeeded ? null : notFound.Error?.Category,
                    notFound.Error?.Message ?? string.Empty);
            })
        .TheTest
        .ShouldPass<OtherOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a good sign request may proceed ({outcome.SignGood})", outcome.SignGood == null);
            because.ItsTrue($"empty data is InvalidRequest ({outcome.SignEmpty})", outcome.SignEmpty == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"no data is InvalidRequest ({outcome.SignNull})", outcome.SignNull == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"signing with an invalid id is InvalidRequest ({outcome.SignBadId})", outcome.SignBadId == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"a good id may proceed ({outcome.IdGood})", outcome.IdGood == null);
            because.ItsTrue($"no id is InvalidRequest ({outcome.IdNull})", outcome.IdNull == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"a good scope may proceed ({outcome.ScopeGood})", outcome.ScopeGood == null);
            because.ItsTrue($"a disposed store is refused before the scope is looked at ({outcome.ScopeDisposed})", outcome.ScopeDisposed == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue($"a bad scope is InvalidRequest ({outcome.ScopeBad})", outcome.ScopeBad == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"NotFound is KeyNotFound ({outcome.NotFound})", outcome.NotFound == DeviceKeyErrorCategory.KeyNotFound);
            because.ItsTrue($"and names the alias but not the scope ({outcome.NotFoundMessage})", outcome.NotFoundMessage.Contains("laptop") && !outcome.NotFoundMessage.Contains(Scope));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static DeviceKeyErrorCategory? Category(DeviceKeyResult<bool>? result) => result?.Error?.Category;

    private sealed record VisibilityOutcome(bool PublicStatic, List<string> NotPublic);

    private sealed record CreateOutcome(
        DeviceKeyErrorCategory? Good,
        DeviceKeyErrorCategory? Cancelled,
        DeviceKeyErrorCategory? Disposed,
        DeviceKeyErrorCategory? NoRequest,
        DeviceKeyErrorCategory? BadScope,
        DeviceKeyErrorCategory? BadAlias,
        DeviceKeyErrorCategory? UndefinedAccess,
        DeviceKeyErrorCategory? UnsupportedAccess,
        DeviceKeyErrorCategory? UndefinedProtection,
        DeviceKeyErrorCategory? TooMuchProtection);

    private sealed record OtherOutcome(
        DeviceKeyErrorCategory? SignGood,
        DeviceKeyErrorCategory? SignEmpty,
        DeviceKeyErrorCategory? SignNull,
        DeviceKeyErrorCategory? SignBadId,
        DeviceKeyErrorCategory? IdGood,
        DeviceKeyErrorCategory? IdNull,
        DeviceKeyErrorCategory? ScopeGood,
        DeviceKeyErrorCategory? ScopeDisposed,
        DeviceKeyErrorCategory? ScopeBad,
        DeviceKeyErrorCategory? NotFound,
        string NotFoundMessage);
}
