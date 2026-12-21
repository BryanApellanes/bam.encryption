using System.Reflection;
using System.Security.Cryptography;
using Bam.Console;
using Bam.Encryption.DeviceKeys;
using Bam.Test;

namespace Bam.Encryption.Tests.Unit;

/// <summary>
/// Pins <see cref="CanonicalSpki.Describe"/> through its public surface, since stores outside this assembly (bam.maui's
/// native stores, bam.maui#27) build their <see cref="DeviceKeyInfo"/> with it rather than computing the canonical form
/// and fingerprint themselves (bam.encryption#72).
/// </summary>
[UnitTestMenu("Canonical Spki Describe Should", Selector = "csd")]
public class CanonicalSpkiDescribeShould : UnitTestMenuContainer
{
    private const string Scope = "alice.k7m2q9xz";

    [UnitTest]
    public void DescribeAKeyAsTheInAssemblyStoreDoes()
    {
        When.A<InMemoryDeviceKeyStore>("creates a key in the in-memory store and describes its public half again, given a time with milliseconds",
            () => new InMemoryDeviceKeyStore(),
            (store) =>
            {
                DeviceKeyInfo stored = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
                DateTimeOffset created = new DateTimeOffset(2027, 2, 24, 10, 30, 15, 789, TimeSpan.FromHours(-6));
                DeviceKeyInfo described = CanonicalSpki.Describe(stored.Id, stored.PublicKeySpki, created, DeviceKeyProtection.Hardware, DeviceKeyAccess.UserPresence);
                return new DescribeOutcome(stored, described, CanonicalSpki.FingerprintOf(stored.PublicKeySpki).Value ?? string.Empty,
                    typeof(CanonicalSpki).GetMethod(nameof(CanonicalSpki.Describe), BindingFlags.Public | BindingFlags.Static) != null);
            })
        .TheTest
        .ShouldPass<DescribeOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("Describe is public and static, for stores outside this assembly", outcome.IsPublic);
            because.ItsTrue("it gives the fingerprint the store gave", outcome.Described.Fingerprint == outcome.Stored.Fingerprint);
            because.ItsTrue("and the one FingerprintOf computes", outcome.Described.Fingerprint == outcome.FingerprintOf);
            because.ItsTrue("and the same canonical SPKI", outcome.Described.PublicKeySpki.SequenceEqual(outcome.Stored.PublicKeySpki));
            because.ItsTrue($"the time is UTC, truncated to the second ({outcome.Described.CreatedUtc:O})",
                outcome.Described.CreatedUtc == new DateTimeOffset(2027, 2, 24, 16, 30, 15, TimeSpan.Zero) && outcome.Described.CreatedUtc.Offset == TimeSpan.Zero);
            because.ItsTrue("the id, protection and access are kept as given",
                outcome.Described.Id == outcome.Stored.Id && outcome.Described.Protection == DeviceKeyProtection.Hardware && outcome.Described.Access == DeviceKeyAccess.UserPresence);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAKeyThatIsNotP256()
    {
        When.A<string>("describes a P-384 key and some bytes that aren't a key",
            Scope,
            (scope) =>
            {
                using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                DeviceKeyId id = new DeviceKeyId(scope, "laptop");
                return new RefuseOutcome(ParamNameOf(() => CanonicalSpki.Describe(id, p384.ExportSubjectPublicKeyInfo(), DateTimeOffset.UtcNow, DeviceKeyProtection.Software, DeviceKeyAccess.None)),
                    ParamNameOf(() => CanonicalSpki.Describe(id, new byte[] { 1, 2, 3 }, DateTimeOffset.UtcNow, DeviceKeyProtection.Software, DeviceKeyAccess.None)));
            })
        .TheTest
        .ShouldPass<RefuseOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a P-384 key throws ArgumentException naming spki ({outcome.P384})", outcome.P384 == "spki");
            because.ItsTrue($"bytes that aren't a key throw the same ({outcome.Garbage})", outcome.Garbage == "spki");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string ParamNameOf(Func<DeviceKeyInfo> describe)
    {
        try
        {
            describe();
            return "no exception";
        }
        catch (ArgumentException ex)
        {
            return ex.ParamName ?? "no ParamName";
        }
    }

    private sealed record DescribeOutcome(DeviceKeyInfo Stored, DeviceKeyInfo Described, string FingerprintOf, bool IsPublic);

    private sealed record RefuseOutcome(string P384, string Garbage);
}
