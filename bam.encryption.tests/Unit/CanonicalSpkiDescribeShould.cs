using System.Reflection;
using System.Security.Cryptography;
using Bam.Console;
using Bam.Encryption.DeviceKeys;
using Bam.Test;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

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
            // The store built its record with Describe too, so this line can't catch drift on its own; the
            // FingerprintOf line and CanonicaliseEveryEncodingOfAKey are the agreement evidence.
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
    public void CanonicaliseEveryEncodingOfAKey()
    {
        When.A<string>("describes one P-256 key from its named-curve, explicit-parameters and compressed-point SPKI",
            Scope,
            (scope) =>
            {
                using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                byte[] named = key.ExportSubjectPublicKeyInfo();
                ECPublicKeyParameters parameters = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(named);
                X9ECParameters curve = ECNamedCurveTable.GetByName("P-256");
                byte[] explicitForm = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(
                    new ECPublicKeyParameters("EC", parameters.Q, new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H, curve.GetSeed()))).GetDerEncoded();
                byte[] compressed = new SubjectPublicKeyInfo(
                    new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, new DerObjectIdentifier(DeviceKeyAlgorithm.CurveOid)),
                    parameters.Q.GetEncoded(true)).GetDerEncoded();
                DeviceKeyId id = new DeviceKeyId(scope, "laptop");
                return new EncodingsOutcome(named,
                    // bam.protocol's PublicKeyFingerprint.Of hashes the named-curve DER, so that's what every store must report.
                    SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(new ECPublicKeyParameters("EC", parameters.Q, new DerObjectIdentifier(DeviceKeyAlgorithm.CurveOid))).GetDerEncoded().Sha256(),
                    CanonicalSpki.Describe(id, named, DateTimeOffset.UtcNow, DeviceKeyProtection.Software, DeviceKeyAccess.None),
                    CanonicalSpki.Describe(id, explicitForm, DateTimeOffset.UtcNow, DeviceKeyProtection.Software, DeviceKeyAccess.None),
                    CanonicalSpki.Describe(id, compressed, DateTimeOffset.UtcNow, DeviceKeyProtection.Software, DeviceKeyAccess.None),
                    explicitForm.SequenceEqual(named) || compressed.SequenceEqual(named));
            })
        .TheTest
        .ShouldPass<EncodingsOutcome>((because, _, outcome) =>
        {
            because.ItsFalse("the explicit and compressed forms really are different bytes from the named form", outcome.InputsMatchNamed);
            because.ItsTrue("the named form describes as itself, with bam.protocol's fingerprint",
                outcome.FromNamed.PublicKeySpki.SequenceEqual(outcome.Named) && outcome.FromNamed.Fingerprint == outcome.ProtocolFingerprint);
            because.ItsTrue("the explicit-parameters form describes as the named form, with the same fingerprint",
                outcome.FromExplicit.PublicKeySpki.SequenceEqual(outcome.Named) && outcome.FromExplicit.Fingerprint == outcome.ProtocolFingerprint);
            because.ItsTrue("the compressed-point form describes as the named form, with the same fingerprint",
                outcome.FromCompressed.PublicKeySpki.SequenceEqual(outcome.Named) && outcome.FromCompressed.Fingerprint == outcome.ProtocolFingerprint);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CarryAStoresAttestationThrough()
    {
        When.A<string>("describes one key with an android-key attestation and once without",
            Scope,
            (scope) =>
            {
                using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                byte[] spki = key.ExportSubjectPublicKeyInfo();
                DeviceKeyAttestation attestation = new DeviceKeyAttestation { Format = DeviceKeyAttestation.AndroidKey, Certificates = new List<byte[]> { new byte[] { 0x30, 0x01 }, new byte[] { 0x30, 0x02 } } };
                DeviceKeyId id = new DeviceKeyId(scope, "pixel");
                return new AttestationOutcome(attestation,
                    CanonicalSpki.Describe(id, spki, DateTimeOffset.UtcNow, DeviceKeyProtection.Hardware, DeviceKeyAccess.None, attestation),
                    CanonicalSpki.Describe(id, spki, DateTimeOffset.UtcNow, DeviceKeyProtection.Hardware, DeviceKeyAccess.None));
            })
        .TheTest
        .ShouldPass<AttestationOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the given attestation is carried as given", ReferenceEquals(outcome.With.Attestation, outcome.Given)
                && outcome.With.Attestation!.Format == DeviceKeyAttestation.AndroidKey && outcome.With.Attestation.Certificates.Count == 2);
            because.ItsTrue("without one, the description has none", outcome.Without.Attestation is null);
            because.ItsTrue("and the key material is the same either way", outcome.With.Fingerprint == outcome.Without.Fingerprint);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void WrapARawPointAsDotNetDoes()
    {
        When.A<string>("wraps a key's raw uncompressed point, and tries a compressed point, a short one, an off-curve one and a mislabelled one",
            Scope,
            (scope) =>
            {
                using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                ECParameters parameters = key.ExportParameters(false);
                byte[] raw = new byte[] { 0x04 }.Concat(parameters.Q.X!).Concat(parameters.Q.Y!).ToArray();
                byte[] offCurve = (byte[])raw.Clone();
                offCurve[64] ^= 0x01;
                byte[] compressed = new byte[] { (byte)(0x02 + (parameters.Q.Y![31] & 1)) }.Concat(parameters.Q.X!).ToArray();
                byte[] mislabelled = (byte[])raw.Clone();
                mislabelled[0] = 0x06;
                DeviceKeyResult<byte[]> wrapped = CanonicalSpki.FromUncompressedPoint(raw);
                return new RawPointOutcome(key.ExportSubjectPublicKeyInfo(), wrapped.Value,
                    wrapped.Value == null ? null : CanonicalSpki.Describe(new DeviceKeyId(scope, "iphone"), wrapped.Value, DateTimeOffset.UtcNow, DeviceKeyProtection.Hardware, DeviceKeyAccess.None).Fingerprint,
                    CanonicalSpki.FingerprintOf(key.ExportSubjectPublicKeyInfo()).Value,
                    CanonicalSpki.FromUncompressedPoint(compressed).Error?.Category, CanonicalSpki.FromUncompressedPoint(raw.Take(64).ToArray()).Error?.Category,
                    CanonicalSpki.FromUncompressedPoint(offCurve).Error?.Category, CanonicalSpki.FromUncompressedPoint(mislabelled).Error?.Category,
                    CanonicalSpki.FromUncompressedPoint(null!).Error?.Category);
            })
        .TheTest
        .ShouldPass<RawPointOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the raw point wraps to exactly .NET's named-curve SPKI", outcome.Wrapped != null && outcome.Wrapped.SequenceEqual(outcome.DotNet));
            because.ItsTrue("so it describes with the same fingerprint as the key's SPKI", outcome.DescribedFingerprint != null && outcome.DescribedFingerprint == outcome.SpkiFingerprint);
            because.ItsTrue("a compressed point, a short one, an off-curve one, a mislabelled one and null are each refused as invalid requests",
                outcome.Compressed == DeviceKeyErrorCategory.InvalidRequest && outcome.Short == DeviceKeyErrorCategory.InvalidRequest
                && outcome.OffCurve == DeviceKeyErrorCategory.InvalidRequest && outcome.Mislabelled == DeviceKeyErrorCategory.InvalidRequest && outcome.Null == DeviceKeyErrorCategory.InvalidRequest);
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

    private sealed record AttestationOutcome(DeviceKeyAttestation Given, DeviceKeyInfo With, DeviceKeyInfo Without);

    private sealed record RawPointOutcome(byte[] DotNet, byte[]? Wrapped, string? DescribedFingerprint, string? SpkiFingerprint, DeviceKeyErrorCategory? Compressed,
        DeviceKeyErrorCategory? Short, DeviceKeyErrorCategory? OffCurve, DeviceKeyErrorCategory? Mislabelled, DeviceKeyErrorCategory? Null);

    private sealed record RefuseOutcome(string P384, string Garbage);

    private sealed record EncodingsOutcome(byte[] Named, string ProtocolFingerprint, DeviceKeyInfo FromNamed, DeviceKeyInfo FromExplicit, DeviceKeyInfo FromCompressed, bool InputsMatchNamed);
}
