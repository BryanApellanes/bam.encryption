using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Bam.Console;
using Bam.Encryption.DeviceKeys;
using Bam.Test;

namespace Bam.Encryption.Tests.Unit;

/// <summary>
/// Pins <see cref="AndroidKeyAttestationVerifier"/> (bam.encryption#82) with real attestation chains from Google's
/// android-key-attestation project (TestData/AndroidKeyAttestation/README.md) and broken versions of them made at run
/// time. No chain the verifier should trust is hand-built.
/// </summary>
[UnitTestMenu("Android Key Attestation Verifier Should", Selector = "akav")]
public class AndroidKeyAttestationVerifierShould : UnitTestMenuContainer
{
    // EC_SecurityLevel_TEE and RSA_SecurityLevel_TEE chain to Google's pinned RSA root. The two StrongBox chains don't:
    // both end at a 2018 root (serialNumber=e35d38c6897d47e8) that isn't in Google's published roots file, and the EC
    // one's files are out of order (cert0 was issued by cert2). See TestData/AndroidKeyAttestation/README.md.
    private static readonly string[] Vectors = { "EC_SecurityLevel_TEE", "RSA_SecurityLevel_TEE" };

    private const string EcStrongBox = "EC_SecurityLevel_StrongBox";

    private const string RsaStrongBox = "RSA_SecurityLevel_StrongBox";

    private static readonly byte[] Challenge = Encoding.ASCII.GetBytes("abc");

    private static readonly DateTimeOffset CheckTime = new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);

    // The vectors come from development devices with keys that need no user authentication: this policy accepts
    // exactly that, so a test can reach the check it's about.
    private static readonly AndroidKeyAttestationPolicy DevelopmentNoAuth = new AndroidKeyAttestationPolicy
    {
        AllowedBootStates = AndroidKeyAttestationPolicy.Development.AllowedBootStates,
        RequireDeviceLocked = false,
        RequireUserAuthentication = false,
        RequireRevocationCheck = false,
    };

    private static readonly AndroidAttestationStatusList CleanList = new AndroidAttestationStatusList(new Dictionary<string, string> { ["cc1a391fa2d595cd36f20144f03666c"] = "REVOKED" });

    [UnitTest]
    public void VerifyRealChainsFromDevelopmentDevices()
    {
        When.A<AndroidKeyAttestationVerifier>("verifies the two real chains that reach Google's roots, an EC and an RSA key at TEE level, on a development policy with no status list",
            Verifier(CheckTime),
            (verifier) => Vectors.Select(vector => new VectorOutcome(vector, verifier.Verify(Request(Chain(vector), Leaf(vector), DevelopmentNoAuth)))).ToList())
        .TheTest
        .ShouldPass<List<VectorOutcome>>((because, _, outcomes) =>
        {
            foreach (VectorOutcome outcome in outcomes)
            {
                AndroidKeyAttestationResult result = outcome.Result;
                because.ItsTrue($"{outcome.Vector} verifies ({result.Refusal}: {result.Message})", result.Verified);
                because.ItsTrue($"{outcome.Vector} proves a hardware key, at TEE level ({result.Protection}, {result.KeyMintSecurityLevel})",
                    result.Protection == DeviceKeyProtection.Hardware && result.KeyMintSecurityLevel == AndroidSecurityLevel.TrustedEnvironment);
                because.ItsTrue($"{outcome.Vector} says revocation wasn't checked, in the result and the message", !result.RevocationChecked && result.Message.Contains("revocation wasn't checked"));
                because.ItsTrue($"{outcome.Vector} reports the device as it is: unlocked, boot state Unverified", result.DeviceLocked == false && result.BootState == AndroidVerifiedBootState.Unverified);
            }
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseRealChainsOnTheStrictDefault()
    {
        When.A<AndroidKeyAttestationVerifier>("checks a real chain on the default policy with a clean status list, then with only user authentication relaxed",
            Verifier(CheckTime),
            (verifier) => new PairOutcome(
                verifier.Verify(WithList(CleanList, AndroidKeyAttestationPolicy.Default)),
                verifier.Verify(WithList(CleanList, new AndroidKeyAttestationPolicy { RequireUserAuthentication = false }))))
        .TheTest
        .ShouldPass<PairOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the default refuses a key that needs no user authentication ({outcome.First.Refusal})", outcome.First.Refusal == AndroidKeyAttestationRefusal.UserAuthenticationMissing);
            because.ItsTrue($"and, with that relaxed, an unlocked device with an unverified boot ({outcome.Second.Refusal}: {outcome.Second.Message})", outcome.Second.Refusal == AndroidKeyAttestationRefusal.RootOfTrustRejected);
            because.ItsTrue("neither proves a protection", outcome.First.Protection == null && outcome.Second.Protection == null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RequireAStatusListByDefault()
    {
        When.A<AndroidKeyAttestationVerifier>("checks a real chain on a policy that accepts it except for revocation: with no list, with a clean list, and on Development with no list",
            Verifier(CheckTime),
            (verifier) =>
            {
                AndroidKeyAttestationPolicy needsList = new AndroidKeyAttestationPolicy
                {
                    AllowedBootStates = DevelopmentNoAuth.AllowedBootStates,
                    RequireDeviceLocked = false,
                    RequireUserAuthentication = false,
                };
                return new List<AndroidKeyAttestationResult>
                {
                    verifier.Verify(Request(Chain(Vectors[0]), Leaf(Vectors[0]), needsList)),
                    verifier.Verify(WithList(CleanList, needsList)),
                    verifier.Verify(Request(Chain(Vectors[0]), Leaf(Vectors[0]), new AndroidKeyAttestationPolicy
                    {
                        AllowedBootStates = AndroidKeyAttestationPolicy.Development.AllowedBootStates,
                        RequireDeviceLocked = AndroidKeyAttestationPolicy.Development.RequireDeviceLocked,
                        RequireRevocationCheck = AndroidKeyAttestationPolicy.Development.RequireRevocationCheck,
                        RequireUserAuthentication = false,
                    })),
                    verifier.Verify(Request(Chain(Vectors[0]), Leaf(Vectors[0]), AndroidKeyAttestationPolicy.Default)),
                };
            })
        .TheTest
        .ShouldPass<List<AndroidKeyAttestationResult>>((because, _, results) =>
        {
            because.ItsTrue($"with no list, a policy requiring one refuses ({results[0].Refusal}: {results[0].Message})", results[0].Refusal == AndroidKeyAttestationRefusal.RevocationNotChecked);
            because.ItsTrue($"with a clean list it verifies, revocation checked ({results[1].Refusal})", results[1].Verified && results[1].RevocationChecked);
            because.ItsTrue($"Development needs no list, and says revocation wasn't checked ({results[2].Refusal})", results[2].Verified && !results[2].RevocationChecked);
            because.ItsTrue($"the strict default requires a list ({results[3].Refusal})", results[3].Refusal == AndroidKeyAttestationRefusal.RevocationNotChecked);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AnchorAChainWithoutItsRootOnTheRootsSignature()
    {
        When.A<AndroidKeyAttestationVerifier>("checks both real chains with the 2016 root copy left off, so the last intermediate must verify under the pinned RSA root's key",
            Verifier(CheckTime),
            (verifier) => Vectors.Select(vector => new VectorOutcome(vector, verifier.Verify(Request(Chain(vector).Take(3).ToList(), Leaf(vector), DevelopmentNoAuth)))).ToList())
        .TheTest
        .ShouldPass<List<VectorOutcome>>((because, _, outcomes) =>
        {
            foreach (VectorOutcome outcome in outcomes)
            {
                because.ItsTrue($"{outcome.Vector} verifies through the anchor-by-signature path ({outcome.Result.Refusal}: {outcome.Result.Message})", outcome.Result.Verified);
            }
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseARootsKeyWithoutTheRootsSignature()
    {
        When.A<AndroidKeyAttestationVerifier>("checks a lone certificate carrying Google's RSA root key and a real KeyDescription, and a real chain ending in a forged copy of that root",
            Verifier(CheckTime),
            (verifier) =>
            {
                AttestationCertificate rsaRoot = Pinned(AndroidAttestationRoots.GoogleRsaRoot);
                byte[] lone = HandWritten(new CertificateSpec(rsaRoot.Subject, rsaRoot.Subject, rsaRoot.Spki, "1.2.840.113549.1.1.11", RealDescription(Vectors[0]), false), _ => new byte[512]);
                List<byte[]> withForgedCopy = Chain(Vectors[0]).Take(3).ToList();
                AttestationCertificate.TryParse(withForgedCopy[2], out AttestationCertificate? lastIntermediate, out _);
                withForgedCopy.Add(HandWritten(new CertificateSpec(lastIntermediate!.Issuer, lastIntermediate.Issuer, rsaRoot.Spki, "1.2.840.113549.1.1.11", null, true), _ => new byte[512]));
                return new PairOutcome(
                    verifier.Verify(new AndroidKeyAttestationRequest { Attestation = Attestation(new List<byte[]> { lone }), ExpectedSpki = rsaRoot.Spki, Challenge = Challenge, Policy = DevelopmentNoAuth }),
                    verifier.Verify(Request(withForgedCopy, Leaf(Vectors[0]), DevelopmentNoAuth)));
            })
        .TheTest
        .ShouldPass<PairOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a lone certificate with a root's key is never trusted ({outcome.First.Refusal}: {outcome.First.Message})", outcome.First.Refusal == AndroidKeyAttestationRefusal.UntrustedRoot && outcome.First.Protection == null);
            because.ItsTrue($"a root copy that isn't signed by the root's key is untrusted ({outcome.Second.Refusal}: {outcome.Second.Message})", outcome.Second.Refusal == AndroidKeyAttestationRefusal.UntrustedRoot);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReachTheEcdsaRootAndCheckP384Signatures()
    {
        When.A<AndroidKeyAttestationVerifier>("checks a leaf naming Google's ECDSA root with a forged ecdsa-with-SHA384 signature, and a P-384 signature made here before and after one byte changes",
            Verifier(CheckTime),
            (verifier) =>
            {
                AttestationCertificate ecRoot = Pinned(AndroidAttestationRoots.GoogleEcRoot);
                byte[] forged = HandWrittenLeaf(ecRoot.Subject, EcdsaSha384Oid, RealDescription(Vectors[0]), _ => new byte[] { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 });
                AndroidKeyAttestationResult viaRoot = verifier.Verify(Request(new List<byte[]> { forged }, Leaf(Vectors[0]), DevelopmentNoAuth));
                using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                byte[] signed = HandWrittenLeaf(new X500DistinguishedName("CN=Here").RawData, EcdsaSha384Oid, RealDescription(Vectors[0]),
                    tbs => key.SignData(tbs, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence));
                AttestationCertificate.TryParse(signed, out AttestationCertificate? good, out _);
                byte[] tampered = (byte[])signed.Clone();
                tampered[^1] ^= 0x01;
                AttestationCertificate.TryParse(tampered, out AttestationCertificate? bad, out _);
                byte[] spki = key.ExportSubjectPublicKeyInfo();
                return new MlDsaOutcome(true, viaRoot, good!.IsSignedBy(spki, out bool unsupported) && !unsupported, bad != null && bad.IsSignedBy(spki, out _), !good.IsSignedBy(ecRoot.Spki, out _));
            })
        .TheTest
        .ShouldPass<MlDsaOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a forged signature under the ECDSA root is untrusted, not unsupported ({outcome.ViaRoot.Refusal}: {outcome.ViaRoot.Message})", outcome.ViaRoot.Refusal == AndroidKeyAttestationRefusal.UntrustedRoot);
            because.ItsTrue("a P-384 ecdsa-with-SHA384 signature verifies with its own key", outcome.GoodVerifies);
            because.ItsTrue("and fails after one byte of it changes", !outcome.BadVerifies);
            because.ItsTrue("and Google's ECDSA root doesn't accept a signature from another key", outcome.RootRefusesForeign);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAnIssuerKeyThePlatformCantUse()
    {
        When.A<AndroidKeyAttestationVerifier>("checks two-certificate chains whose CA key names an unknown curve, and whose P-256 point is off the curve",
            Verifier(CheckTime),
            (verifier) => new PairOutcome(
                verifier.Verify(Request(ChainUnder(EcSpki("1.2.3.4.5.6.7", OffCurvePoint())), Leaf(Vectors[0]), DevelopmentNoAuth)),
                verifier.Verify(Request(ChainUnder(EcSpki("1.2.840.10045.3.1.7", OffCurvePoint())), Leaf(Vectors[0]), DevelopmentNoAuth))))
        .TheTest
        .ShouldPass<PairOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"an unknown curve is a refusal, not an exception ({outcome.First.Refusal}: {outcome.First.Message})", !outcome.First.Verified && outcome.First.Refusal != null);
            because.ItsTrue($"an off-curve point is a refusal, not an exception ({outcome.Second.Refusal}: {outcome.Second.Message})", !outcome.Second.Verified && outcome.Second.Refusal != null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    // A leaf carrying a real KeyDescription, signed ecdsa-with-SHA256 by a CA whose certificate holds the given key.
    private static List<byte[]> ChainUnder(byte[] caSpki)
    {
        byte[] caName = new X500DistinguishedName("CN=Odd Key CA").RawData;
        byte[] leaf = HandWrittenLeaf(caName, "1.2.840.10045.4.3.2", RealDescription(Vectors[0]), _ => new byte[] { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 });
        byte[] ca = HandWritten(new CertificateSpec(caName, caName, caSpki, "1.2.840.10045.4.3.2", null, true), _ => new byte[] { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 });
        return new List<byte[]> { leaf, ca };
    }

    private static byte[] EcSpki(string curveOid, byte[] point)
    {
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.2.840.10045.2.1");
                writer.WriteObjectIdentifier(curveOid);
            }
            writer.WriteBitString(point);
        }
        return writer.Encode();
    }

    // An uncompressed point (1, 1): on no curve this verifier uses.
    private static byte[] OffCurvePoint()
    {
        byte[] point = new byte[65];
        point[0] = 0x04;
        point[32] = 0x01;
        point[64] = 0x01;
        return point;
    }

    [UnitTest]
    public void RefuseAKeyTheDeviceDidNotPresent()
    {
        When.A<AndroidKeyAttestationVerifier>("checks the EC TEE chain against another device's P-256 key, and the RSA chain against the EC key",
            Verifier(CheckTime),
            (verifier) => new PairOutcome(
                verifier.Verify(Request(Chain(Vectors[0]), Leaf(EcStrongBox), DevelopmentNoAuth)),
                verifier.Verify(Request(Chain(Vectors[1]), Leaf(Vectors[0]), DevelopmentNoAuth))))
        .TheTest
        .ShouldPass<PairOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"another P-256 key is refused ({outcome.First.Refusal})", outcome.First.Refusal == AndroidKeyAttestationRefusal.KeyMismatch);
            because.ItsTrue($"a key of another type is refused ({outcome.Second.Refusal})", outcome.Second.Refusal == AndroidKeyAttestationRefusal.KeyMismatch);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAnyOtherChallenge()
    {
        When.A<AndroidKeyAttestationVerifier>("checks a real chain with challenges one byte off, one byte short and one byte long",
            Verifier(CheckTime),
            (verifier) => new[] { "abd", "ab", "abcd", "ABC" }
                .Select(challenge => verifier.Verify(new AndroidKeyAttestationRequest
                {
                    Attestation = Attestation(Chain(Vectors[0])),
                    ExpectedSpki = Leaf(Vectors[0]),
                    Challenge = Encoding.ASCII.GetBytes(challenge),
                    Policy = DevelopmentNoAuth,
                }))
                .ToList())
        .TheTest
        .ShouldPass<List<AndroidKeyAttestationResult>>((because, _, results) =>
        {
            because.ItsTrue($"every one is refused as the wrong challenge ({string.Join(", ", results.Select(r => r.Refusal))})",
                results.All(result => result.Refusal == AndroidKeyAttestationRefusal.ChallengeMismatch));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseABrokenChain()
    {
        When.A<AndroidKeyAttestationVerifier>("checks both real chains with a flipped signature byte, the root cut off, the order reversed, and the leaf missing",
            Verifier(CheckTime),
            (verifier) => Vectors.SelectMany(vector =>
            {
                List<byte[]> flipped = Chain(vector);
                flipped[0] = (byte[])flipped[0].Clone();
                flipped[0][^1] ^= 0x01;
                List<byte[]> truncated = Chain(vector).Take(2).ToList();
                List<byte[]> reversed = Chain(vector);
                reversed.Reverse();
                List<byte[]> leafless = Chain(vector).Skip(1).ToList();
                return new List<AndroidKeyAttestationResult>
                {
                    verifier.Verify(Request(flipped, Leaf(vector), DevelopmentNoAuth)),
                    verifier.Verify(Request(truncated, Leaf(vector), DevelopmentNoAuth)),
                    verifier.Verify(Request(reversed, Leaf(vector), DevelopmentNoAuth)),
                    verifier.Verify(Request(leafless, Leaf(vector), DevelopmentNoAuth)),
                };
            }).ToList())
        .TheTest
        .ShouldPass<List<AndroidKeyAttestationResult>>((because, _, results) =>
        {
            for (int at = 0; at < results.Count; at += 4)
            {
                string vector = Vectors[at / 4];
                because.ItsTrue($"{vector}: a flipped signature byte breaks the chain ({results[at].Refusal}: {results[at].Message})", results[at].Refusal == AndroidKeyAttestationRefusal.BrokenChain);
                because.ItsTrue($"{vector}: two certificates that don't reach a pinned root are untrusted ({results[at + 1].Refusal})", results[at + 1].Refusal == AndroidKeyAttestationRefusal.UntrustedRoot);
                because.ItsTrue($"{vector}: a reversed chain is refused before trust ({results[at + 2].Refusal})", results[at + 2].Refusal == AndroidKeyAttestationRefusal.ExtensionMisplaced);
                because.ItsTrue($"{vector}: a chain without the attested key's certificate is refused ({results[at + 3].Refusal})", results[at + 3].Refusal == AndroidKeyAttestationRefusal.ExtensionMisplaced);
            }
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseRealChainsThatDoNotReachAPublishedRoot()
    {
        When.A<AndroidKeyAttestationVerifier>("checks Google's two StrongBox vectors: one ordered chain to an unpublished 2018 root, one with its files out of order",
            Verifier(CheckTime),
            (verifier) => new PairOutcome(
                verifier.Verify(Request(Chain(RsaStrongBox), Leaf(RsaStrongBox), DevelopmentNoAuth)),
                verifier.Verify(Request(Chain(EcStrongBox), Leaf(EcStrongBox), DevelopmentNoAuth))))
        .TheTest
        .ShouldPass<PairOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a root outside Google's published file is untrusted, whatever else is right ({outcome.First.Refusal}: {outcome.First.Message})", outcome.First.Refusal == AndroidKeyAttestationRefusal.UntrustedRoot);
            because.ItsTrue($"a chain out of order is broken, not searched for a path ({outcome.Second.Refusal}: {outcome.Second.Message})", outcome.Second.Refusal == AndroidKeyAttestationRefusal.BrokenChain);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAForgedChainCarryingARealDescription()
    {
        When.A<AndroidKeyAttestationVerifier>("checks a chain made here, a self-signed root over a leaf carrying the real device's KeyDescription",
            Verifier(CheckTime),
            (verifier) =>
            {
                using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                CertificateRequest rootRequest = new CertificateRequest("CN=Not Google", rootKey, HashAlgorithmName.SHA256);
                rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                using X509Certificate2 root = rootRequest.CreateSelfSigned(CheckTime.AddYears(-1), CheckTime.AddYears(1));
                CertificateRequest leafRequest = new CertificateRequest("CN=Android Keystore Key", leafKey, HashAlgorithmName.SHA256);
                leafRequest.CertificateExtensions.Add(new X509Extension("1.3.6.1.4.1.11129.2.1.17", RealDescription(Vectors[0]), false));
                using X509Certificate2 leaf = leafRequest.Create(root, CheckTime.AddDays(-1), CheckTime.AddDays(1), new byte[] { 1, 2, 3 });
                return verifier.Verify(Request(new List<byte[]> { leaf.RawData, root.RawData }, leafKey.ExportSubjectPublicKeyInfo(), DevelopmentNoAuth));
            })
        .TheTest
        .ShouldPass<AndroidKeyAttestationResult>((because, _, result) =>
        {
            because.ItsTrue($"a valid-looking chain to any other root is untrusted ({result.Refusal}: {result.Message})", result.Refusal == AndroidKeyAttestationRefusal.UntrustedRoot);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseOutsideTheValidityPeriod()
    {
        When.A<string>("checks a real chain after its intermediates expire (2029) and before they began (2017)",
            Vectors[1],
            (vector) => new PairOutcome(
                Verifier(new DateTimeOffset(2029, 1, 1, 0, 0, 0, TimeSpan.Zero)).Verify(Request(Chain(vector), Leaf(vector), DevelopmentNoAuth)),
                Verifier(new DateTimeOffset(2017, 1, 1, 0, 0, 0, TimeSpan.Zero)).Verify(Request(Chain(vector), Leaf(vector), DevelopmentNoAuth))))
        .TheTest
        .ShouldPass<PairOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"after expiry it's refused ({outcome.First.Refusal}: {outcome.First.Message})", outcome.First.Refusal == AndroidKeyAttestationRefusal.NotValidAtTime);
            because.ItsTrue($"before the start it's refused ({outcome.Second.Refusal})", outcome.Second.Refusal == AndroidKeyAttestationRefusal.NotValidAtTime);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseARevokedOrSuspendedSerial()
    {
        When.A<AndroidKeyAttestationVerifier>("checks a real chain against status lists naming its intermediate revoked, its leaf suspended (with leading zeros, upper case), and only other serials",
            Verifier(CheckTime),
            (verifier) =>
            {
                string intermediate = SerialHex(Chain(Vectors[0])[1]);
                string leaf = SerialHex(Chain(Vectors[0])[0]);
                AndroidAttestationStatusList revoked = Parse($"{{\"entries\": {{\"{intermediate}\": {{\"status\": \"REVOKED\", \"reason\": \"KEY_COMPROMISE\"}}}}}}");
                AndroidAttestationStatusList suspended = Parse($"{{\"entries\": {{\"000{leaf.ToUpperInvariant()}\": {{\"status\": \"SUSPENDED\"}}}}}}");
                AndroidAttestationStatusList other = Parse("{\"entries\": {\"cc1a391fa2d595cd36f20144f03666c\": {\"status\": \"REVOKED\"}}}");
                bool malformedRefused = !AndroidAttestationStatusList.TryParse("{\"entries\": [1]}", out _, out string malformedError) && malformedError.Length > 0
                    && !AndroidAttestationStatusList.TryParse("not json", out _, out _)
                    && !AndroidAttestationStatusList.TryParse("{\"entries\": {\"01\": {}}}", out _, out _)
                    && !AndroidAttestationStatusList.TryParse("[]", out _, out _)
                    && !AndroidAttestationStatusList.TryParse("\"entries\"", out _, out _)
                    && !AndroidAttestationStatusList.TryParse(null!, out _, out _);
                return new RevocationOutcome(
                    verifier.Verify(WithList(revoked)),
                    verifier.Verify(WithList(suspended)),
                    verifier.Verify(WithList(other)),
                    malformedRefused);
            })
        .TheTest
        .ShouldPass<RevocationOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a revoked intermediate is refused ({outcome.Revoked.Refusal}: {outcome.Revoked.Message})", outcome.Revoked.Refusal == AndroidKeyAttestationRefusal.Revoked && outcome.Revoked.RevocationChecked);
            because.ItsTrue($"a suspended leaf is refused, the serial matched however it's written ({outcome.Suspended.Refusal})", outcome.Suspended.Refusal == AndroidKeyAttestationRefusal.Revoked);
            because.ItsTrue($"a list naming other serials verifies and says revocation was checked ({outcome.Clean.Refusal})", outcome.Clean.Verified && outcome.Clean.RevocationChecked && !outcome.Clean.Message.Contains("revocation wasn't checked"));
            because.ItsTrue("a status list that isn't Google's shape is refused, not read as empty", outcome.MalformedListRefused);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseMalformedInputWithoutThrowing()
    {
        When.A<AndroidKeyAttestationVerifier>("checks garbage, a certificate with a trailing byte, a long-form length (BER, not DER), an oversized certificate, too many certificates, the wrong format, and empty requests",
            Verifier(CheckTime),
            (verifier) =>
            {
                List<byte[]> trailing = Chain(Vectors[0]);
                trailing[1] = trailing[1].Concat(new byte[] { 0 }).ToArray();
                List<byte[]> ber = Chain(Vectors[0]);
                ber[1] = LongFormLength(ber[1]);
                List<byte[]> tooMany = Enumerable.Repeat(Chain(Vectors[0])[0], AndroidKeyAttestationVerifier.MaximumChainLength + 1).ToList();
                return new List<AndroidKeyAttestationResult>
                {
                    verifier.Verify(Request(new List<byte[]> { new byte[] { 0x30, 0x82, 0xFF } }, Leaf(Vectors[0]), DevelopmentNoAuth)),
                    verifier.Verify(Request(trailing, Leaf(Vectors[0]), DevelopmentNoAuth)),
                    verifier.Verify(Request(ber, Leaf(Vectors[0]), DevelopmentNoAuth)),
                    verifier.Verify(Request(new List<byte[]> { new byte[AttestationCertificate.MaximumLength + 1] }, Leaf(Vectors[0]), DevelopmentNoAuth)),
                    verifier.Verify(Request(tooMany, Leaf(Vectors[0]), DevelopmentNoAuth)),
                    verifier.Verify(new AndroidKeyAttestationRequest { Attestation = new DeviceKeyAttestation { Format = "apple-appattest", Certificates = Chain(Vectors[0]) }, ExpectedSpki = Leaf(Vectors[0]), Challenge = Challenge }),
                    verifier.Verify(new AndroidKeyAttestationRequest { ExpectedSpki = Leaf(Vectors[0]), Challenge = Challenge }),
                    verifier.Verify(new AndroidKeyAttestationRequest { Attestation = Attestation(Chain(Vectors[0])), ExpectedSpki = Leaf(Vectors[0]) }),
                    verifier.Verify(new AndroidKeyAttestationRequest { Attestation = Attestation(Chain(Vectors[0])), Challenge = Challenge }),
                };
            })
        .TheTest
        .ShouldPass<List<AndroidKeyAttestationResult>>((because, _, results) =>
        {
            because.ItsTrue($"garbage is malformed ({results[0].Refusal})", results[0].Refusal == AndroidKeyAttestationRefusal.Malformed);
            because.ItsTrue($"a trailing byte is malformed ({results[1].Refusal}: {results[1].Message})", results[1].Refusal == AndroidKeyAttestationRefusal.Malformed);
            because.ItsTrue($"a long-form length is malformed ({results[2].Refusal}: {results[2].Message})", results[2].Refusal == AndroidKeyAttestationRefusal.Malformed);
            because.ItsTrue($"an oversized certificate is malformed ({results[3].Refusal})", results[3].Refusal == AndroidKeyAttestationRefusal.Malformed);
            because.ItsTrue($"too many certificates is malformed ({results[4].Refusal})", results[4].Refusal == AndroidKeyAttestationRefusal.Malformed);
            because.ItsTrue($"another format is refused ({results[5].Refusal})", results[5].Refusal == AndroidKeyAttestationRefusal.WrongFormat);
            because.ItsTrue("no attestation, no challenge and no expected key are each an invalid request",
                results[6].Refusal == AndroidKeyAttestationRefusal.InvalidRequest && results[7].Refusal == AndroidKeyAttestationRefusal.InvalidRequest && results[8].Refusal == AndroidKeyAttestationRefusal.InvalidRequest);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseACriticalExtensionItDoesNotUnderstand()
    {
        When.A<string>("parses a certificate with an unknown critical extension, one with an extension twice, and one encoding the default 'not critical'",
            "CN=Device",
            (subject) =>
            {
                using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                CertificateRequest critical = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
                critical.CertificateExtensions.Add(new X509Extension("1.2.3.4.5", new byte[] { 0x05, 0x00 }, true));
                CertificateRequest understood = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
                understood.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                using X509Certificate2 a = critical.CreateSelfSigned(CheckTime.AddDays(-1), CheckTime.AddDays(1));
                using X509Certificate2 c = understood.CreateSelfSigned(CheckTime.AddDays(-1), CheckTime.AddDays(1));
                bool criticalParsed = AttestationCertificate.TryParse(a.RawData, out _, out string criticalError);
                bool twiceParsed = AttestationCertificate.TryParse(HandWritten(subject, new ExtensionSpec("1.2.3.4.5", null), new ExtensionSpec("1.2.3.4.5", null)), out _, out string twiceError);
                bool understoodParsed = AttestationCertificate.TryParse(c.RawData, out AttestationCertificate? parsed, out _);
                bool explicitFalseParsed = AttestationCertificate.TryParse(HandWritten(subject, new ExtensionSpec("1.2.3.4.5", false)), out _, out string explicitError);
                return new ExtensionOutcome(criticalParsed, criticalError, twiceParsed, twiceError, understoodParsed && parsed!.IsAuthority, explicitFalseParsed, explicitError);
            })
        .TheTest
        .ShouldPass<ExtensionOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"an unknown critical extension is refused ({outcome.CriticalError})", !outcome.CriticalParsed && outcome.CriticalError.Contains("critical"));
            because.ItsTrue($"an extension twice is refused ({outcome.TwiceError})", !outcome.TwiceParsed && outcome.TwiceError.Contains("twice"));
            because.ItsTrue("a critical basic-constraints extension is understood, and read as a CA", outcome.UnderstoodIsAuthority);
            because.ItsTrue($"an explicit 'not critical' isn't DER and is refused ({outcome.ExplicitError})", !outcome.ExplicitFalseParsed);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReadOnlyWhatHardwareEnforces()
    {
        When.A<string>("checks descriptions that put each tag only in the software list, repeat a tag, sit in software, require user auth, or come from a locked verified device",
            "descriptions",
            (_) =>
            {
                AndroidKeyAttestationPolicy strict = AndroidKeyAttestationPolicy.Default;
                return new DescriptionOutcome(
                    Check(Describe(hardware: Tags(origin: true, algorithm: true), software: Tags(purpose: true)), DevelopmentNoAuth),
                    Check(Describe(hardware: Tags(purpose: true, algorithm: true), software: Tags(origin: true)), DevelopmentNoAuth),
                    Check(Describe(hardware: Tags(purpose: true, origin: true), software: Tags(algorithm: true)), DevelopmentNoAuth),
                    Check(Describe(hardware: Tags(purpose: true, origin: true, algorithm: true, noAuth: true), software: Tags(userAuth: true)), new AndroidKeyAttestationPolicy { AllowedBootStates = DevelopmentNoAuth.AllowedBootStates, RequireDeviceLocked = false }),
                    AndroidKeyDescription.TryParse(Describe(hardware: Tags(purpose: true, purposeTwice: true), software: Tags()), out AndroidKeyDescription? _, out string duplicateError) ? string.Empty : duplicateError,
                    Check(Describe(hardware: Tags(purpose: true, origin: true, algorithm: true), software: Tags(), level: 0), DevelopmentNoAuth),
                    Check(Describe(hardware: Tags(purpose: true, origin: true, algorithm: true, userAuth: true, root: true, locked: true, patch: 202512), software: Tags()), strict),
                    Check(Describe(hardware: Tags(purpose: true, origin: true, algorithm: true, userAuth: true, root: true, locked: true, patch: 202512), software: Tags()), new AndroidKeyAttestationPolicy { MinimumOsPatchLevel = 202601 }),
                    Check(Describe(hardware: Tags(purpose: true, origin: true, algorithm: true, userAuth: true), software: Tags(root: true, locked: true)), strict),
                    Check(Describe(hardware: Tags(purpose: true, origin: true, algorithm: true, userAuth: true, root: true, locked: true), software: Tags(), level: 2), strict),
                    Check(Describe(hardware: Tags(purpose: true, origin: true, algorithm: true, userAuth: true, root: true, locked: true), software: Tags(), level: 1, keyMintLevel: 2), strict));
            })
        .TheTest
        .ShouldPass<DescriptionOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"purpose SIGN only in software doesn't count ({outcome.PurposeInSoftware.Refusal})", outcome.PurposeInSoftware.Refusal == AndroidKeyAttestationRefusal.NotHardwareEnforced);
            because.ItsTrue($"origin GENERATED only in software doesn't count ({outcome.OriginInSoftware.Refusal})", outcome.OriginInSoftware.Refusal == AndroidKeyAttestationRefusal.NotHardwareEnforced);
            because.ItsTrue($"the algorithm only in software doesn't count ({outcome.AlgorithmInSoftware.Refusal})", outcome.AlgorithmInSoftware.Refusal == AndroidKeyAttestationRefusal.NotHardwareEnforced);
            because.ItsTrue($"user auth in software doesn't cancel noAuthRequired in hardware ({outcome.UserAuthInSoftware.Refusal})", outcome.UserAuthInSoftware.Refusal == AndroidKeyAttestationRefusal.UserAuthenticationMissing);
            because.ItsTrue($"a tag twice in one list is refused ({outcome.DuplicateError})", outcome.DuplicateError.Contains("twice"));
            because.ItsTrue($"a key in software is refused ({outcome.Software.Refusal})", outcome.Software.Refusal == AndroidKeyAttestationRefusal.SoftwareSecurityLevel);
            because.ItsTrue($"a locked, verified device with a user-auth key passes the strict default ({outcome.Strict.Refusal}: {outcome.Strict.Message})", outcome.Strict.Verified && outcome.Strict.Protection == DeviceKeyProtection.Hardware && outcome.Strict.OsPatchLevel == 202512);
            because.ItsTrue($"an older patch level than the policy's is refused ({outcome.OldPatch.Refusal})", outcome.OldPatch.Refusal == AndroidKeyAttestationRefusal.RootOfTrustRejected);
            because.ItsTrue($"a root of trust only in software doesn't count ({outcome.RootInSoftware.Refusal})", outcome.RootInSoftware.Refusal == AndroidKeyAttestationRefusal.RootOfTrustRejected);
            because.ItsTrue($"a StrongBox key attested by StrongBox proves StrongBox ({outcome.StrongBox.Protection})", outcome.StrongBox.Verified && outcome.StrongBox.Protection == DeviceKeyProtection.StrongBox);
            because.ItsTrue($"a StrongBox key attested only by the TEE proves hardware, not StrongBox ({outcome.TeeSaysStrongBox.Protection})", outcome.TeeSaysStrongBox.Verified && outcome.TeeSaysStrongBox.Protection == DeviceKeyProtection.Hardware);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseABadSignatureOnTheMlDsaRootPath()
    {
        When.A<AndroidKeyAttestationVerifier>("checks a leaf that names Google's ML-DSA-87 root as issuer with a forged signature, and an ML-DSA-87 signature made here before and after one byte changes",
            Verifier(CheckTime),
            (verifier) =>
            {
                AttestationCertificate pqcRoot = Pinned(AndroidAttestationRoots.GooglePqcRoot);
                byte[] forged = HandWrittenLeaf(pqcRoot.Subject, MlDsa87Oid, RealDescription(Vectors[0]), _ => new byte[4627]);
                AndroidKeyAttestationResult viaRoot = verifier.Verify(Request(new List<byte[]> { forged }, Leaf(Vectors[0]), DevelopmentNoAuth));
                if (!MLDsa.IsSupported)
                {
                    return new MlDsaOutcome(false, viaRoot, false, false, false);
                }
#pragma warning disable SYSLIB5006
                using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
                byte[] spki = key.ExportSubjectPublicKeyInfo();
                byte[] signed = HandWrittenLeaf(new X500DistinguishedName("CN=Here").RawData, MlDsa87Oid, RealDescription(Vectors[0]), tbs => key.SignData(tbs));
#pragma warning restore SYSLIB5006
                AttestationCertificate.TryParse(signed, out AttestationCertificate? good, out _);
                byte[] tampered = (byte[])signed.Clone();
                tampered[^1] ^= 0x01;
                AttestationCertificate.TryParse(tampered, out AttestationCertificate? bad, out _);
                bool goodVerifies = good!.IsSignedBy(spki, out bool goodUnsupported);
                bool badVerifies = bad!.IsSignedBy(spki, out _);
                bool rootRefusesIt = !good.IsSignedBy(pqcRoot.Spki, out _);
                return new MlDsaOutcome(true, viaRoot, goodVerifies && !goodUnsupported, badVerifies, rootRefusesIt);
            })
        .TheTest
        .ShouldPass<MlDsaOutcome>((because, _, outcome) =>
        {
            if (outcome.Supported)
            {
                because.ItsTrue($"a forged signature under the ML-DSA root is untrusted ({outcome.ViaRoot.Refusal}: {outcome.ViaRoot.Message})", outcome.ViaRoot.Refusal == AndroidKeyAttestationRefusal.UntrustedRoot);
                because.ItsTrue("an ML-DSA-87 signature verifies with its own key", outcome.GoodVerifies);
                because.ItsTrue("and fails after one byte of it changes", !outcome.BadVerifies);
                because.ItsTrue("and Google's ML-DSA root doesn't accept a signature from another key", outcome.RootRefusesForeign);
            }
            else
            {
                because.ItsTrue($"where ML-DSA isn't supported, the root path says so rather than passing ({outcome.ViaRoot.Refusal})", outcome.ViaRoot.Refusal == AndroidKeyAttestationRefusal.UnsupportedAlgorithm);
            }
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void PinGooglesThreeRootsByKey()
    {
        When.A<string>("parses the pinned roots and checks the vectors' 2016 root against them",
            Vectors[0],
            (vector) =>
            {
                List<AttestationCertificate> roots = AndroidAttestationRoots.All.Select(pem =>
                {
                    AttestationCertificate.TryParse(Convert.FromBase64String(pem[PemEncoding.Find(pem).Base64Data]), out AttestationCertificate? root, out _);
                    return root!;
                }).ToList();
                AttestationCertificate.TryParse(Chain(vector)[3], out AttestationCertificate? old, out _);
                return new RootsOutcome(roots, old!);
            })
        .TheTest
        .ShouldPass<RootsOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("three roots are pinned, each parsing", outcome.Roots.Count == 3 && outcome.Roots.All(root => root != null));
            because.ItsTrue("with three different keys", outcome.Roots.Select(root => Convert.ToHexString(root.Spki)).Distinct().Count() == 3);
            because.ItsTrue("the vectors' expired 2016 root has the RSA root's key, so they chain by key", outcome.Roots.Any(root => root.Spki.AsSpan().SequenceEqual(outcome.OldRoot.Spki)));
            because.ItsTrue("but is a different certificate, expired at the check time", !outcome.OldRoot.IsValidAt(CheckTime));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private const string MlDsa87Oid = "2.16.840.1.101.3.4.3.19";

    private static AttestationCertificate Pinned(string pem)
    {
        AttestationCertificate.TryParse(Convert.FromBase64String(pem[PemEncoding.Find(pem).Base64Data]), out AttestationCertificate? root, out string error);
        return root ?? throw new InvalidOperationException(error);
    }

    // A leaf written field by field: the given issuer name and signature algorithm (no parameters), a fresh P-256 key,
    // the attestation extension carrying a real KeyDescription, and the signature `sign` makes over the TBS.
    private static byte[] HandWrittenLeaf(byte[] issuer, string algorithmOid, byte[] keyDescription, Func<byte[], byte[]> sign)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return HandWritten(new CertificateSpec(issuer, new X500DistinguishedName("CN=Android Keystore Key").RawData, key.ExportSubjectPublicKeyInfo(), algorithmOid, keyDescription, false), sign);
    }

    private const string EcdsaSha384Oid = "1.2.840.10045.4.3.3";

    // A certificate written field by field from a spec, signed by `sign` over the TBS.
    private static byte[] HandWritten(CertificateSpec spec, Func<byte[], byte[]> sign)
    {
        AsnWriter tbsWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tbsWriter.PushSequence())
        {
            using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
            {
                tbsWriter.WriteInteger(2);
            }
            tbsWriter.WriteInteger(9);
            WriteAlgorithm(tbsWriter, spec.AlgorithmOid);
            tbsWriter.WriteEncodedValue(spec.Issuer);
            using (tbsWriter.PushSequence())
            {
                tbsWriter.WriteUtcTime(CheckTime.AddDays(-1));
                tbsWriter.WriteUtcTime(CheckTime.AddDays(1));
            }
            tbsWriter.WriteEncodedValue(spec.Subject);
            tbsWriter.WriteEncodedValue(spec.Spki);
            using (tbsWriter.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3, true)))
            using (tbsWriter.PushSequence())
            {
                if (spec.IsAuthority)
                {
                    using (tbsWriter.PushSequence())
                    {
                        tbsWriter.WriteObjectIdentifier("2.5.29.19");
                        tbsWriter.WriteBoolean(true);
                        tbsWriter.WriteOctetString(new byte[] { 0x30, 0x03, 0x01, 0x01, 0xFF });
                    }
                }
                if (spec.KeyDescription != null)
                {
                    using (tbsWriter.PushSequence())
                    {
                        tbsWriter.WriteObjectIdentifier(AttestationCertificate.KeyDescriptionOid);
                        tbsWriter.WriteOctetString(spec.KeyDescription);
                    }
                }
            }
        }
        byte[] tbs = tbsWriter.Encode();
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteEncodedValue(tbs);
            WriteAlgorithm(writer, spec.AlgorithmOid);
            writer.WriteBitString(sign(tbs));
        }
        return writer.Encode();
    }

    private static void WriteAlgorithm(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
        }
    }

    private static AndroidKeyAttestationVerifier Verifier(DateTimeOffset at) => new AndroidKeyAttestationVerifier(new FixedTime(at));

    private static string Folder(string vector) => Path.Combine(AppContext.BaseDirectory, "TestData", "AndroidKeyAttestation", vector);

    private static List<byte[]> Chain(string vector) => Enumerable.Range(0, 4).Select(i => File.ReadAllBytes(Path.Combine(Folder(vector), $"cert{i}.der"))).ToList();

    private static byte[] Leaf(string vector)
    {
        using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(Chain(vector)[0]);
        return leaf.PublicKey.ExportSubjectPublicKeyInfo();
    }

    private static byte[] RealDescription(string vector)
    {
        using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(Chain(vector)[0]);
        return leaf.Extensions["1.3.6.1.4.1.11129.2.1.17"]!.RawData;
    }

    private static string SerialHex(byte[] certificate)
    {
        AttestationCertificate.TryParse(certificate, out AttestationCertificate? parsed, out _);
        return parsed!.SerialHex;
    }

    private static DeviceKeyAttestation Attestation(List<byte[]> chain) => new DeviceKeyAttestation { Format = DeviceKeyAttestation.AndroidKey, Certificates = chain };

    private static AndroidKeyAttestationRequest Request(List<byte[]> chain, byte[] expected, AndroidKeyAttestationPolicy policy) =>
        new AndroidKeyAttestationRequest { Attestation = Attestation(chain), ExpectedSpki = expected, Challenge = Challenge, Policy = policy };

    private static AndroidKeyAttestationRequest WithList(AndroidAttestationStatusList list, AndroidKeyAttestationPolicy? policy = null) =>
        new AndroidKeyAttestationRequest { Attestation = Attestation(Chain(Vectors[0])), ExpectedSpki = Leaf(Vectors[0]), Challenge = Challenge, Policy = policy ?? DevelopmentNoAuth, StatusList = list };

    private static AndroidAttestationStatusList Parse(string json)
    {
        AndroidAttestationStatusList.TryParse(json, out AndroidAttestationStatusList? list, out string error);
        return list ?? throw new InvalidOperationException(error);
    }

    // Re-encodes the outer SEQUENCE's length in a longer form than it needs: valid BER, never DER.
    private static byte[] LongFormLength(byte[] der)
    {
        int length = (der[2] << 8) | der[3];
        return new byte[] { 0x30, 0x83, 0x00, (byte)(length >> 8), (byte)length }.Concat(der[4..]).ToArray();
    }

    // A certificate written field by field, with exactly the extensions given, so a test can make ones .NET won't
    // (a repeated extension, an explicit 'not critical'). Its signature is junk: the parser refuses these before any
    // signature is checked.
    private static byte[] HandWritten(string subject, params ExtensionSpec[] extensions)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] name = new X500DistinguishedName(subject).RawData;
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                {
                    writer.WriteInteger(2);
                }
                writer.WriteInteger(7);
                WriteEcdsaSha256(writer);
                writer.WriteEncodedValue(name);
                using (writer.PushSequence())
                {
                    writer.WriteUtcTime(CheckTime.AddDays(-1));
                    writer.WriteUtcTime(CheckTime.AddDays(1));
                }
                writer.WriteEncodedValue(name);
                writer.WriteEncodedValue(key.ExportSubjectPublicKeyInfo());
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3, true)))
                using (writer.PushSequence())
                {
                    foreach (ExtensionSpec extension in extensions)
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(extension.Oid);
                            if (extension.Critical != null)
                            {
                                writer.WriteBoolean(extension.Critical.Value);
                            }
                            writer.WriteOctetString(new byte[] { 0x05, 0x00 });
                        }
                    }
                }
            }
            WriteEcdsaSha256(writer);
            writer.WriteBitString(new byte[] { 0x30, 0x00 });
        }
        return writer.Encode();
    }

    private static void WriteEcdsaSha256(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.2.840.10045.4.3.2");
        }
    }

    private static AndroidKeyAttestationResult Check(byte[] description, AndroidKeyAttestationPolicy policy)
    {
        if (!AndroidKeyDescription.TryParse(description, out AndroidKeyDescription? parsed, out string error))
        {
            throw new InvalidOperationException(error);
        }
        return AndroidKeyAttestationVerifier.CheckDescription(parsed!, AndroidKeyDescription.AlgorithmEc, Challenge, policy, false);
    }

    private sealed record TagSet(bool Purpose, bool PurposeTwice, bool Algorithm, bool NoAuth, bool UserAuth, bool Origin, bool Root, bool Locked, int? Patch);

    private static TagSet Tags(bool purpose = false, bool purposeTwice = false, bool algorithm = false, bool noAuth = false, bool userAuth = false,
        bool origin = false, bool root = false, bool locked = false, int? patch = null) => new TagSet(purpose, purposeTwice, algorithm, noAuth, userAuth, origin, root, locked, patch);

    // A KeyDescription built field by field, in the schema's order. Not a chain: it only feeds CheckDescription.
    private static byte[] Describe(TagSet hardware, TagSet software, int level = 1, int? keyMintLevel = null)
    {
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(300);
            writer.WriteEnumeratedValue((AndroidSecurityLevel)level);
            writer.WriteInteger(300);
            writer.WriteEnumeratedValue((AndroidSecurityLevel)(keyMintLevel ?? level));
            writer.WriteOctetString(Challenge);
            writer.WriteOctetString(Array.Empty<byte>());
            WriteList(writer, software);
            WriteList(writer, hardware);
        }
        return writer.Encode();
    }

    private static void WriteList(AsnWriter writer, TagSet tags)
    {
        using (writer.PushSequence())
        {
            void Field(int tag, Action<AsnWriter> write)
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, tag, true)))
                {
                    write(writer);
                }
            }
            if (tags.Purpose)
            {
                Field(1, w => { using (w.PushSetOf()) { w.WriteInteger(AndroidKeyDescription.PurposeSign); } });
            }
            if (tags.PurposeTwice)
            {
                Field(1, w => { using (w.PushSetOf()) { w.WriteInteger(AndroidKeyDescription.PurposeSign); } });
            }
            if (tags.Algorithm)
            {
                Field(2, w => w.WriteInteger(AndroidKeyDescription.AlgorithmEc));
            }
            if (tags.NoAuth)
            {
                Field(503, w => w.WriteNull());
            }
            if (tags.UserAuth)
            {
                Field(504, w => w.WriteInteger(2));
            }
            if (tags.Origin)
            {
                Field(702, w => w.WriteInteger(AndroidKeyDescription.OriginGenerated));
            }
            if (tags.Root)
            {
                Field(704, w =>
                {
                    using (w.PushSequence())
                    {
                        w.WriteOctetString(new byte[32]);
                        w.WriteBoolean(tags.Locked);
                        w.WriteEnumeratedValue(AndroidVerifiedBootState.Verified);
                        w.WriteOctetString(new byte[32]);
                    }
                });
            }
            if (tags.Patch != null)
            {
                Field(706, w => w.WriteInteger(tags.Patch.Value));
            }
        }
    }

    private sealed class FixedTime : TimeProvider
    {
        private readonly DateTimeOffset _at;

        public FixedTime(DateTimeOffset at)
        {
            _at = at;
        }

        public override DateTimeOffset GetUtcNow() => _at;
    }

    // An extension for HandWritten: Critical null leaves the field out; false writes it explicitly.
    private sealed record ExtensionSpec(string Oid, bool? Critical);

    // What HandWritten writes: names and key as DER, the signature algorithm, the attestation extension (or none), and
    // a critical basic-constraints CA extension when IsAuthority.
    private sealed record CertificateSpec(byte[] Issuer, byte[] Subject, byte[] Spki, string AlgorithmOid, byte[]? KeyDescription, bool IsAuthority);

    private sealed record MlDsaOutcome(bool Supported, AndroidKeyAttestationResult ViaRoot, bool GoodVerifies, bool BadVerifies, bool RootRefusesForeign);

    private sealed record VectorOutcome(string Vector, AndroidKeyAttestationResult Result);

    private sealed record PairOutcome(AndroidKeyAttestationResult First, AndroidKeyAttestationResult Second);

    private sealed record RevocationOutcome(AndroidKeyAttestationResult Revoked, AndroidKeyAttestationResult Suspended, AndroidKeyAttestationResult Clean, bool MalformedListRefused);

    private sealed record ExtensionOutcome(bool CriticalParsed, string CriticalError, bool TwiceParsed, string TwiceError, bool UnderstoodIsAuthority, bool ExplicitFalseParsed, string ExplicitError);

    private sealed record DescriptionOutcome(AndroidKeyAttestationResult PurposeInSoftware, AndroidKeyAttestationResult OriginInSoftware,
        AndroidKeyAttestationResult AlgorithmInSoftware, AndroidKeyAttestationResult UserAuthInSoftware, string DuplicateError,
        AndroidKeyAttestationResult Software, AndroidKeyAttestationResult Strict, AndroidKeyAttestationResult OldPatch, AndroidKeyAttestationResult RootInSoftware,
        AndroidKeyAttestationResult StrongBox, AndroidKeyAttestationResult TeeSaysStrongBox);

    private sealed record RootsOutcome(List<AttestationCertificate> Roots, AttestationCertificate OldRoot);
}
