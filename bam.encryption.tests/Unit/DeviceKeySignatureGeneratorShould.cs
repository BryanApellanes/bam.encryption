using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Bam.Encryption.DeviceKeys;
using Bam.Test;

namespace Bam.Encryption.Tests.Unit;

/// <summary>
/// Covers bam.encryption#43: <see cref="DeviceKeySignatureGenerator"/> issues X.509 certificates with a device key,
/// signing only through <see cref="IDeviceKeyStore.SignAsync"/>.
/// </summary>
[UnitTestMenu("DeviceKeySignatureGenerator should", Selector = "dksg")]
public class DeviceKeySignatureGeneratorShould : UnitTestMenuContainer
{
    private const string Scope = "test.certs";

    [UnitTest]
    public void IssueASelfIssuedCertificateThatVerifiesAgainstTheStoresKey()
    {
        When.A<RecordingDeviceKeyStore>("issues a self-issued CA certificate with an in-memory device key",
            () => new RecordingDeviceKeyStore(new InMemoryDeviceKeyStore()),
            store =>
            {
                DeviceKeyInfo info = CreateKey(store, "root");
                DeviceKeySignatureGenerator generator = DeviceKeySignatureGenerator.ForKeyAsync(store, info.Id).GetAwaiter().GetResult().Value!;
                using X509Certificate2 certificate = SelfIssued(generator, "CN=device root");
                return Check(certificate, info, store);
            })
            .TheTest
            .ShouldPass<IssuedOutcome>((because, outcome) =>
            {
                because.ItsTrue("the signature verifies against the store's public key", outcome.Verifies);
                because.ItsTrue("and fails once the signed bytes change, so the check means something", outcome.TamperedFails);
                because.ItsTrue($"the algorithm is ecdsa-with-SHA256 ({outcome.SignatureAlgorithm})", outcome.SignatureAlgorithm == DeviceKeySignatureGenerator.EcdsaWithSha256Oid);
                because.ItsTrue("the certificate's public key is the store's", outcome.PublicKeyIsTheStores);
                because.ItsTrue($"the store signed once, and what it signed is the certificate's to-be-signed bytes ({outcome.Signs} signs)", outcome.Signs == 1 && outcome.SignedTheTbs);
                because.ItsTrue($"the generator asked the store only to get and sign ({string.Join(", ", outcome.Calls)})", outcome.Calls.All(call => call == nameof(IDeviceKeyStore.GetAsync) || call == nameof(IDeviceKeyStore.SignAsync)));
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void IssueACertificateForAnotherSubjectThatChainsToTheDeviceKey()
    {
        When.A<RecordingDeviceKeyStore>("issues a root with a device key, then a certificate for a software process key",
            () => new RecordingDeviceKeyStore(new InMemoryDeviceKeyStore()),
            store =>
            {
                DeviceKeyInfo info = CreateKey(store, "issuer");
                DeviceKeySignatureGenerator generator = new DeviceKeySignatureGenerator(store, info);
                using X509Certificate2 root = SelfIssued(generator, "CN=device issuer");
                using ECDsa processKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                CertificateRequest request = new CertificateRequest("CN=process", processKey, HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                DateTimeOffset now = DateTimeOffset.UtcNow;
                using X509Certificate2 leaf = request.Create(root.SubjectName, generator, now.AddMinutes(-5), now.AddDays(1), new byte[] { 2, 4, 6, 8 });

                using X509Chain chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(root);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                bool built = chain.Build(leaf);
                string status = string.Join(", ", chain.ChainStatus.Select(s => s.Status.ToString()));

                using X509Certificate2 stranger = SelfIssued(new DeviceKeySignatureGenerator(store, CreateKey(store, "stranger")), "CN=device issuer");
                using X509Chain wrongRoot = new X509Chain();
                wrongRoot.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                wrongRoot.ChainPolicy.CustomTrustStore.Add(stranger);
                wrongRoot.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                bool builtOnStranger = wrongRoot.Build(leaf);

                CertificateParts parts = Parts(leaf);
                using ECDsa devicePublic = ECDsa.Create();
                devicePublic.ImportSubjectPublicKeyInfo(info.PublicKeySpki, out _);
                bool leafVerifies = devicePublic.VerifyData(parts.Tbs, parts.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
                return new ChainOutcome(built, status, builtOnStranger, leafVerifies, leaf.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(processKey.ExportSubjectPublicKeyInfo()));
            })
            .TheTest
            .ShouldPass<ChainOutcome>((because, outcome) =>
            {
                because.ItsTrue($"the process certificate chains to the device-key root ({outcome.Status})", outcome.Built);
                because.ItsFalse("but not to another device key's root with the same name", outcome.BuiltOnStranger);
                because.ItsTrue("its signature verifies against the device key", outcome.LeafVerifies);
                because.ItsTrue("and it carries the process's public key", outcome.CarriesSubjectKey);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseWhatADeviceKeyCantDo()
    {
        When.A<RecordingDeviceKeyStore>("is asked for other hashes, a P-384 key, a missing key and a deleted key",
            () => new RecordingDeviceKeyStore(new InMemoryDeviceKeyStore()),
            store =>
            {
                DeviceKeyInfo info = CreateKey(store, "refusals");
                DeviceKeySignatureGenerator generator = new DeviceKeySignatureGenerator(store, info);
                string sha384Sign = Thrown(() => generator.SignData(new byte[] { 1 }, HashAlgorithmName.SHA384));
                string sha384Identifier = Thrown(() => generator.GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA384));

                using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                DeviceKeyInfo p384Info = new DeviceKeyInfo { Id = new DeviceKeyId(Scope, "p384"), PublicKeySpki = p384.ExportSubjectPublicKeyInfo() };
                string p384Ctor = Thrown(() => new DeviceKeySignatureGenerator(store, p384Info));
                store.Substitute = p384Info;
                DeviceKeyErrorCategory? p384Lookup = DeviceKeySignatureGenerator.ForKeyAsync(store, p384Info.Id).GetAwaiter().GetResult().Error?.Category;
                store.Substitute = null;

                using RSA rsa = RSA.Create(2048);
                string rsaCtor = Thrown(() => new DeviceKeySignatureGenerator(store, new DeviceKeyInfo { Id = new DeviceKeyId(Scope, "rsa"), PublicKeySpki = rsa.ExportSubjectPublicKeyInfo() }));
                string emptyCtor = Thrown(() => new DeviceKeySignatureGenerator(store, new DeviceKeyInfo { Id = new DeviceKeyId(Scope, "empty") }));

                DeviceKeyErrorCategory? missing = DeviceKeySignatureGenerator.ForKeyAsync(store, new DeviceKeyId(Scope, "missing")).GetAwaiter().GetResult().Error?.Category;

                store.DeleteAsync(info.Id).GetAwaiter().GetResult();
                DeviceKeyErrorCategory? deletedCategory = null;
                string deleted = Thrown(() => SelfIssued(generator, "CN=gone").Dispose(), ex => deletedCategory = (ex as DeviceKeySigningException)?.Error.Category);

                return new RefusalOutcome(sha384Sign, sha384Identifier, p384Ctor, p384Lookup, rsaCtor, emptyCtor, missing, deleted, deletedCategory);
            })
            .TheTest
            .ShouldPass<RefusalOutcome>((because, outcome) =>
            {
                because.ItsTrue($"SHA-384 signing is refused ({outcome.Sha384Sign})", outcome.Sha384Sign == nameof(ArgumentOutOfRangeException));
                because.ItsTrue($"so is a SHA-384 algorithm identifier ({outcome.Sha384Identifier})", outcome.Sha384Identifier == nameof(ArgumentOutOfRangeException));
                because.ItsTrue($"a P-384 key is refused at construction ({outcome.P384Ctor})", outcome.P384Ctor == nameof(ArgumentException));
                because.ItsTrue($"and found by id it is InvalidRequest ({outcome.P384Lookup})", outcome.P384Lookup == DeviceKeyErrorCategory.InvalidRequest);
                because.ItsTrue($"an RSA key is refused ({outcome.RsaCtor})", outcome.RsaCtor == nameof(ArgumentException));
                because.ItsTrue($"a key with no public key is refused ({outcome.EmptyCtor})", outcome.EmptyCtor == nameof(ArgumentException));
                because.ItsTrue($"a missing key is the store's KeyNotFound ({outcome.Missing})", outcome.Missing == DeviceKeyErrorCategory.KeyNotFound);
                because.ItsTrue($"issuing with a deleted key throws DeviceKeySigningException ({outcome.Deleted}, {outcome.DeletedCategory})", outcome.Deleted == nameof(DeviceKeySigningException) && outcome.DeletedCategory == DeviceKeyErrorCategory.KeyNotFound);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAKeyWithTrailingBytesOrExplicitCurveParameters()
    {
        When.A<RecordingDeviceKeyStore>("is given a P-256 key with a byte appended, and a P-256 key whose curve is spelled out as explicit parameters",
            () => new RecordingDeviceKeyStore(new InMemoryDeviceKeyStore()),
            store =>
            {
                DeviceKeyInfo info = CreateKey(store, "malformed");
                byte[] trailing = info.PublicKeySpki.Concat(new byte[] { 0 }).ToArray();
                string trailingCtor = Thrown(() => new DeviceKeySignatureGenerator(store, new DeviceKeyInfo { Id = new DeviceKeyId(Scope, "trailing"), PublicKeySpki = trailing }));

                DeviceKeyInfo explicitInfo = new DeviceKeyInfo { Id = new DeviceKeyId(Scope, "explicit"), PublicKeySpki = ExplicitCurveSpki() };
                string explicitMessage = string.Empty;
                string explicitCtor = Thrown(() => new DeviceKeySignatureGenerator(store, explicitInfo), ex => explicitMessage = ex.Message);
                store.Substitute = explicitInfo;
                DeviceKeyErrorCategory? explicitLookup = DeviceKeySignatureGenerator.ForKeyAsync(store, explicitInfo.Id).GetAwaiter().GetResult().Error?.Category;
                store.Substitute = null;
                return new MalformedOutcome(trailingCtor, explicitCtor, explicitMessage, explicitLookup);
            })
            .TheTest
            .ShouldPass<MalformedOutcome>((because, outcome) =>
            {
                because.ItsTrue($"trailing bytes are refused at construction ({outcome.TrailingCtor})", outcome.TrailingCtor == nameof(ArgumentException));
                because.ItsTrue($"explicit curve parameters are refused at construction ({outcome.ExplicitCtor}: {outcome.ExplicitMessage})", outcome.ExplicitCtor == nameof(ArgumentException) && outcome.ExplicitMessage.Contains("explicit parameters", StringComparison.Ordinal));
                because.ItsTrue($"and found by id they are InvalidRequest ({outcome.ExplicitLookup})", outcome.ExplicitLookup == DeviceKeyErrorCategory.InvalidRequest);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ReportACancelledSignatureTheSameWayBeforeAndDuringTheCall()
    {
        When.A<RecordingDeviceKeyStore>("signs with a token cancelled before the call, and with one cancelled while the store is still signing",
            () => new RecordingDeviceKeyStore(new InMemoryDeviceKeyStore()),
            store =>
            {
                DeviceKeyInfo info = CreateKey(store, "cancelled");
                using CancellationTokenSource before = new CancellationTokenSource();
                before.Cancel();
                DeviceKeyErrorCategory? beforeCategory = null;
                string beforeThrown = Thrown(() => new DeviceKeySignatureGenerator(store, info, cancellationToken: before.Token).SignData(new byte[] { 1 }, HashAlgorithmName.SHA256), ex => beforeCategory = (ex as DeviceKeySigningException)?.Error.Category);

                store.HoldSigns = true;
                using CancellationTokenSource during = new CancellationTokenSource();
                during.CancelAfter(TimeSpan.FromMilliseconds(200));
                DeviceKeyErrorCategory? duringCategory = null;
                System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
                string duringThrown = Thrown(() => new DeviceKeySignatureGenerator(store, info, cancellationToken: during.Token).SignData(new byte[] { 1 }, HashAlgorithmName.SHA256), ex => duringCategory = (ex as DeviceKeySigningException)?.Error.Category);
                clock.Stop();
                store.HoldSigns = false;

                store.LeakCancellation = true;
                DeviceKeyErrorCategory? leakedCategory = null;
                string leaked = Thrown(() => new DeviceKeySignatureGenerator(store, info).SignData(new byte[] { 1 }, HashAlgorithmName.SHA256), ex => leakedCategory = (ex as DeviceKeySigningException)?.Error.Category);
                store.LeakCancellation = false;
                return new CancelOutcome(beforeThrown, beforeCategory, duringThrown, duringCategory, clock.Elapsed, leaked, leakedCategory);
            })
            .TheTest
            .ShouldPass<CancelOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a token cancelled before the call is DeviceKeySigningException Cancelled ({outcome.Before}, {outcome.BeforeCategory})", outcome.Before == nameof(DeviceKeySigningException) && outcome.BeforeCategory == DeviceKeyErrorCategory.Cancelled);
                because.ItsTrue($"so is one cancelled during the call ({outcome.During}, {outcome.DuringCategory})", outcome.During == nameof(DeviceKeySigningException) && outcome.DuringCategory == DeviceKeyErrorCategory.Cancelled);
                because.ItsTrue($"and the blocked call returns when cancelled, not when the store gives up ({outcome.DuringElapsed.TotalMilliseconds:F0} ms)", outcome.DuringElapsed < TimeSpan.FromSeconds(10));
                because.ItsTrue($"a cancellation the store threw on its own, with the caller's token untouched, is a PlatformFailure ({outcome.Leaked}, {outcome.LeakedCategory})", outcome.Leaked == nameof(DeviceKeySigningException) && outcome.LeakedCategory == DeviceKeyErrorCategory.PlatformFailure);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseToBlockAThreadWithASynchronizationContextForAKeyThatPrompts()
    {
        When.A<RecordingDeviceKeyStore>("signs with a user-presence key and a no-prompt key, with and without a synchronization context on the thread",
            () => new RecordingDeviceKeyStore(new InMemoryDeviceKeyStore()),
            store =>
            {
                DeviceKeyInfo created = CreateKey(store, "prompting");
                DeviceKeyInfo prompting = new DeviceKeyInfo { Id = created.Id, PublicKeySpki = created.PublicKeySpki, Access = DeviceKeyAccess.UserPresence };
                byte[] data = new byte[] { 9, 9, 9 };
                SynchronizationContext? original = SynchronizationContext.Current;
                string promptingOnUi;
                string quietOnUi;
                try
                {
                    SynchronizationContext.SetSynchronizationContext(new SynchronizationContext());
                    promptingOnUi = Thrown(() => new DeviceKeySignatureGenerator(store, prompting).SignData(data, HashAlgorithmName.SHA256));
                    quietOnUi = Thrown(() => new DeviceKeySignatureGenerator(store, created).SignData(data, HashAlgorithmName.SHA256));
                }
                finally
                {
                    SynchronizationContext.SetSynchronizationContext(original);
                }

                string promptingOffUi = Thrown(() => new DeviceKeySignatureGenerator(store, prompting).SignData(data, HashAlgorithmName.SHA256));
                return new ContextOutcome(promptingOnUi, quietOnUi, promptingOffUi);
            })
            .TheTest
            .ShouldPass<ContextOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a key that prompts is refused on a thread with a synchronization context ({outcome.PromptingOnUi})", outcome.PromptingOnUi == nameof(InvalidOperationException));
                because.ItsTrue($"a key that never prompts still signs there ({outcome.QuietOnUi})", outcome.QuietOnUi == "nothing");
                because.ItsTrue($"and the prompting key signs from a thread without one ({outcome.PromptingOffUi})", outcome.PromptingOffUi == "nothing");
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseASignatureFromAKeyReplacedUnderTheSameIdAndKeepItsOwnPublicKey()
    {
        When.A<RecordingDeviceKeyStore>("has its key replaced under the same id, and has the caller's public-key array overwritten",
            () => new RecordingDeviceKeyStore(new InMemoryDeviceKeyStore()),
            store =>
            {
                DeviceKeyInfo original = CreateKey(store, "replaced");
                DeviceKeySignatureGenerator stale = new DeviceKeySignatureGenerator(store, original);
                store.DeleteAsync(original.Id).GetAwaiter().GetResult();
                DeviceKeyInfo replacement = CreateKey(store, "replaced");
                DeviceKeyErrorCategory? replacedCategory = null;
                string replaced = Thrown(() => stale.SignData(new byte[] { 1, 2 }, HashAlgorithmName.SHA256), ex => replacedCategory = (ex as DeviceKeySigningException)?.Error.Category);

                byte[] callerArray = (byte[])replacement.PublicKeySpki.Clone();
                DeviceKeyInfo callerInfo = new DeviceKeyInfo { Id = replacement.Id, PublicKeySpki = callerArray };
                DeviceKeySignatureGenerator generator = new DeviceKeySignatureGenerator(store, callerInfo);
                Array.Clear(callerArray);
                using X509Certificate2 certificate = SelfIssued(generator, "CN=kept");
                bool keptKey = certificate.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(replacement.PublicKeySpki);
                return new ReplacedOutcome(replaced, replacedCategory, keptKey);
            })
            .TheTest
            .ShouldPass<ReplacedOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a signature from the replacement key is refused at issuance ({outcome.Replaced}, {outcome.ReplacedCategory})", outcome.Replaced == nameof(DeviceKeySigningException) && outcome.ReplacedCategory == DeviceKeyErrorCategory.PlatformFailure);
                because.ItsTrue("the generator keeps the public key it validated, even if the caller's array changes", outcome.KeptKey);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void KeepCertificatesAndTaggedPayloadsApart()
    {
        When.A<RecordingDeviceKeyStore>("issues a certificate, and is compared with every tag a device key signs or that is reserved",
            () => new RecordingDeviceKeyStore(new InMemoryDeviceKeyStore()),
            store =>
            {
                using X509Certificate2 certificate = SelfIssued(new DeviceKeySignatureGenerator(store, CreateKey(store, "apart")), "CN=apart");
                byte firstTbsByte = store.Signed[store.Signed.Count - 1][0];
                string[] tags = TaggedPayload.Tags.Concat(new[] { TaggedPayload.SealedFrame, TaggedPayload.RequestProof, TaggedPayload.Content }).ToArray();
                string[] startingLikeDer = tags.Where(tag => Encoding.UTF8.GetBytes(tag)[0] == 0x30 || !tag.StartsWith("BAM-", StringComparison.Ordinal)).ToArray();
                byte firstPayloadByte = TaggedPayload.Build(TaggedPayload.DeviceRenew, "alice", "fingerprint").Value![0];
                return new ApartOutcome(firstTbsByte, tags.Length, startingLikeDer, firstPayloadByte);
            })
            .TheTest
            .ShouldPass<ApartOutcome>((because, outcome) =>
            {
                because.ItsTrue($"what the store signs for a certificate starts with the DER SEQUENCE byte (0x{outcome.FirstTbsByte:x2})", outcome.FirstTbsByte == 0x30);
                because.ItsTrue($"every one of the {outcome.TagCount} tags starts with BAM-, never that byte ({string.Join(", ", outcome.TagsStartingLikeDer)})", outcome.TagsStartingLikeDer.Length == 0);
                because.ItsTrue($"and a built payload starts with its tag (0x{outcome.FirstPayloadByte:x2})", outcome.FirstPayloadByte == (byte)'B');
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void IssueACertificateWithAKeyInTheTpm()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<RecordingDeviceKeyStore>("issues a self-issued certificate with a TPM key",
            () => new RecordingDeviceKeyStore(new WindowsTpmDeviceKeyStore(records, TimeProvider.System)),
            store =>
            {
                DeviceKeyResult<DeviceKeyInfo> created = store.CreateAsync(new DeviceKeyCreateRequest { Scope = "test." + DeviceKeyId.NewAlias(), Alias = "tpmcert" }).GetAwaiter().GetResult();
                DeviceKeyInfo info = created.Value!;
                try
                {
                    DeviceKeySignatureGenerator generator = new DeviceKeySignatureGenerator(store, info);
                    using X509Certificate2 certificate = SelfIssued(generator, "CN=tpm device");
                    return Check(certificate, info, store) with { Protection = info.Protection };
                }
                finally
                {
                    store.DeleteAsync(info.Id).GetAwaiter().GetResult();
                    records.Refresh();
                    if (records.Exists)
                    {
                        records.Delete(true);
                    }
                }
            })
            .TheTest
            .ShouldPass<IssuedOutcome>((because, outcome) =>
            {
                because.ItsTrue($"the key is in hardware ({outcome.Protection})", outcome.Protection == DeviceKeyProtection.Hardware);
                because.ItsTrue("the certificate's signature verifies against the TPM key", outcome.Verifies);
                because.ItsTrue("the certificate's public key is the TPM key's", outcome.PublicKeyIsTheStores);
                because.ItsTrue("the TPM signed the certificate's to-be-signed bytes", outcome.SignedTheTbs);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static DeviceKeyInfo CreateKey(IDeviceKeyStore store, string alias)
    {
        return store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, Alias = alias, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
    }

    private static X509Certificate2 SelfIssued(DeviceKeySignatureGenerator generator, string name)
    {
        X500DistinguishedName subject = new X500DistinguishedName(name);
        CertificateRequest request = new CertificateRequest(subject, generator.PublicKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.DigitalSignature, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return request.Create(subject, generator, now.AddMinutes(-10), now.AddDays(2), new byte[] { 1, 3, 5, 7 });
    }

    private static IssuedOutcome Check(X509Certificate2 certificate, DeviceKeyInfo info, RecordingDeviceKeyStore store)
    {
        CertificateParts parts = Parts(certificate);
        using ECDsa devicePublic = ECDsa.Create();
        devicePublic.ImportSubjectPublicKeyInfo(info.PublicKeySpki, out _);
        bool verifies = devicePublic.VerifyData(parts.Tbs, parts.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        byte[] tampered = (byte[])parts.Tbs.Clone();
        tampered[tampered.Length - 1] ^= 0x01;
        bool tamperedFails = !devicePublic.VerifyData(tampered, parts.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        bool publicKeyIsTheStores = certificate.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(info.PublicKeySpki);
        bool signedTheTbs = store.Signed.Count > 0 && store.Signed[store.Signed.Count - 1].SequenceEqual(parts.Tbs);
        return new IssuedOutcome(verifies, tamperedFails, certificate.SignatureAlgorithm.Value ?? string.Empty, publicKeyIsTheStores, store.Signed.Count, signedTheTbs, store.Calls.ToArray(), info.Protection);
    }

    private static CertificateParts Parts(X509Certificate2 certificate)
    {
        AsnReader outer = new AsnReader(certificate.RawData, AsnEncodingRules.DER);
        AsnReader sequence = outer.ReadSequence();
        byte[] tbs = sequence.ReadEncodedValue().ToArray();
        sequence.ReadEncodedValue();
        byte[] signature = sequence.ReadBitString(out _);
        return new CertificateParts(tbs, signature);
    }

    // A P-256 public key whose curve is written out as SpecifiedECDomain parameters (RFC 3279) instead of the named-curve OID.
    private static byte[] ExplicitCurveSpki()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECParameters parameters = key.ExportExplicitParameters(false);
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier("1.2.840.10045.2.1");
                using (writer.PushSequence())
                {
                    writer.WriteInteger(1);
                    using (writer.PushSequence())
                    {
                        writer.WriteObjectIdentifier("1.2.840.10045.1.1");
                        writer.WriteIntegerUnsigned(parameters.Curve.Prime!);
                    }

                    using (writer.PushSequence())
                    {
                        writer.WriteOctetString(parameters.Curve.A!);
                        writer.WriteOctetString(parameters.Curve.B!);
                    }

                    writer.WriteOctetString(Uncompressed(parameters.Curve.G));
                    writer.WriteIntegerUnsigned(parameters.Curve.Order!);
                    writer.WriteIntegerUnsigned(parameters.Curve.Cofactor!);
                }
            }

            writer.WriteBitString(Uncompressed(parameters.Q));
        }

        return writer.Encode();
    }

    private static byte[] Uncompressed(ECPoint point)
    {
        return new byte[] { 0x04 }.Concat(point.X!).Concat(point.Y!).ToArray();
    }

    private static string Thrown(Action action, Action<Exception>? inspect = null)
    {
        try
        {
            action();
            return "nothing";
        }
        catch (Exception ex)
        {
            inspect?.Invoke(ex);
            return ex.GetType().Name;
        }
    }

    /// <summary>Wraps a store and records what the generator asks of it; can substitute the key a lookup returns.</summary>
    private sealed class RecordingDeviceKeyStore : IDeviceKeyStore
    {
        private readonly IDeviceKeyStore _inner;

        public RecordingDeviceKeyStore(IDeviceKeyStore inner)
        {
            _inner = inner;
        }

        public List<string> Calls { get; } = new List<string>();

        public List<byte[]> Signed { get; } = new List<byte[]>();

        public DeviceKeyInfo? Substitute { get; set; }

        /// <summary>When set, a signature waits until its token is cancelled, as a store showing a prompt would.</summary>
        public bool HoldSigns { get; set; }

        /// <summary>When set, a signature throws a cancellation of the store's own, breaking the store contract.</summary>
        public bool LeakCancellation { get; set; }

        public Task<DeviceKeyCapabilities> GetCapabilitiesAsync(CancellationToken cancellationToken = default)
        {
            return _inner.GetCapabilitiesAsync(cancellationToken);
        }

        public Task<DeviceKeyResult<DeviceKeyInfo>> CreateAsync(DeviceKeyCreateRequest request, CancellationToken cancellationToken = default)
        {
            return _inner.CreateAsync(request, cancellationToken);
        }

        public Task<DeviceKeyResult<DeviceKeySignature>> SignAsync(DeviceKeyId id, byte[] data, string? promptReason = null, CancellationToken cancellationToken = default)
        {
            lock (Calls)
            {
                Calls.Add(nameof(SignAsync));
                Signed.Add((byte[])data.Clone());
            }

            if (LeakCancellation)
            {
                return Task.FromCanceled<DeviceKeyResult<DeviceKeySignature>>(new CancellationToken(true));
            }

            return HoldSigns ? HeldAsync(cancellationToken) : _inner.SignAsync(id, data, promptReason, cancellationToken);
        }

        private static async Task<DeviceKeyResult<DeviceKeySignature>> HeldAsync(CancellationToken cancellationToken)
        {
            await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken).ConfigureAwait(false);
            return DeviceKeyResult<DeviceKeySignature>.Failure(DeviceKeyErrorCategory.PlatformFailure, "The held signature was never cancelled.");
        }

        public Task<DeviceKeyResult<DeviceKeyInfo>> GetAsync(DeviceKeyId id, CancellationToken cancellationToken = default)
        {
            lock (Calls)
            {
                Calls.Add(nameof(GetAsync));
            }

            return Substitute is not null && Substitute.Id == id
                ? Task.FromResult(DeviceKeyResult<DeviceKeyInfo>.Success(Substitute))
                : _inner.GetAsync(id, cancellationToken);
        }

        public Task<DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>>> ListAsync(string scope, CancellationToken cancellationToken = default)
        {
            return _inner.ListAsync(scope, cancellationToken);
        }

        public Task<DeviceKeyResult<bool>> DeleteAsync(DeviceKeyId id, CancellationToken cancellationToken = default)
        {
            return _inner.DeleteAsync(id, cancellationToken);
        }
    }

    private sealed record CertificateParts(byte[] Tbs, byte[] Signature);

    private sealed record IssuedOutcome(bool Verifies, bool TamperedFails, string SignatureAlgorithm, bool PublicKeyIsTheStores, int Signs, bool SignedTheTbs, string[] Calls, DeviceKeyProtection Protection);

    private sealed record ChainOutcome(bool Built, string Status, bool BuiltOnStranger, bool LeafVerifies, bool CarriesSubjectKey);

    private sealed record MalformedOutcome(string TrailingCtor, string ExplicitCtor, string ExplicitMessage, DeviceKeyErrorCategory? ExplicitLookup);

    private sealed record CancelOutcome(string Before, DeviceKeyErrorCategory? BeforeCategory, string During, DeviceKeyErrorCategory? DuringCategory, TimeSpan DuringElapsed, string Leaked, DeviceKeyErrorCategory? LeakedCategory);

    private sealed record ContextOutcome(string PromptingOnUi, string QuietOnUi, string PromptingOffUi);

    private sealed record ReplacedOutcome(string Replaced, DeviceKeyErrorCategory? ReplacedCategory, bool KeptKey);

    private sealed record ApartOutcome(byte FirstTbsByte, int TagCount, string[] TagsStartingLikeDer, byte FirstPayloadByte);

    private sealed record RefusalOutcome(string Sha384Sign, string Sha384Identifier, string P384Ctor, DeviceKeyErrorCategory? P384Lookup, string RsaCtor, string EmptyCtor, DeviceKeyErrorCategory? Missing, string Deleted, DeviceKeyErrorCategory? DeletedCategory);
}
