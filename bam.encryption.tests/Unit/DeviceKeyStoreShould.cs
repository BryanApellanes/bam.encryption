using System.Security.Cryptography;
using System.Text;
using Bam.Console;
using Bam.Encryption.DeviceKeys;
using Bam.Test;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Bam.Encryption.Tests.Unit;

/// <summary>
/// Pins the device-key contract (bam.encryption#24): the in-memory store's behaviour, the canonical key form and
/// fingerprint, the signed-payload format, and the Windows TPM store where a TPM is available.
/// </summary>
[UnitTestMenu("Device Key Store Should", Selector = "dks")]
public class DeviceKeyStoreShould : UnitTestMenuContainer
{
    private const string Scope = "alice.k7m2q9xz";

    [UnitTest]
    public void SignSoThatBouncyCastleVerifiesAndATamperedPayloadFails()
    {
        When.A<InMemoryDeviceKeyStore>("creates a key, signs a payload, and verifies it the way bam.protocol does",
            () => new InMemoryDeviceKeyStore(),
            (store) =>
            {
                DeviceKeyInfo info = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
                byte[] payload = TaggedPayload.Build(TaggedPayload.DeviceKey, "alice", info.Fingerprint, "laptop", "2027-02-24T00:00:00Z").Value!;
                DeviceKeySignature signature = store.SignAsync(info.Id, payload).GetAwaiter().GetResult().Value!;
                byte[] tampered = (byte[])payload.Clone();
                tampered[tampered.Length - 1] ^= 1;
                return new SignOutcome(info, signature, Verify(info.PublicKeySpki, payload, signature.Der), Verify(info.PublicKeySpki, tampered, signature.Der));
            })
        .TheTest
        .ShouldPass<SignOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the key is reported as software-protected", outcome.Info.Protection == DeviceKeyProtection.Software);
            because.ItsTrue("the alias was generated", outcome.Info.Id.Alias.Length == 16 && DeviceKeyId.IsValidName(outcome.Info.Id.Alias));
            because.ItsTrue("the fingerprint is 64 lowercase hex characters", IsLowerHex64(outcome.Info.Fingerprint));
            because.ItsTrue("the signature algorithm is the one bam.protocol verifies", outcome.Signature.Algorithm == "SHA256WITHECDSA");
            because.ItsTrue("the DER signature verifies with BouncyCastle", outcome.Verified);
            because.ItsTrue("a tampered payload does not verify", !outcome.TamperedVerified);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void GiveEveryEncodingOfAKeyTheFingerprintBamProtocolComputes()
    {
        When.A<string>("encodes one P-256 key three ways and fingerprints each",
            "P-256",
            (_) =>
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
                string bouncyCastle = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(
                    new ECPublicKeyParameters("EC", parameters.Q, new DerObjectIdentifier(DeviceKeyAlgorithm.CurveOid))).GetDerEncoded().Sha256();
                return new FingerprintOutcome(
                    CanonicalSpki.FingerprintOf(named).Value,
                    CanonicalSpki.FingerprintOf(explicitForm).Value,
                    CanonicalSpki.FingerprintOf(compressed).Value,
                    bouncyCastle,
                    named.SequenceEqual(CanonicalSpki.Canonicalize(compressed).Value!));
            })
        .TheTest
        .ShouldPass<FingerprintOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the named form matches bam.protocol's hash of the named-curve SPKI", outcome.Named == outcome.BouncyCastle);
            because.ItsTrue("the explicit-parameters form gets the same fingerprint", outcome.Explicit == outcome.Named);
            because.ItsTrue("the compressed-point form gets the same fingerprint", outcome.Compressed == outcome.Named);
            because.ItsTrue("canonicalising the compressed form gives .NET's named-curve DER", outcome.CanonicalMatchesDotNet);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseKeysThatAreNotP256()
    {
        When.A<string>("canonicalises a P-384 key, an RSA key and garbage",
            "not P-256",
            (_) =>
            {
                using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                using RSA rsa = RSA.Create(2048);
                return new RefusalOutcome(
                    CanonicalSpki.Canonicalize(p384.ExportSubjectPublicKeyInfo()).Error?.Category,
                    CanonicalSpki.Canonicalize(rsa.ExportSubjectPublicKeyInfo()).Error?.Category,
                    CanonicalSpki.Canonicalize(new byte[] { 1, 2, 3 }).Error?.Category,
                    CanonicalSpki.Canonicalize(Array.Empty<byte>()).Error?.Category);
            })
        .TheTest
        .ShouldPass<RefusalOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("P-384 is refused", outcome.P384 == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("RSA is refused", outcome.Rsa == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("garbage is refused, not thrown", outcome.Garbage == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("an empty key is refused", outcome.Empty == DeviceKeyErrorCategory.InvalidRequest);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReportEveryRefusalAsItsCategory()
    {
        When.A<InMemoryDeviceKeyStore>("makes each kind of bad request",
            () => new InMemoryDeviceKeyStore(),
            (store) =>
            {
                DeviceKeyId id = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, Alias = "laptop", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!.Id;
                using CancellationTokenSource cancelled = new CancellationTokenSource();
                cancelled.Cancel();
                DeviceKeyErrorCategory? biometry = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, Access = DeviceKeyAccess.Biometry, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? duplicate = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, Alias = "laptop", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? defaultMinimum = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope }).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? strongBox = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.StrongBox }).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? badScope = store.CreateAsync(new DeviceKeyCreateRequest { Scope = "../etc", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? emptyData = store.SignAsync(id, Array.Empty<byte>()).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? cancel = store.SignAsync(id, new byte[] { 1 }, null, cancelled.Token).GetAwaiter().GetResult().Error?.Category;
                bool firstDelete = store.DeleteAsync(id).GetAwaiter().GetResult().Value;
                DeviceKeyResult<bool> secondDelete = store.DeleteAsync(id).GetAwaiter().GetResult();
                DeviceKeyErrorCategory? afterDelete = store.SignAsync(id, new byte[] { 1 }).GetAwaiter().GetResult().Error?.Category;
                return new CategoryOutcome(biometry, defaultMinimum, strongBox, duplicate, badScope, emptyData, cancel, firstDelete, secondDelete.Succeeded && !secondDelete.Value, afterDelete);
            })
        .TheTest
        .ShouldPass<CategoryOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("an access policy the store cannot enforce is NotSupported", outcome.Biometry == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue("the default minimum (Hardware) is refused by a software store", outcome.DefaultMinimum == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue("a StrongBox minimum is refused too", outcome.StrongBox == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue("a reused alias is AlreadyExists", outcome.Duplicate == DeviceKeyErrorCategory.AlreadyExists);
            because.ItsTrue("a path-like scope is InvalidRequest", outcome.BadScope == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("signing nothing is InvalidRequest", outcome.EmptyData == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("a cancelled token is Cancelled", outcome.Cancel == DeviceKeyErrorCategory.Cancelled);
            because.ItsTrue("the first delete removes the key", outcome.FirstDelete);
            because.ItsTrue("deleting again succeeds and reports nothing removed", outcome.SecondDeleteIdempotent);
            because.ItsTrue("signing with a deleted key is KeyNotFound", outcome.AfterDelete == DeviceKeyErrorCategory.KeyNotFound);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepTheScopeOutOfIdsAndMessages()
    {
        When.A<InMemoryDeviceKeyStore>("formats an id and makes a duplicate, a missing key and a bad scope, all with a marker scope (bam.encryption#79)",
            () => new InMemoryDeviceKeyStore(),
            (store) =>
            {
                const string marker = "marker.handle.79";
                DeviceKeyId id = store.CreateAsync(new DeviceKeyCreateRequest { Scope = marker, Alias = "laptop", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!.Id;
                string? duplicate = store.CreateAsync(new DeviceKeyCreateRequest { Scope = marker, Alias = "laptop", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Error?.Message;
                string? missing = store.SignAsync(new DeviceKeyId(marker, "phone"), new byte[] { 1 }).GetAwaiter().GetResult().Error?.Message;
                string? badScope = store.CreateAsync(new DeviceKeyCreateRequest { Scope = "Marker.Handle.79", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Error?.Message;
                string? badListScope = store.ListAsync("Marker.Handle.79").GetAwaiter().GetResult().Error?.Message;
                return new RedactionOutcome(id.ToString(), duplicate, missing, badScope, badListScope);
            })
        .TheTest
        .ShouldPass<RedactionOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"an id formats with its alias and without its scope ({outcome.Formatted})", outcome.Formatted == "DeviceKeyId { Scope = (redacted), Alias = laptop }");
            because.ItsTrue($"a duplicate names the alias, not the scope ({outcome.Duplicate})", outcome.Duplicate is not null && outcome.Duplicate.Contains("'laptop'") && !Names(outcome.Duplicate));
            because.ItsTrue($"so does a missing key ({outcome.Missing})", outcome.Missing is not null && outcome.Missing.Contains("'phone'") && !Names(outcome.Missing));
            because.ItsTrue($"a bad scope is refused without being repeated ({outcome.BadScope})", outcome.BadScope is not null && !Names(outcome.BadScope));
            because.ItsTrue($"listing a bad scope too ({outcome.BadListScope})", outcome.BadListScope is not null && !Names(outcome.BadListScope));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static bool Names(string message) => message.Contains("marker.handle.79", StringComparison.OrdinalIgnoreCase);

    [UnitTest]
    public void ListOnlyTheKeysOfOneScopeOldestFirst()
    {
        When.A<InMemoryDeviceKeyStore>("creates keys in two scopes at different times",
            () => new InMemoryDeviceKeyStore(new SteppingClock()),
            (store) =>
            {
                store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, Alias = "second-made-first", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult();
                store.CreateAsync(new DeviceKeyCreateRequest { Scope = "bob.aaaaaaaa", Alias = "other", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult();
                store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, Alias = "a-made-later", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult();
                return store.ListAsync(Scope).GetAwaiter().GetResult().Value!.Select(info => info.Id.Alias).ToList();
            })
        .TheTest
        .ShouldPass<List<string>>((because, _, aliases) =>
        {
            because.ItsTrue("only this scope's two keys are listed", aliases.Count == 2);
            because.ItsTrue("the oldest key comes first", aliases[0] == "second-made-first" && aliases[1] == "a-made-later");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReserveTheAipPayloadTags()
    {
        When.A<string>("lists the three AIP tags as reserved and refuses to build them (bam.encryption#64)",
            "aip",
            (_) =>
            {
                string[] aip = { TaggedPayload.AipPackage, TaggedPayload.AipRevision, TaggedPayload.AipSuccession };
                string[] all = TaggedPayload.Tags.Concat(TaggedPayload.ReservedTags).ToArray();
                return new AipTagsOutcome(
                    aip,
                    aip.All(tag => TaggedPayload.ReservedTags.Contains(tag, StringComparer.Ordinal)),
                    aip.Any(tag => TaggedPayload.Tags.Contains(tag, StringComparer.Ordinal)),
                    aip.Select(tag => TaggedPayload.Build(tag, "field").Error?.Category).ToArray(),
                    all.Distinct(StringComparer.Ordinal).Count() == all.Length);
            })
        .TheTest
        .ShouldPass<AipTagsOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the tags are BAM-AIP-PACKAGE-1, BAM-AIP-REVISION-1 and BAM-AIP-SUCCESSION-1", outcome.Tags.SequenceEqual(new[] { "BAM-AIP-PACKAGE-1", "BAM-AIP-REVISION-1", "BAM-AIP-SUCCESSION-1" }));
            because.ItsTrue("each is listed in ReservedTags", outcome.AllReserved);
            because.ItsTrue("none is a tag Build accepts", !outcome.AnyBuildable);
            because.ItsTrue("Build refuses each as an invalid request", outcome.BuildErrors.Length == 3 && outcome.BuildErrors.All(category => category == DeviceKeyErrorCategory.InvalidRequest));
            because.ItsTrue("no tag, signed or reserved, is listed twice", outcome.AllDistinct);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReserveTheAccessStatementTag()
    {
        When.A<string>("lists the access statement tag as reserved and refuses to build it (bam.protocol#242)",
            TaggedPayload.Access,
            (tag) =>
            {
                string[] all = TaggedPayload.Tags.Concat(TaggedPayload.ReservedTags).ToArray();
                return new AccessTagOutcome(
                    tag,
                    TaggedPayload.ReservedTags.Contains(tag, StringComparer.Ordinal),
                    TaggedPayload.Tags.Contains(tag, StringComparer.Ordinal),
                    TaggedPayload.Build(tag, "field").Error?.Category,
                    all.Distinct(StringComparer.Ordinal).Count() == all.Length);
            })
        .TheTest
        .ShouldPass<AccessTagOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the tag is BAM-ACCESS-1 ({outcome.Tag})", outcome.Tag == "BAM-ACCESS-1");
            because.ItsTrue("it's listed in ReservedTags", outcome.Reserved);
            because.ItsTrue("it isn't a tag Build accepts", !outcome.Buildable);
            because.ItsTrue($"Build refuses it as an invalid request ({outcome.BuildError})", outcome.BuildError == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("no tag, signed or reserved, is listed twice", outcome.AllDistinct);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BuildKeyBindEntriesAndReserveTheirReceiptTag()
    {
        When.A<string>("builds a key binding entry and refuses to build its receipt (bam.protocol#338)",
            TaggedPayload.KeyBind,
            (tag) =>
            {
                string[] all = TaggedPayload.Tags.Concat(TaggedPayload.ReservedTags).ToArray();
                DeviceKeyResult<byte[]> entry = TaggedPayload.Build(tag, "account:" + new string('a', 64), "op:unbind");
                return new KeyBindTagsOutcome(
                    tag,
                    TaggedPayload.KeyBindReceipt,
                    TaggedPayload.Tags.Contains(tag, StringComparer.Ordinal),
                    entry.Value is null ? string.Empty : Encoding.UTF8.GetString(entry.Value),
                    TaggedPayload.ReservedTags.Contains(TaggedPayload.KeyBindReceipt, StringComparer.Ordinal),
                    TaggedPayload.Build(TaggedPayload.KeyBindReceipt, "field").Error?.Category,
                    all.Distinct(StringComparer.Ordinal).Count() == all.Length);
            })
        .TheTest
        .ShouldPass<KeyBindTagsOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the entry tag is BAM-KEYBIND-1 ({outcome.EntryTag})", outcome.EntryTag == "BAM-KEYBIND-1");
            because.ItsTrue($"the receipt tag is BAM-KEYBIND-RECEIPT-1 ({outcome.ReceiptTag})", outcome.ReceiptTag == "BAM-KEYBIND-RECEIPT-1");
            because.ItsTrue("Build accepts the entry tag", outcome.EntryBuildable);
            because.ItsTrue("an entry is the tag, then one line per field", outcome.Entry == "BAM-KEYBIND-1\naccount:" + new string('a', 64) + "\nop:unbind");
            because.ItsTrue("the receipt tag is reserved", outcome.ReceiptReserved);
            because.ItsTrue($"Build refuses the receipt tag as an invalid request ({outcome.ReceiptBuildError})", outcome.ReceiptBuildError == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("no tag, signed or reserved, is listed twice", outcome.AllDistinct);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReserveTheAccountJoinAndVouchTags()
    {
        When.A<string>("lists the account join and vouch tags as reserved and refuses to build them (bam.encryption#88, bam.encryption#89)",
            "join-and-vouch",
            (_) =>
            {
                string[] tags = { TaggedPayload.AccountJoin, TaggedPayload.Vouch };
                string[] all = TaggedPayload.Tags.Concat(TaggedPayload.ReservedTags).ToArray();
                string[] prefixPairs = all
                    .SelectMany(shorter => all.Where(longer => !ReferenceEquals(shorter, longer) && longer.StartsWith(shorter, StringComparison.Ordinal)).Select(longer => shorter + " < " + longer))
                    .ToArray();
                return new AccountJoinAndVouchTagsOutcome(
                    tags,
                    tags.All(tag => TaggedPayload.ReservedTags.Contains(tag, StringComparer.Ordinal)),
                    tags.Any(tag => TaggedPayload.Tags.Contains(tag, StringComparer.Ordinal)),
                    tags.Select(tag => TaggedPayload.Build(tag, "field").Error?.Category).ToArray(),
                    all.Distinct(StringComparer.Ordinal).Count() == all.Length,
                    prefixPairs);
            })
        .TheTest
        .ShouldPass<AccountJoinAndVouchTagsOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the tags are BAM-ACCOUNT-JOIN-1 and BAM-VOUCH-1, as bam.protocol spells them", outcome.Tags.SequenceEqual(new[] { "BAM-ACCOUNT-JOIN-1", "BAM-VOUCH-1" }));
            because.ItsTrue("each is listed in ReservedTags", outcome.AllReserved);
            because.ItsTrue("neither is a tag Build accepts", !outcome.AnyBuildable);
            because.ItsTrue("Build refuses each as an invalid request", outcome.BuildErrors.Length == 2 && outcome.BuildErrors.All(category => category == DeviceKeyErrorCategory.InvalidRequest));
            because.ItsTrue("no tag, signed or reserved, is listed twice", outcome.AllDistinct);
            because.ItsTrue($"no tag is a prefix of another ({string.Join(", ", outcome.PrefixPairs)})", outcome.PrefixPairs.Length == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BuildAccountKeyAndProfilePayloadsUnderTheSameRules()
    {
        When.A<string>("builds an account key entry and a profile payload, and bad ones of each",
            "account",
            (_) =>
            {
                string account = new string('a', 64);
                byte[] entry = TaggedPayload.Build(TaggedPayload.AccountKey, "account:" + account, "seq:1", "prev:" + new string('b', 64), "op:unlink", "domain:" + new string('c', 64), "signer:" + account).Value!;
                byte[] profile = TaggedPayload.Build(TaggedPayload.Profile, account, "www.whoiam.is", "3", new string('d', 64)).Value!;
                return new AccountPayloadOutcome(
                    Encoding.UTF8.GetString(entry),
                    Encoding.UTF8.GetString(profile),
                    TaggedPayload.Build(TaggedPayload.AccountKey, "account:" + account, "seq:1\nop:genesis").Error?.Category,
                    TaggedPayload.Build(TaggedPayload.Profile, account, "www.whoiam.is\u0000", "3").Error?.Category,
                    TaggedPayload.Tags.Contains(TaggedPayload.AccountKey) && TaggedPayload.Tags.Contains(TaggedPayload.Profile),
                    TaggedPayload.Tags.Concat(TaggedPayload.ReservedTags).Distinct(StringComparer.Ordinal).Count() == TaggedPayload.Tags.Count + TaggedPayload.ReservedTags.Count
                        && TaggedPayload.ReservedTags.Contains(TaggedPayload.Content) && TaggedPayload.ReservedTags.Contains(TaggedPayload.RequestProof2) && TaggedPayload.ReservedTags.Contains(TaggedPayload.Receipt)
                        && TaggedPayload.ReservedTags.All(reserved => TaggedPayload.Build(reserved, "account:" + account).Error?.Category == DeviceKeyErrorCategory.InvalidRequest));
            })
        .TheTest
        .ShouldPass<AccountPayloadOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("an account key entry is the tag, then one key:value line per field", outcome.Entry == "BAM-ACCOUNT-KEY-1\naccount:" + new string('a', 64) + "\nseq:1\nprev:" + new string('b', 64) + "\nop:unlink\ndomain:" + new string('c', 64) + "\nsigner:" + new string('a', 64));
            because.ItsTrue("a profile payload is the tag, account id, domain, version and projection hash", outcome.Profile == "BAM-PROFILE-1\n" + new string('a', 64) + "\nwww.whoiam.is\n3\n" + new string('d', 64));
            because.ItsTrue("a newline smuggled into an account key field is refused", outcome.EntryNewLine == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("a control character in a profile field is refused", outcome.ProfileControl == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("both tags are accepted", outcome.BothListed);
            because.ItsTrue("every tag, signed or reserved, is distinct, and Build refuses each reserved one (sealed frame, request proofs, content, receipt), which other code builds", outcome.TagsDistinct);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BuildPayloadsByteForByteAndRefuseAmbiguousOnes()
    {
        When.A<string>("builds a pairing payload and some bad ones",
            TaggedPayload.DevicePair,
            (tag) =>
            {
                byte[] payload = TaggedPayload.Build(tag, "alice", "ABCD-EFGH", "Bryan's laptop").Value!;
                return new PayloadOutcome(
                    Encoding.UTF8.GetString(payload),
                    TaggedPayload.Build(tag, "alice", "line\nbreak").Error?.Category,
                    TaggedPayload.Build(tag, "tab\there").Error?.Category,
                    TaggedPayload.Tags.SelectMany(each => new[] { TaggedPayload.Build(each, "alice", "line" + (char)0x2028 + "separator"), TaggedPayload.Build(each, "paragraph" + (char)0x2029 + "separator") }).Count(built => built.Error?.Category == DeviceKeyErrorCategory.InvalidRequest && built.Error.Message.Contains("line or paragraph separator", StringComparison.Ordinal)),
                    TaggedPayload.Tags.SelectMany(each => new[] { TaggedPayload.Build(each, "alice", "line" + " " + "separator"), TaggedPayload.Build(each, "paragraph" + " " + "separator") }).Count(built => built.Succeeded),
                    TaggedPayload.Tags.Count * 2,
                    TaggedPayload.Build(TaggedPayload.RequestProof, "x").Error?.Category,
                    TaggedPayload.Build("BAM-DEVICE-KEY-2", "x").Error?.Category,
                    TaggedPayload.ChallengeFor(payload) == Convert.ToBase64String(SHA256.HashData(payload)).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
            })
        .TheTest
        .ShouldPass<PayloadOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the tag comes first, fields follow one per line, no trailing newline", outcome.Text == "BAM-DEVICE-PAIR-1\nalice\nABCD-EFGH\nBryan's laptop");
            because.ItsTrue("a newline in a field is refused", outcome.NewLine == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("any control character is refused", outcome.Tab == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"U+2028 and U+2029 are refused for every tag, as separators ({outcome.SeparatorsRefused} of {outcome.SeparatorCases})", outcome.SeparatorsRefused == outcome.SeparatorCases && outcome.SeparatorCases > 0);
            because.ItsTrue($"and the same fields with a space instead build for every tag, so it's the separator being refused ({outcome.ControlsBuilt} of {outcome.SeparatorCases})", outcome.ControlsBuilt == outcome.SeparatorCases);
            because.ItsTrue("the request-proof tag cannot be built here", outcome.RequestProof == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("an unknown tag is refused", outcome.Unknown == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("the challenge is base64url of the payload's SHA-256", outcome.ChallengeMatches);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepAKeyInTheTpmAndSignWithIt()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo roundTripRecords = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<WindowsTpmDeviceKeyStore>("creates a TPM key, signs, lists, and deletes it",
            () => new WindowsTpmDeviceKeyStore(roundTripRecords, TimeProvider.System),
            (store) =>
            {
                string scope = "test." + DeviceKeyId.NewAlias();
                DeviceKeyErrorCategory? strongBox = store.CreateAsync(new DeviceKeyCreateRequest { Scope = scope, Alias = "sb", MinimumProtection = DeviceKeyProtection.StrongBox }).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyResult<DeviceKeyInfo> created = store.CreateAsync(new DeviceKeyCreateRequest { Scope = scope, Alias = "tpm", AttestationChallenge = new byte[] { 1, 2, 3 } }).GetAwaiter().GetResult();
                try
                {
                    DeviceKeyInfo info = created.Value!;
                    byte[] payload = TaggedPayload.Build(TaggedPayload.DeviceRenew, "alice", info.Fingerprint).Value!;
                    DeviceKeySignature signature = store.SignAsync(info.Id, payload).GetAwaiter().GetResult().Value!;
                    int listed = store.ListAsync(scope).GetAwaiter().GetResult().Value!.Count;
                    bool deleted = store.DeleteAsync(info.Id).GetAwaiter().GetResult().Value;
                    DeviceKeyErrorCategory? afterDelete = store.GetAsync(info.Id).GetAwaiter().GetResult().Error?.Category;
                    return new TpmOutcome(strongBox, info.Attestation == null, info.Protection, Verify(info.PublicKeySpki, payload, signature.Der), listed, deleted, afterDelete);
                }
                finally
                {
                    store.DeleteAsync(new DeviceKeyId(scope, "tpm")).GetAwaiter().GetResult();
                }
            })
        .TheTest
        .ShouldPass<TpmOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("a StrongBox minimum is refused by the TPM store", outcome.StrongBox == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue("the TPM store gives no attestation yet, even with a challenge", outcome.NoAttestation);
            because.ItsTrue("the key is reported as hardware-protected", outcome.Protection == DeviceKeyProtection.Hardware);
            because.ItsTrue("the TPM signature verifies with BouncyCastle", outcome.Verified);
            because.ItsTrue("the key is listed", outcome.Listed == 1);
            because.ItsTrue("delete removed it", outcome.Deleted);
            because.ItsTrue("it is gone afterwards", outcome.AfterDelete == DeviceKeyErrorCategory.KeyNotFound);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(roundTripRecords);
    }

    [UnitTest]
    public void RefuseNamesThatTwoStoresCouldMapToOneFile()
    {
        When.A<string[]>("checks names that collide on disk or are Windows device names",
            new[] { "alice.", "alice\n", "alice..", "alice-", "nul", "nul.x", "con", "com1", "lpt9.k7", "aux", "-alice", "" },
            (refused) => new NameOutcome(
                refused.Where(DeviceKeyId.IsValidName).ToList(),
                new[] { "a", "a.b", "a..b", "alice.k7m2q9xz", "console", "nully", "com10", new string('a', 64) }.Where(name => !DeviceKeyId.IsValidName(name)).ToList(),
                DeviceKeyId.IsValidName(new string('a', 65))))
        .TheTest
        .ShouldPass<NameOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a trailing dot or dash, a trailing newline and the device names are refused (accepted: {string.Join(",", outcome.WronglyAccepted)})", outcome.WronglyAccepted.Count == 0);
            because.ItsTrue($"ordinary names still pass (refused: {string.Join(",", outcome.WronglyRefused)})", outcome.WronglyRefused.Count == 0);
            because.ItsTrue("65 characters is too long", !outcome.SixtyFiveAccepted);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseEveryMangledKeyWithoutThrowing()
    {
        When.A<string>("mutates every byte of a valid P-256 key and canonicalises each result",
            "P-256",
            (_) =>
            {
                using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                byte[] valid = key.ExportSubjectPublicKeyInfo();
                string original = CanonicalSpki.FingerprintOf(valid).Value!;
                byte[] badPrefix = (byte[])valid.Clone();
                badPrefix[valid.Length - 65] = 0xB8;
                int thrown = 0;
                int wrongFingerprint = 0;
                for (int position = 0; position < valid.Length; position++)
                {
                    for (int value = 0; value < 256; value++)
                    {
                        if (value == valid[position])
                        {
                            continue;
                        }
                        byte[] mutated = (byte[])valid.Clone();
                        mutated[position] = (byte)value;
                        try
                        {
                            DeviceKeyResult<string> fingerprint = CanonicalSpki.FingerprintOf(mutated);
                            if (fingerprint.Succeeded && fingerprint.Value != original)
                            {
                                wrongFingerprint++;
                            }
                        }
                        catch (Exception)
                        {
                            thrown++;
                        }
                    }
                }
                return new MangledOutcome(CanonicalSpki.Canonicalize(badPrefix).Error?.Category, thrown, wrongFingerprint);
            })
        .TheTest
        .ShouldPass<MangledOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("a bad point prefix (0xB8) is InvalidRequest", outcome.BadPrefix == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue($"no mutation throws ({outcome.Thrown} did)", outcome.Thrown == 0);
            because.ItsTrue($"a mutation that is accepted is the same key ({outcome.WrongFingerprint} were not)", outcome.WrongFingerprint == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAFieldThatIsNotValidText()
    {
        When.A<string>("builds payloads with lone surrogates and with a real surrogate pair",
            TaggedPayload.DeviceKey,
            (tag) => new SurrogateOutcome(
                TaggedPayload.Build(tag, "abc\uD800").Error?.Category,
                TaggedPayload.Build(tag, "\uDC00abc").Error?.Category,
                TaggedPayload.Build(tag, "\uD83D\uDE00 laptop").Succeeded,
                TaggedPayload.Tags is string[]))
        .TheTest
        .ShouldPass<SurrogateOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("a trailing high surrogate is InvalidRequest", outcome.LoneHigh == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("a leading low surrogate is InvalidRequest", outcome.LoneLow == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("an emoji (a valid pair) is accepted", outcome.PairAccepted);
            because.ItsTrue("the tag list cannot be cast back to an array and edited", !outcome.TagsAreArray);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void GetKeysAndRefuseOnceDisposed()
    {
        When.A<InMemoryDeviceKeyStore>("gets a key, makes undefined and invalid requests, then disposes the store",
            () => new InMemoryDeviceKeyStore(),
            (store) =>
            {
                DeviceKeyInfo created = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, Alias = "phone", MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
                DeviceKeyInfo? got = store.GetAsync(created.Id).GetAwaiter().GetResult().Value;
                DeviceKeyErrorCategory? missing = store.GetAsync(new DeviceKeyId(Scope, "nothing")).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? undefinedAccess = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, Access = (DeviceKeyAccess)99, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? undefinedProtection = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = (DeviceKeyProtection)99 }).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyErrorCategory? badListScope = store.ListAsync("Not A Scope").GetAwaiter().GetResult().Error?.Category;
                store.Dispose();
                DeviceKeyCapabilities afterDispose = store.GetCapabilitiesAsync().GetAwaiter().GetResult();
                return new DisposedOutcome(
                    got != null && got.Fingerprint == created.Fingerprint && got.PublicKeySpki.SequenceEqual(created.PublicKeySpki),
                    missing, undefinedAccess, undefinedProtection, badListScope,
                    store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Error?.Category,
                    store.SignAsync(created.Id, new byte[] { 1 }).GetAwaiter().GetResult().Error?.Category,
                    store.GetAsync(created.Id).GetAwaiter().GetResult().Error?.Category,
                    store.ListAsync(Scope).GetAwaiter().GetResult().Error?.Category,
                    afterDispose.IsSupported);
            })
        .TheTest
        .ShouldPass<DisposedOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("GetAsync returns the key as created", outcome.GotSameKey);
            because.ItsTrue("an unknown alias is KeyNotFound", outcome.Missing == DeviceKeyErrorCategory.KeyNotFound);
            because.ItsTrue("an undefined access value is InvalidRequest", outcome.UndefinedAccess == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("an undefined protection value is InvalidRequest", outcome.UndefinedProtection == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("listing an invalid scope is InvalidRequest", outcome.BadListScope == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("create after dispose is NotSupported", outcome.CreateAfter == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue("sign after dispose is NotSupported", outcome.SignAfter == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue("get after dispose is NotSupported", outcome.GetAfter == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue("list after dispose is NotSupported", outcome.ListAfter == DeviceKeyErrorCategory.NotSupported);
            because.ItsTrue("capabilities say unsupported after dispose", !outcome.SupportedAfter);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void ReportBadTpmRecordsAsFailuresWithoutThrowingOrDeleting()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<WindowsTpmDeviceKeyStore>("damages TPM key records in each way and reads them back",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                string scope = "test." + DeviceKeyId.NewAlias();
                string[] aliases = { "empty", "null", "biometry", "undefined", "missing", "nocreated", "gone" };
                try
                {
                    foreach (string alias in aliases)
                    {
                        Created(store, new DeviceKeyCreateRequest { Scope = scope, Alias = alias });
                    }
                    DeviceKeyErrorCategory? duplicate = store.CreateAsync(new DeviceKeyCreateRequest { Scope = scope, Alias = "empty" }).GetAwaiter().GetResult().Error?.Category;
                    string scopeDirectory = Path.Combine(records.FullName, scope);
                    File.WriteAllText(Path.Combine(scopeDirectory, "empty.json"), string.Empty);
                    File.WriteAllText(Path.Combine(scopeDirectory, "null.json"), "null");
                    File.WriteAllText(Path.Combine(scopeDirectory, "biometry.json"), "{\"CreatedUtc\":\"2026-11-26T00:00:00+00:00\",\"Access\":4}");
                    File.WriteAllText(Path.Combine(scopeDirectory, "undefined.json"), "{\"CreatedUtc\":\"2026-11-26T00:00:00+00:00\",\"Access\":99}");
                    File.Delete(Path.Combine(scopeDirectory, "missing.json"));
                    File.WriteAllText(Path.Combine(scopeDirectory, "nocreated.json"), "{\"Access\":0}");
                    using (CngKey gone = CngKey.Open("bam.devicekey." + scope + "+gone", new CngProvider(WindowsTpmDeviceKeyStore.ProviderName)))
                    {
                        gone.Delete();
                    }
                    List<DeviceKeyErrorCategory?> categories = new[] { "empty", "null", "biometry", "undefined", "missing", "nocreated" }
                        .Select(alias => store.GetAsync(new DeviceKeyId(scope, alias)).GetAwaiter().GetResult().Error?.Category).ToList();
                    DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>> listed = store.ListAsync(scope).GetAwaiter().GetResult();
                    bool goneRecordKept = File.Exists(Path.Combine(scopeDirectory, "gone.json"));
                    DeviceKeyErrorCategory? goneCategory = store.GetAsync(new DeviceKeyId(scope, "gone")).GetAwaiter().GetResult().Error?.Category;
                    DeviceKeyResult<bool> goneDeleted = store.DeleteAsync(new DeviceKeyId(scope, "gone")).GetAwaiter().GetResult();
                    return new BadRecordOutcome(duplicate, categories, listed.Succeeded, listed.Value?.Count ?? -1, goneRecordKept, goneCategory,
                        goneDeleted.Succeeded && !File.Exists(Path.Combine(scopeDirectory, "gone.json")),
                        Directory.GetFiles(scopeDirectory, "*.tmp").Length);
                }
                finally
                {
                    foreach (string alias in aliases)
                    {
                        store.DeleteAsync(new DeviceKeyId(scope, alias)).GetAwaiter().GetResult();
                    }
                }
            })
        .TheTest
        .ShouldPass<BadRecordOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("a reused alias is AlreadyExists", outcome.Duplicate == DeviceKeyErrorCategory.AlreadyExists);
            because.ItsTrue($"an empty, null, wrong-access, undefined-access or missing record is PlatformFailure ({string.Join(",", outcome.Categories)})", outcome.Categories.All(category => category == DeviceKeyErrorCategory.PlatformFailure));
            because.ItsTrue("listing still succeeds and lists none of the damaged keys", outcome.ListSucceeded && outcome.Listed == 0);
            because.ItsTrue("a read leaves a stale record in place", outcome.GoneRecordKept);
            because.ItsTrue("a key whose TPM key is gone is KeyNotFound", outcome.GoneCategory == DeviceKeyErrorCategory.KeyNotFound);
            because.ItsTrue("DeleteAsync removes the stale record", outcome.GoneDeleted);
            because.ItsTrue("no temporary record files are left behind", outcome.TemporaryFiles == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void KeepNoTpmKeyWhenItsRecordCannotBeWritten()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<WindowsTpmDeviceKeyStore>("creates a key where a file blocks the scope's record directory, then retries",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                string scope = "test." + DeviceKeyId.NewAlias();
                records.Create();
                string blocker = Path.Combine(records.FullName, scope);
                File.WriteAllText(blocker, "not a directory");
                try
                {
                    DeviceKeyResult<DeviceKeyInfo> blocked = store.CreateAsync(new DeviceKeyCreateRequest { Scope = scope, Alias = "k1" }).GetAwaiter().GetResult();
                    bool keyLeft = CngKey.Exists("bam.devicekey." + scope + "+k1", new CngProvider(WindowsTpmDeviceKeyStore.ProviderName));
                    File.Delete(blocker);
                    DeviceKeyResult<DeviceKeyInfo> retried = store.CreateAsync(new DeviceKeyCreateRequest { Scope = scope, Alias = "k1" }).GetAwaiter().GetResult();
                    return new BlockedOutcome(blocked.Error?.Category, keyLeft, retried.Succeeded, store.ListAsync(scope).GetAwaiter().GetResult().Value?.Count ?? -1);
                }
                finally
                {
                    store.DeleteAsync(new DeviceKeyId(scope, "k1")).GetAwaiter().GetResult();
                }
            })
        .TheTest
        .ShouldPass<BlockedOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("an unwritable record is PlatformFailure, not an exception", outcome.Blocked == DeviceKeyErrorCategory.PlatformFailure);
            because.ItsTrue("the TPM key was removed again", !outcome.KeyLeft);
            because.ItsTrue("a retry succeeds instead of reporting AlreadyExists", outcome.RetrySucceeded);
            because.ItsTrue("the retried key is listed", outcome.Listed == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void KeepTheScopeOutOfTpmFailuresTheOsDescribes()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        string scope = "marker79." + DeviceKeyId.NewAlias();
        When.A<WindowsTpmDeviceKeyStore>("fails to write a record where a file blocks the scope, then holds a key's record open while reading, listing and deleting it (bam.encryption#79)",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                records.Create();
                string blocker = Path.Combine(records.FullName, scope);
                File.WriteAllText(blocker, "not a directory");
                string? write = store.CreateAsync(new DeviceKeyCreateRequest { Scope = scope, Alias = "k1" }).GetAwaiter().GetResult().Error?.Message;
                File.Delete(blocker);
                DeviceKeyId id = new DeviceKeyId(scope, "k1");
                try
                {
                    store.CreateAsync(new DeviceKeyCreateRequest { Scope = scope, Alias = "k1" }).GetAwaiter().GetResult();
                    string? read;
                    string? list;
                    string? delete;
                    using (FileStream held = new FileStream(Path.Combine(records.FullName, scope, "k1.json"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                    {
                        read = store.GetAsync(id).GetAwaiter().GetResult().Error?.Message;
                        list = store.ListAsync(scope).GetAwaiter().GetResult().Error?.Message;
                        delete = store.DeleteAsync(id).GetAwaiter().GetResult().Error?.Message;
                    }
                    return new TpmRedactionOutcome(write, read, list, delete);
                }
                finally
                {
                    store.DeleteAsync(id).GetAwaiter().GetResult();
                }
            })
        .TheTest
        .ShouldPass<TpmRedactionOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a record that can't be written fails without the scope ({outcome.Write})", outcome.Write is not null && !outcome.Write.Contains("marker79", StringComparison.OrdinalIgnoreCase));
            because.ItsTrue($"so does a record held open on read ({outcome.Read})", outcome.Read is not null && !outcome.Read.Contains("marker79", StringComparison.OrdinalIgnoreCase));
            because.ItsTrue($"on list ({outcome.List})", outcome.List is not null && !outcome.List.Contains("marker79", StringComparison.OrdinalIgnoreCase));
            because.ItsTrue($"and on delete ({outcome.Delete})", outcome.Delete is not null && !outcome.Delete.Contains("marker79", StringComparison.OrdinalIgnoreCase));
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    public void RefuseOversizedAndDeeplyNestedKeysWithoutOverflowingTheStack()
    {
        When.A<string>("canonicalises a padded key and nested ASN.1 under and over the length limit",
            "P-256",
            (_) =>
            {
                using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                byte[] valid = key.ExportSubjectPublicKeyInfo();
                byte[] padded = new byte[CanonicalSpki.MaximumLength + 1];
                Array.Copy(valid, padded, valid.Length);
                return new NestedOutcome(
                    CanonicalSpki.Canonicalize(padded).Error?.Category,
                    CanonicalSpki.Canonicalize(Nested(20 * 1024)).Error?.Category,
                    CanonicalSpki.Canonicalize(Nested(CanonicalSpki.MaximumLength)).Error?.Category,
                    CanonicalSpki.FingerprintOf(Nested(16 * 1024)).Error?.Category);
            })
        .TheTest
        .ShouldPass<NestedOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("a key one byte over the limit is InvalidRequest", outcome.OverLimit == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("20 KB of nested sequences is InvalidRequest, and the process survives", outcome.DeepNested == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("nested input at the limit is InvalidRequest", outcome.AtLimitNested == DeviceKeyErrorCategory.InvalidRequest);
            because.ItsTrue("FingerprintOf refuses nested input too", outcome.FingerprintNested == DeviceKeyErrorCategory.InvalidRequest);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReportASignRacingADeleteAsKeyNotFound()
    {
        When.A<InMemoryDeviceKeyStore>("signs on one thread while another deletes the key, many times",
            () => new InMemoryDeviceKeyStore(),
            (store) =>
            {
                int thrown = 0;
                int unexpected = 0;
                byte[] payload = new byte[] { 1, 2, 3 };
                for (int i = 0; i < 2000; i++)
                {
                    DeviceKeyId id = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!.Id;
                    Task<DeviceKeyResult<DeviceKeySignature>> signing = Task.Run(() => store.SignAsync(id, payload));
                    store.DeleteAsync(id).GetAwaiter().GetResult();
                    try
                    {
                        DeviceKeyResult<DeviceKeySignature> signed = signing.GetAwaiter().GetResult();
                        if (!signed.Succeeded && signed.Error?.Category != DeviceKeyErrorCategory.KeyNotFound)
                        {
                            unexpected++;
                        }
                    }
                    catch (Exception)
                    {
                        thrown++;
                    }
                }
                return new RaceOutcome(thrown, unexpected);
            })
        .TheTest
        .ShouldPass<RaceOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"no sign throws ({outcome.Thrown} did)", outcome.Thrown == 0);
            because.ItsTrue($"a sign that loses the race is KeyNotFound ({outcome.Unexpected} were something else)", outcome.Unexpected == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SignOrReportKeyNotFoundWhenSeveralSignsRaceADelete()
    {
        When.A<InMemoryDeviceKeyStore>("signs on four threads while a fifth deletes the key, many times",
            () => new InMemoryDeviceKeyStore(),
            (store) =>
            {
                int signed = 0;
                int notFound = 0;
                int invalid = 0;
                int thrown = 0;
                byte[] payload = new byte[] { 4, 6 };
                for (int round = 0; round < RaceRounds; round++)
                {
                    DeviceKeyInfo created = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
                    using Barrier start = new Barrier(RaceSigners + 1);
                    Task<DeviceKeyResult<DeviceKeySignature>>[] signers = Enumerable.Range(0, RaceSigners)
                        .Select(_ => Task.Run(() =>
                        {
                            start.SignalAndWait();
                            return store.SignAsync(created.Id, payload);
                        }))
                        .ToArray();
                    Task deleter = Task.Run(() =>
                    {
                        start.SignalAndWait();
                        store.DeleteAsync(created.Id).GetAwaiter().GetResult();
                    });
                    foreach (Task<DeviceKeyResult<DeviceKeySignature>> signer in signers)
                    {
                        try
                        {
                            DeviceKeyResult<DeviceKeySignature> result = signer.GetAwaiter().GetResult();
                            if (result.Succeeded)
                            {
                                if (Verify(created.PublicKeySpki, payload, result.Value!.Der))
                                {
                                    signed++;
                                }
                                else
                                {
                                    invalid++;
                                }
                            }
                            else if (result.Error?.Category == DeviceKeyErrorCategory.KeyNotFound)
                            {
                                notFound++;
                            }
                            else
                            {
                                invalid++;
                            }
                        }
                        catch (Exception)
                        {
                            thrown++;
                        }
                    }
                    deleter.GetAwaiter().GetResult();
                }
                return new SignRaceOutcome(signed, notFound, invalid, thrown);
            })
        .TheTest
        .ShouldPass<SignRaceOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"no sign throws ({outcome.Thrown} did)", outcome.Thrown == 0);
            because.ItsTrue($"every sign either verifies or is KeyNotFound ({outcome.Invalid} were neither)", outcome.Invalid == 0);
            because.ItsTrue($"all {RaceRounds * RaceSigners} signs are accounted for ({outcome.Signed} signed, {outcome.NotFound} not found)", outcome.Signed + outcome.NotFound == RaceRounds * RaceSigners);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private const int RaceRounds = 500;
    private const int RaceSigners = 4;

    [UnitTest]
    public void HoldADeleteUntilTheSignUsingTheKeyFinishes()
    {
        When.A<GatedECDsa>("parks a sign inside its key, deletes the key from another thread, then lets the sign finish",
            () => new GatedECDsa(),
            (key) =>
            {
                using InMemoryDeviceKeyStore store = new InMemoryDeviceKeyStore(TimeProvider.System, () => key);
                DeviceKeyInfo created = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
                byte[] payload = new byte[] { 7, 7 };
                Task<DeviceKeyResult<DeviceKeySignature>> signing = Task.Run(() => store.SignAsync(created.Id, payload));
                bool parked = key.SignEntered.Wait(TimeSpan.FromSeconds(10));
                Task<DeviceKeyResult<bool>> deleting = Task.Run(() => store.DeleteAsync(created.Id));
                bool deleteWaited = !deleting.Wait(TimeSpan.FromMilliseconds(300));
                key.Release.Set();
                DeviceKeyResult<DeviceKeySignature> signed = signing.GetAwaiter().GetResult();
                DeviceKeyResult<bool> deleted = deleting.GetAwaiter().GetResult();
                bool verifies = signed.Succeeded && Verify(created.PublicKeySpki, payload, signed.Value!.Der);
                DeviceKeyResult<DeviceKeySignature> after = store.SignAsync(created.Id, payload).GetAwaiter().GetResult();
                return new HeldDeleteOutcome(parked, deleteWaited, verifies, deleted.Succeeded && deleted.Value, key.DisposedDuringSign, key.Disposed, after.Error?.Category);
            })
        .TheTest
        .ShouldPass<HeldDeleteOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the sign parked inside the key", outcome.Parked);
            because.ItsTrue("the delete waited while the sign was inside the key", outcome.DeleteWaited);
            because.ItsTrue("the sign finished with a signature that verifies", outcome.SignVerifies);
            because.ItsTrue("then the delete removed the key", outcome.Deleted);
            because.ItsFalse("the key was never disposed during a sign", outcome.DisposedDuringSign);
            because.ItsTrue("the key was disposed", outcome.Disposed);
            because.ItsTrue($"a later sign is KeyNotFound ({outcome.LaterSign})", outcome.LaterSign == DeviceKeyErrorCategory.KeyNotFound);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SignOrRefuseWhenSeveralSignsRaceDisposingTheStore()
    {
        When.A<InMemoryDeviceKeyStore>("signs on four threads while a fifth disposes the store, many times",
            () => new InMemoryDeviceKeyStore(),
            (unused) =>
            {
                unused.Dispose();
                int signed = 0;
                int refused = 0;
                int invalid = 0;
                int thrown = 0;
                byte[] payload = new byte[] { 5, 3 };
                for (int round = 0; round < RaceRounds; round++)
                {
                    InMemoryDeviceKeyStore store = new InMemoryDeviceKeyStore();
                    DeviceKeyInfo created = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
                    using Barrier start = new Barrier(RaceSigners + 1);
                    Task<DeviceKeyResult<DeviceKeySignature>>[] signers = Enumerable.Range(0, RaceSigners)
                        .Select(_ => Task.Run(() =>
                        {
                            start.SignalAndWait();
                            return store.SignAsync(created.Id, payload);
                        }))
                        .ToArray();
                    Task disposer = Task.Run(() =>
                    {
                        start.SignalAndWait();
                        store.Dispose();
                    });
                    foreach (Task<DeviceKeyResult<DeviceKeySignature>> signer in signers)
                    {
                        try
                        {
                            DeviceKeyResult<DeviceKeySignature> result = signer.GetAwaiter().GetResult();
                            if (result.Succeeded)
                            {
                                if (Verify(created.PublicKeySpki, payload, result.Value!.Der)) { signed++; } else { invalid++; }
                            }
                            else if (result.Error?.Category == DeviceKeyErrorCategory.KeyNotFound || result.Error?.Category == DeviceKeyErrorCategory.NotSupported)
                            {
                                refused++;
                            }
                            else
                            {
                                invalid++;
                            }
                        }
                        catch (Exception)
                        {
                            thrown++;
                        }
                    }
                    disposer.GetAwaiter().GetResult();
                }
                return new DisposeRaceOutcome(signed, refused, invalid, thrown);
            })
        .TheTest
        .ShouldPass<DisposeRaceOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"no sign throws ({outcome.Thrown} did)", outcome.Thrown == 0);
            because.ItsTrue($"every sign verifies, or is KeyNotFound or NotSupported ({outcome.Invalid} were none of these)", outcome.Invalid == 0);
            because.ItsTrue($"all {RaceRounds * RaceSigners} signs are accounted for ({outcome.Signed} signed, {outcome.Refused} refused)", outcome.Signed + outcome.Refused == RaceRounds * RaceSigners);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReportAKeyThatFailsToSignAsAPlatformFailure()
    {
        When.A<GatedECDsa>("is a key that throws a CryptographicException when it signs",
            () => new GatedECDsa { FailSigning = true },
            (key) =>
            {
                using InMemoryDeviceKeyStore store = new InMemoryDeviceKeyStore(TimeProvider.System, () => key);
                DeviceKeyInfo created = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
                key.Release.Set();
                DeviceKeyResult<DeviceKeySignature> signed = store.SignAsync(created.Id, new byte[] { 1 }).GetAwaiter().GetResult();
                return new FailedSignOutcome(signed.Succeeded, signed.Error?.Category);
            })
        .TheTest
        .ShouldPass<FailedSignOutcome>((because, _, outcome) =>
        {
            because.ItsFalse("the sign did not succeed", outcome.Succeeded);
            because.ItsTrue($"it is reported as PlatformFailure, not thrown ({outcome.Category})", outcome.Category == DeviceKeyErrorCategory.PlatformFailure);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void GiveOneKeyWhenTwoTpmStoresCreateTheSameId()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<WindowsTpmDeviceKeyStore>("starts two store instances on one record directory creating one id, several rounds",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (first) =>
            {
                WindowsTpmDeviceKeyStore second = new WindowsTpmDeviceKeyStore(records, TimeProvider.System);
                string scope = "test." + DeviceKeyId.NewAlias();
                List<string> problems = new List<string>();
                for (int round = 0; round < 4; round++)
                {
                    DeviceKeyId id = new DeviceKeyId(scope, "race" + round);
                    try
                    {
                        using Barrier barrier = new Barrier(2);
                        Task<DeviceKeyResult<DeviceKeyInfo>>[] creates = new[] { first, second }
                            .Select(store => Task.Run(() =>
                            {
                                barrier.SignalAndWait();
                                return store.CreateAsync(new DeviceKeyCreateRequest { Scope = scope, Alias = id.Alias }).GetAwaiter().GetResult();
                            }))
                            .ToArray();
                        Task.WaitAll(creates);
                        List<DeviceKeyResult<DeviceKeyInfo>> results = creates.Select(task => task.Result).ToList();
                        List<DeviceKeyResult<DeviceKeyInfo>> winners = results.Where(result => result.Succeeded).ToList();
                        if (winners.Count != 1 || results.Count(result => result.Error?.Category == DeviceKeyErrorCategory.AlreadyExists) != 1)
                        {
                            problems.Add($"round {round}: {string.Join(", ", results.Select(result => result.Succeeded ? "Success" : $"{result.Error?.Category} ({result.Error?.Message})"))}");
                            continue;
                        }
                        DeviceKeyResult<DeviceKeyInfo> got = first.GetAsync(id).GetAwaiter().GetResult();
                        DeviceKeyResult<DeviceKeySignature> signed = second.SignAsync(id, new byte[] { 1 }).GetAwaiter().GetResult();
                        if (!got.Succeeded || got.Value!.Fingerprint != winners[0].Value!.Fingerprint || !signed.Succeeded || !Verify(winners[0].Value!.PublicKeySpki, new byte[] { 1 }, signed.Value!.Der))
                        {
                            problems.Add($"round {round}: the winner's key is not the one in the TPM ({got.Error?.Category})");
                        }
                    }
                    finally
                    {
                        first.DeleteAsync(id).GetAwaiter().GetResult();
                    }
                }
                return problems;
            })
        .TheTest
        .ShouldPass<List<string>>((because, _, problems) =>
        {
            because.ItsTrue($"every round gives exactly one Success, one AlreadyExists, and the winner's key signs ({string.Join("; ", problems)})", problems.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void NeverReportABusyTpmAsUnsupported()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<WindowsTpmDeviceKeyStore>("signs with one key from 8 threads, 6 times each, while asking for capabilities",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                DeviceKeyInfo info = Created(store, new DeviceKeyCreateRequest { Scope = "test." + DeviceKeyId.NewAlias(), Alias = "busy" });
                try
                {
                    byte[] payload = TaggedPayload.Build(TaggedPayload.DeviceRenew, "alice", info.Fingerprint).Value!;
                    int notSupported = 0;
                    int thrown = 0;
                    int verified = 0;
                    Task[] threads = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
                    {
                        for (int i = 0; i < 6; i++)
                        {
                            try
                            {
                                DeviceKeyResult<DeviceKeySignature> signed = store.SignAsync(info.Id, payload).GetAwaiter().GetResult();
                                if (signed.Error?.Category == DeviceKeyErrorCategory.NotSupported || !store.GetCapabilitiesAsync().GetAwaiter().GetResult().IsSupported)
                                {
                                    Interlocked.Increment(ref notSupported);
                                }
                                if (signed.Succeeded && Verify(info.PublicKeySpki, payload, signed.Value!.Der))
                                {
                                    Interlocked.Increment(ref verified);
                                }
                            }
                            catch (Exception)
                            {
                                Interlocked.Increment(ref thrown);
                            }
                        }
                    })).ToArray();
                    Task.WaitAll(threads);
                    return new BusyOutcome(notSupported, thrown, verified);
                }
                finally
                {
                    store.DeleteAsync(info.Id).GetAwaiter().GetResult();
                }
            })
        .TheTest
        .ShouldPass<BusyOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a busy TPM is never NotSupported ({outcome.NotSupported} were)", outcome.NotSupported == 0);
            because.ItsTrue($"nothing throws ({outcome.Thrown} did)", outcome.Thrown == 0);
            because.ItsTrue($"the signatures verify ({outcome.Verified} of 48)", outcome.Verified == 48);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void CreateAgainOverARecordWhoseTpmKeyIsGone()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<WindowsTpmDeviceKeyStore>("creates a key, removes it from the TPM behind the store's back, and creates the same id again",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                DeviceKeyId id = new DeviceKeyId("test." + DeviceKeyId.NewAlias(), "stale");
                try
                {
                    DeviceKeyInfo before = Created(store, new DeviceKeyCreateRequest { Scope = id.Scope, Alias = id.Alias });
                    using (CngKey gone = CngKey.Open("bam.devicekey." + id.Scope + "+" + id.Alias, new CngProvider(WindowsTpmDeviceKeyStore.ProviderName)))
                    {
                        gone.Delete();
                    }
                    DeviceKeyErrorCategory? whileStale = store.GetAsync(id).GetAwaiter().GetResult().Error?.Category;
                    DeviceKeyResult<DeviceKeyInfo> again = store.CreateAsync(new DeviceKeyCreateRequest { Scope = id.Scope, Alias = id.Alias }).GetAwaiter().GetResult();
                    DeviceKeyResult<DeviceKeyInfo> got = store.GetAsync(id).GetAwaiter().GetResult();
                    DeviceKeyResult<DeviceKeySignature> signed = store.SignAsync(id, new byte[] { 7 }).GetAwaiter().GetResult();
                    return new StaleOutcome(whileStale, again.Succeeded, again.Value?.Fingerprint != before.Fingerprint,
                        got.Succeeded && got.Value!.Fingerprint == again.Value?.Fingerprint,
                        signed.Succeeded && Verify(again.Value!.PublicKeySpki, new byte[] { 7 }, signed.Value!.Der),
                        store.ListAsync(id.Scope).GetAwaiter().GetResult().Value?.Count ?? -1);
                }
                finally
                {
                    store.DeleteAsync(id).GetAwaiter().GetResult();
                }
            })
        .TheTest
        .ShouldPass<StaleOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("while stale, the key is KeyNotFound", outcome.WhileStale == DeviceKeyErrorCategory.KeyNotFound);
            because.ItsTrue("creating the id again succeeds", outcome.Created);
            because.ItsTrue("it is a new key", outcome.NewKey);
            because.ItsTrue("GetAsync reports the new key", outcome.GotNewKey);
            because.ItsTrue("the new key signs", outcome.Signs);
            because.ItsTrue("only the new key is listed", outcome.Listed == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void ListEveryKeyOrFailWhileOtherProgramsUseTheTpm()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<WindowsTpmDeviceKeyStore>("lists and signs from 4 threads while 6 other processes sign with their own TPM keys",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                string scope = "test." + DeviceKeyId.NewAlias();
                List<DeviceKeyInfo> created = Enumerable.Range(0, 3)
                    .Select(i => Created(store, new DeviceKeyCreateRequest { Scope = scope, Alias = "k" + i }))
                    .ToList();
                List<TpmNoise> noise = Enumerable.Range(0, 6).Select(_ => StartTpmNoise(TimeSpan.FromSeconds(12))).ToList();
                try
                {
                    int complete = 0;
                    int failed = 0;
                    int shortLists = 0;
                    int notSupported = 0;
                    int thrown = 0;
                    Task[] threads = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
                    {
                        for (int i = 0; i < 10; i++)
                        {
                            try
                            {
                                DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>> listed = store.ListAsync(scope).GetAwaiter().GetResult();
                                if (listed.Succeeded)
                                {
                                    if (listed.Value!.Count == 3)
                                    {
                                        Interlocked.Increment(ref complete);
                                    }
                                    else
                                    {
                                        Interlocked.Increment(ref shortLists);
                                    }
                                }
                                else if (listed.Error?.Category == DeviceKeyErrorCategory.PlatformFailure)
                                {
                                    Interlocked.Increment(ref failed);
                                }
                                else
                                {
                                    Interlocked.Increment(ref notSupported);
                                }
                                DeviceKeyResult<DeviceKeySignature> signed = store.SignAsync(created[i % 3].Id, new byte[] { 1, 2, 3 }).GetAwaiter().GetResult();
                                if (signed.Error?.Category == DeviceKeyErrorCategory.NotSupported)
                                {
                                    Interlocked.Increment(ref notSupported);
                                }
                            }
                            catch (Exception)
                            {
                                Interlocked.Increment(ref thrown);
                            }
                        }
                    })).ToArray();
                    Task.WaitAll(threads);
                    return new LoadedListOutcome(complete, failed, shortLists, notSupported, thrown);
                }
                finally
                {
                    foreach (TpmNoise process in noise)
                    {
                        process.Stop();
                    }
                    foreach (DeviceKeyInfo info in created)
                    {
                        DeviceKeyResult<bool> deleted = store.DeleteAsync(info.Id).GetAwaiter().GetResult();
                        if (!deleted.Succeeded)
                        {
                            throw new InvalidOperationException($"test key {info.Id.Alias} was not deleted: {deleted.Error?.Category} {deleted.Error?.Message}");
                        }
                    }
                }
            })
        .TheTest
        .ShouldPass<LoadedListOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"no list succeeds with keys missing ({outcome.Short} did; {outcome.Complete} complete, {outcome.Failed} PlatformFailure)", outcome.Short == 0);
            because.ItsTrue($"nothing is NotSupported ({outcome.NotSupported} were)", outcome.NotSupported == 0);
            because.ItsTrue($"nothing throws ({outcome.Thrown} did)", outcome.Thrown == 0);
            because.ItsTrue("at least some lists complete", outcome.Complete > 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    public void ReturnCopiesSoACallerCannotChangeAStoredKey()
    {
        When.A<InMemoryDeviceKeyStore>("creates a key, scribbles on the returned public key, and reads it back",
            () => new InMemoryDeviceKeyStore(),
            (store) =>
            {
                DeviceKeyInfo created = store.CreateAsync(new DeviceKeyCreateRequest { Scope = Scope, MinimumProtection = DeviceKeyProtection.Software }).GetAwaiter().GetResult().Value!;
                byte[] original = (byte[])created.PublicKeySpki.Clone();
                created.PublicKeySpki[created.PublicKeySpki.Length - 1] ^= 0xFF;
                DeviceKeyInfo got = store.GetAsync(created.Id).GetAwaiter().GetResult().Value!;
                got.PublicKeySpki[0] ^= 0xFF;
                DeviceKeyInfo listed = store.ListAsync(Scope).GetAwaiter().GetResult().Value!.Single();
                return listed.PublicKeySpki.SequenceEqual(original) && store.GetAsync(created.Id).GetAwaiter().GetResult().Value!.PublicKeySpki.SequenceEqual(original);
            })
        .TheTest
        .ShouldPass<bool>((because, _, unchanged) =>
        {
            because.ItsTrue("changing a returned key's bytes doesn't change the stored key", unchanged);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    /// <summary>
    /// Starts a Windows PowerShell process that, outside bam's gate, signs in a loop with its own throwaway TPM key for
    /// <paramref name="duration"/> and deletes the key when it finishes, the way another program would load the TPM.
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static TpmNoise StartTpmNoise(TimeSpan duration)
    {
        string name = "bam-test-noise-" + Guid.NewGuid().ToString("N");
        string script = "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Core; "
            + "$p=New-Object System.Security.Cryptography.CngKeyCreationParameters; $p.Provider=New-Object System.Security.Cryptography.CngProvider('Microsoft Platform Crypto Provider'); "
            + $"$k=[System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256,'{name}',$p); "
            + "try { $e=New-Object System.Security.Cryptography.ECDsaCng($k); $d=[byte[]](1,2,3); "
            + $"$end=(Get-Date).AddSeconds({(int)duration.TotalSeconds}); while((Get-Date) -lt $end) {{ try {{ $null=$e.SignData($d) }} catch {{ }} }} }} finally {{ $k.Delete() }}";
        System.Diagnostics.ProcessStartInfo start = new System.Diagnostics.ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-Command");
        start.ArgumentList.Add(script);
        return new TpmNoise(System.Diagnostics.Process.Start(start)!, name);
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void FailAListRatherThanShortenItWhenTheGateCannotBeOpened()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        TpmGateSettings squatted = TestGate();
        When.A<WindowsTpmDeviceKeyStore>("lists a scope with one key while an event holds the gate's name",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                DeviceKeyInfo key = Created(store, new DeviceKeyCreateRequest { Scope = "test." + DeviceKeyId.NewAlias(), Alias = "k1" });
                try
                {
                    using EventWaitHandle squatter = new EventWaitHandle(false, EventResetMode.ManualReset, squatted.GateName);
                    WindowsTpmDeviceKeyStore gated = new WindowsTpmDeviceKeyStore(records, TimeProvider.System, squatted);
                    DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>> listed = gated.ListAsync(key.Id.Scope).GetAwaiter().GetResult();
                    DeviceKeyCapabilities gatedCapabilities = gated.GetCapabilitiesAsync().GetAwaiter().GetResult();
                    return new GateOutcome(listed.Succeeded, listed.Error?.Category, gatedCapabilities.IsSupported, TimeSpan.Zero);
                }
                finally
                {
                    store.DeleteAsync(key.Id).GetAwaiter().GetResult();
                }
            })
        .TheTest
        .ShouldPass<GateOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the list fails instead of succeeding without the key (succeeded: {outcome.ListSucceeded})", !outcome.ListSucceeded);
            because.ItsTrue($"the list fails as PlatformFailure (was {outcome.ListCategory})", outcome.ListCategory == DeviceKeyErrorCategory.PlatformFailure);
            because.ItsTrue("an unusable gate is not reported as no TPM", outcome.Supported);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void FailAListAndStaySupportedWhileAnotherThreadHoldsTheGate()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        TpmGateSettings held = TestGate();
        When.A<WindowsTpmDeviceKeyStore>("lists and probes while another thread holds the gate",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                DeviceKeyInfo key = Created(store, new DeviceKeyCreateRequest { Scope = "test." + DeviceKeyId.NewAlias(), Alias = "k1" });
                try
                {
                    using HeldMutex holder = new HeldMutex(held.GateName);
                    WindowsTpmDeviceKeyStore gated = new WindowsTpmDeviceKeyStore(records, TimeProvider.System, held);
                    System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
                    DeviceKeyCapabilities gatedCapabilities = gated.GetCapabilitiesAsync().GetAwaiter().GetResult();
                    TimeSpan probeTook = watch.Elapsed;
                    DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>> listed = gated.ListAsync(key.Id.Scope).GetAwaiter().GetResult();
                    return new GateOutcome(listed.Succeeded, listed.Error?.Category, gatedCapabilities.IsSupported, probeTook);
                }
                finally
                {
                    store.DeleteAsync(key.Id).GetAwaiter().GetResult();
                }
            })
        .TheTest
        .ShouldPass<GateOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the list fails as PlatformFailure (succeeded: {outcome.ListSucceeded}, category {outcome.ListCategory})", !outcome.ListSucceeded && outcome.ListCategory == DeviceKeyErrorCategory.PlatformFailure);
            because.ItsTrue("a held gate is not reported as no TPM", outcome.Supported);
            because.ItsTrue($"the probe waits one gate timeout, not ten ({outcome.Took.TotalMilliseconds:0} ms)", outcome.Took < TimeSpan.FromSeconds(3));
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    public void WaitLongerForAClaimThanACreatorCanHoldIt()
    {
        When.A<TpmGateSettings>("compares the default claim wait with the longest a creator can hold the claim",
            () => TpmGateSettings.Default,
            (settings) => new ClaimWaitOutcome(settings.ClaimTimeout, settings.ClaimHoldLimit))
        .TheTest
        .ShouldPass<ClaimWaitOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the claim wait ({outcome.ClaimTimeout}) outlasts a creator queued on a busy gate ({outcome.HoldLimit})", outcome.ClaimTimeout > outcome.HoldLimit);
            because.ItsTrue($"it leaves at least five seconds for the TPM work done under the gate ({outcome.ClaimTimeout - outcome.HoldLimit})", outcome.ClaimTimeout - outcome.HoldLimit >= TimeSpan.FromSeconds(5));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void WaitForAHeldClaimThenFailWithoutCreating()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        When.A<WindowsTpmDeviceKeyStore>("creates an id whose claim another thread holds, then again after it lets go",
            // The real gate and the remembered probe, with only the claim wait shortened. A private test gate would
            // keep this store's TPM calls from queueing behind other bam processes, and with the probe re-run on
            // every call a busy provider made GetAsync answer NotSupported (bam.encryption#42).
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System, TpmGateSettings.Default with { ClaimTimeout = TimeSpan.FromMilliseconds(300) }),
            (store) =>
            {
                DeviceKeyId id = new DeviceKeyId("test." + DeviceKeyId.NewAlias(), "k1");
                DeviceKeyResult<DeviceKeyInfo> whileHeld;
                using (HeldMutex holder = new HeldMutex(WindowsTpmDeviceKeyStore.ClaimNameOf(id)))
                {
                    whileHeld = store.CreateAsync(new DeviceKeyCreateRequest { Scope = id.Scope, Alias = id.Alias }).GetAwaiter().GetResult();
                }
                DeviceKeyErrorCategory? afterHeld = store.GetAsync(id).GetAwaiter().GetResult().Error?.Category;
                DeviceKeyResult<DeviceKeyInfo> released = store.CreateAsync(new DeviceKeyCreateRequest { Scope = id.Scope, Alias = id.Alias }).GetAwaiter().GetResult();
                store.DeleteAsync(id).GetAwaiter().GetResult();
                return new ClaimOutcome(whileHeld.Error?.Category, afterHeld, released.Succeeded);
            })
        .TheTest
        .ShouldPass<ClaimOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a held claim is PlatformFailure, not AlreadyExists (was {outcome.WhileHeld})", outcome.WhileHeld == DeviceKeyErrorCategory.PlatformFailure);
            because.ItsTrue($"nothing was created while the claim was held ({outcome.AfterHeld})", outcome.AfterHeld == DeviceKeyErrorCategory.KeyNotFound);
            because.ItsTrue("the create works once the claim is free", outcome.CreatedAfterRelease);
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    [UnitTest]
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public void StopWaitingForTheGateWhenCancelled()
    {
        WindowsTpmDeviceKeyStore probe = new WindowsTpmDeviceKeyStore();
        DeviceKeyCapabilities capabilities = probe.GetCapabilitiesAsync().GetAwaiter().GetResult();
        Skip.Unless(capabilities.IsSupported, $"no usable TPM here: {capabilities.Reason}");

        DirectoryInfo records = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "bam-devicekeys-" + Guid.NewGuid().ToString("N")));
        TpmGateSettings slow = TestGate() with { GateTimeout = TimeSpan.FromSeconds(30) };
        When.A<WindowsTpmDeviceKeyStore>("lists while the gate is held, cancelling after 300 ms of a 30 s wait",
            () => new WindowsTpmDeviceKeyStore(records, TimeProvider.System),
            (store) =>
            {
                DeviceKeyInfo key = Created(store, new DeviceKeyCreateRequest { Scope = "test." + DeviceKeyId.NewAlias(), Alias = "k1" });
                try
                {
                    using HeldMutex holder = new HeldMutex(slow.GateName);
                    WindowsTpmDeviceKeyStore gated = new WindowsTpmDeviceKeyStore(records, TimeProvider.System, slow);
                    using CancellationTokenSource cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
                    System.Diagnostics.Stopwatch watch = System.Diagnostics.Stopwatch.StartNew();
                    DeviceKeyResult<IReadOnlyList<DeviceKeyInfo>> listed = gated.ListAsync(key.Id.Scope, cancel.Token).GetAwaiter().GetResult();
                    return new GateOutcome(listed.Succeeded, listed.Error?.Category, true, watch.Elapsed);
                }
                finally
                {
                    store.DeleteAsync(key.Id).GetAwaiter().GetResult();
                }
            })
        .TheTest
        .ShouldPass<GateOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the list is Cancelled (succeeded: {outcome.ListSucceeded}, category {outcome.ListCategory})", !outcome.ListSucceeded && outcome.ListCategory == DeviceKeyErrorCategory.Cancelled);
            because.ItsTrue($"it stops soon after the token is cancelled ({outcome.Took.TotalMilliseconds:0} ms)", outcome.Took < TimeSpan.FromSeconds(5));
        })
        .SoBeHappy()
        .UnlessItFailed();
        DeleteQuietly(records);
    }

    /// <summary>
    /// Gate settings private to one test: its own gate name, short timeouts, and no remembered probe.
    /// </summary>
    private static TpmGateSettings TestGate()
    {
        return new TpmGateSettings($@"Local\bam.devicekey.test-gate-{Guid.NewGuid():N}", TimeSpan.FromMilliseconds(300), TimeSpan.FromMilliseconds(300), false);
    }

    /// <summary>
    /// Creates a key for a test's setup, or fails the test with the reason instead of a null reference later.
    /// </summary>
    private static DeviceKeyInfo Created(IDeviceKeyStore store, DeviceKeyCreateRequest request)
    {
        DeviceKeyResult<DeviceKeyInfo> created = store.CreateAsync(request).GetAwaiter().GetResult();
        if (!created.Succeeded || created.Value == null)
        {
            throw new InvalidOperationException($"setup could not create key '{request.Alias}' in scope '{request.Scope}': {created.Error?.Category} {created.Error?.Message}");
        }
        return created.Value;
    }

    private static byte[] Nested(int length)
    {
        byte[] nested = new byte[length];
        for (int i = 0; i + 1 < length; i += 2)
        {
            nested[i] = 0x30;
            nested[i + 1] = 0x80;
        }
        return nested;
    }

    private static void DeleteQuietly(DirectoryInfo directory)
    {
        try
        {
            if (directory.Exists)
            {
                directory.Delete(true);
            }
        }
        catch (IOException)
        {
        }
    }

    private static bool Verify(byte[] spki, byte[] payload, byte[] der)
    {
        ISigner signer = SignerUtilities.GetSigner("SHA256WITHECDSA");
        signer.Init(false, PublicKeyFactory.CreateKey(spki));
        signer.BlockUpdate(payload, 0, payload.Length);
        return signer.VerifySignature(der);
    }

    private static bool IsLowerHex64(string value)
    {
        return value.Length == 64 && value.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    }

    private sealed class SteppingClock : TimeProvider
    {
        private DateTimeOffset _now = new DateTimeOffset(2026, 11, 26, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow()
        {
            _now = _now.AddSeconds(1);
            return _now;
        }
    }

    private sealed record SignOutcome(DeviceKeyInfo Info, DeviceKeySignature Signature, bool Verified, bool TamperedVerified);

    private sealed record FingerprintOutcome(string? Named, string? Explicit, string? Compressed, string BouncyCastle, bool CanonicalMatchesDotNet);

    private sealed record RefusalOutcome(DeviceKeyErrorCategory? P384, DeviceKeyErrorCategory? Rsa, DeviceKeyErrorCategory? Garbage, DeviceKeyErrorCategory? Empty);

    private sealed record TpmRedactionOutcome(string? Write, string? Read, string? List, string? Delete);

    private sealed record RedactionOutcome(string Formatted, string? Duplicate, string? Missing, string? BadScope, string? BadListScope);

    private sealed record CategoryOutcome(DeviceKeyErrorCategory? Biometry, DeviceKeyErrorCategory? DefaultMinimum, DeviceKeyErrorCategory? StrongBox, DeviceKeyErrorCategory? Duplicate, DeviceKeyErrorCategory? BadScope, DeviceKeyErrorCategory? EmptyData, DeviceKeyErrorCategory? Cancel, bool FirstDelete, bool SecondDeleteIdempotent, DeviceKeyErrorCategory? AfterDelete);

    private sealed record AccessTagOutcome(string Tag, bool Reserved, bool Buildable, DeviceKeyErrorCategory? BuildError, bool AllDistinct);

    private sealed record KeyBindTagsOutcome(string EntryTag, string ReceiptTag, bool EntryBuildable, string Entry, bool ReceiptReserved, DeviceKeyErrorCategory? ReceiptBuildError, bool AllDistinct);

    private sealed record AccountJoinAndVouchTagsOutcome(string[] Tags, bool AllReserved, bool AnyBuildable, DeviceKeyErrorCategory?[] BuildErrors, bool AllDistinct, string[] PrefixPairs);

    private sealed record AipTagsOutcome(string[] Tags, bool AllReserved, bool AnyBuildable, DeviceKeyErrorCategory?[] BuildErrors, bool AllDistinct);

    private sealed record AccountPayloadOutcome(string Entry, string Profile, DeviceKeyErrorCategory? EntryNewLine, DeviceKeyErrorCategory? ProfileControl, bool BothListed, bool TagsDistinct);

    private sealed record PayloadOutcome(string Text, DeviceKeyErrorCategory? NewLine, DeviceKeyErrorCategory? Tab, int SeparatorsRefused, int ControlsBuilt, int SeparatorCases, DeviceKeyErrorCategory? RequestProof, DeviceKeyErrorCategory? Unknown, bool ChallengeMatches);

    private sealed record TpmOutcome(DeviceKeyErrorCategory? StrongBox, bool NoAttestation, DeviceKeyProtection Protection, bool Verified, int Listed, bool Deleted, DeviceKeyErrorCategory? AfterDelete);

    private sealed record NameOutcome(List<string> WronglyAccepted, List<string> WronglyRefused, bool SixtyFiveAccepted);

    private sealed record MangledOutcome(DeviceKeyErrorCategory? BadPrefix, int Thrown, int WrongFingerprint);

    private sealed record SurrogateOutcome(DeviceKeyErrorCategory? LoneHigh, DeviceKeyErrorCategory? LoneLow, bool PairAccepted, bool TagsAreArray);

    private sealed record DisposedOutcome(bool GotSameKey, DeviceKeyErrorCategory? Missing, DeviceKeyErrorCategory? UndefinedAccess, DeviceKeyErrorCategory? UndefinedProtection, DeviceKeyErrorCategory? BadListScope, DeviceKeyErrorCategory? CreateAfter, DeviceKeyErrorCategory? SignAfter, DeviceKeyErrorCategory? GetAfter, DeviceKeyErrorCategory? ListAfter, bool SupportedAfter);

    private sealed record BadRecordOutcome(DeviceKeyErrorCategory? Duplicate, List<DeviceKeyErrorCategory?> Categories, bool ListSucceeded, int Listed, bool GoneRecordKept, DeviceKeyErrorCategory? GoneCategory, bool GoneDeleted, int TemporaryFiles);

    private sealed record GateOutcome(bool ListSucceeded, DeviceKeyErrorCategory? ListCategory, bool Supported, TimeSpan Took);

    private sealed record ClaimOutcome(DeviceKeyErrorCategory? WhileHeld, DeviceKeyErrorCategory? AfterHeld, bool CreatedAfterRelease);

    private sealed record ClaimWaitOutcome(TimeSpan ClaimTimeout, TimeSpan HoldLimit);

    /// <summary>
    /// A named mutex held by its own thread until disposed, the way another process would hold it. A mutex belongs
    /// to the thread that took it, so the test thread can't hold it for the store it then calls.
    /// </summary>
    private sealed class HeldMutex : IDisposable
    {
        private readonly ManualResetEventSlim _taken = new ManualResetEventSlim(false);

        private readonly ManualResetEventSlim _release = new ManualResetEventSlim(false);

        private readonly Thread _thread;

        public HeldMutex(string name)
        {
            _thread = new Thread(() =>
            {
                using Mutex mutex = new Mutex(false, name);
                mutex.WaitOne();
                _taken.Set();
                _release.Wait();
                mutex.ReleaseMutex();
            })
            { IsBackground = true };
            _thread.Start();
            if (!_taken.Wait(TimeSpan.FromSeconds(10)))
            {
                throw new InvalidOperationException($"could not take mutex '{name}'");
            }
        }

        public void Dispose()
        {
            _release.Set();
            _thread.Join(TimeSpan.FromSeconds(10));
            _taken.Dispose();
            _release.Dispose();
        }
    }

    /// <summary>
    /// A PowerShell process loading the TPM with its own key, and that key's name, so the key can be deleted even
    /// when the process has to be killed before its own cleanup runs.
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private sealed record TpmNoise(System.Diagnostics.Process Process, string KeyName)
    {
        public void Stop()
        {
            if (!Process.WaitForExit(30000))
            {
                Process.Kill(true);
                Process.WaitForExit(10000);
            }
            Process.Dispose();
            System.Security.Cryptography.CngProvider provider = new System.Security.Cryptography.CngProvider(WindowsTpmDeviceKeyStore.ProviderName);
            if (System.Security.Cryptography.CngKey.Exists(KeyName, provider))
            {
                using System.Security.Cryptography.CngKey key = System.Security.Cryptography.CngKey.Open(KeyName, provider);
                key.Delete();
            }
        }
    }

    private sealed record LoadedListOutcome(int Complete, int Failed, int Short, int NotSupported, int Thrown);

    private sealed record NestedOutcome(DeviceKeyErrorCategory? OverLimit, DeviceKeyErrorCategory? DeepNested, DeviceKeyErrorCategory? AtLimitNested, DeviceKeyErrorCategory? FingerprintNested);

    private sealed record RaceOutcome(int Thrown, int Unexpected);

    private sealed record SignRaceOutcome(int Signed, int NotFound, int Invalid, int Thrown);

    private sealed record HeldDeleteOutcome(bool Parked, bool DeleteWaited, bool SignVerifies, bool Deleted, bool DisposedDuringSign, bool Disposed, DeviceKeyErrorCategory? LaterSign);

    private sealed record DisposeRaceOutcome(int Signed, int Refused, int Invalid, int Thrown);

    private sealed record FailedSignOutcome(bool Succeeded, DeviceKeyErrorCategory? Category);

    /// <summary>
    /// A P-256 key for <see cref="InMemoryDeviceKeyStore"/> tests (bam.encryption#46): it delegates to a real key, parks
    /// each sign until <see cref="Release"/> is set, and records whether it was disposed while a sign was inside it.
    /// </summary>
    private sealed class GatedECDsa : ECDsa
    {
        private readonly ECDsa _inner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private int _signing;

        public GatedECDsa()
        {
            KeySizeValue = 256;
            LegalKeySizesValue = new[] { new KeySizes(256, 256, 0) };
        }

        /// <summary>Set when a sign has entered the key.</summary>
        public ManualResetEventSlim SignEntered { get; } = new ManualResetEventSlim(false);

        /// <summary>Lets parked signs continue.</summary>
        public ManualResetEventSlim Release { get; } = new ManualResetEventSlim(false);

        /// <summary>Makes every sign throw a <see cref="CryptographicException"/>.</summary>
        public bool FailSigning { get; set; }

        public bool Disposed { get; private set; }

        public bool DisposedDuringSign { get; private set; }

        public override byte[] SignHash(byte[] hash)
        {
            Interlocked.Increment(ref _signing);
            try
            {
                SignEntered.Set();
                Release.Wait(TimeSpan.FromSeconds(30));
                if (FailSigning)
                {
                    throw new CryptographicException("the test key refuses to sign");
                }
                return _inner.SignHash(hash);
            }
            finally
            {
                Interlocked.Decrement(ref _signing);
            }
        }

        public override bool VerifyHash(byte[] hash, byte[] signature) => _inner.VerifyHash(hash, signature);

        public override ECParameters ExportParameters(bool includePrivateParameters) => _inner.ExportParameters(includePrivateParameters);

        public override ECParameters ExportExplicitParameters(bool includePrivateParameters) => _inner.ExportExplicitParameters(includePrivateParameters);

        public override void ImportParameters(ECParameters parameters) => _inner.ImportParameters(parameters);

        public override void GenerateKey(ECCurve curve) => _inner.GenerateKey(curve);

        protected override byte[] HashData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm)
        {
            using IncrementalHash hasher = IncrementalHash.CreateHash(hashAlgorithm);
            hasher.AppendData(data, offset, count);
            return hasher.GetHashAndReset();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !Disposed)
            {
                if (Volatile.Read(ref _signing) > 0)
                {
                    DisposedDuringSign = true;
                }
                Disposed = true;
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }

    private sealed record BusyOutcome(int NotSupported, int Thrown, int Verified);

    private sealed record StaleOutcome(DeviceKeyErrorCategory? WhileStale, bool Created, bool NewKey, bool GotNewKey, bool Signs, int Listed);

    private sealed record BlockedOutcome(DeviceKeyErrorCategory? Blocked, bool KeyLeft, bool RetrySucceeded, int Listed);
}
