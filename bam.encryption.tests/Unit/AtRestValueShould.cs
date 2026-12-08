using System.Collections.Concurrent;
using System.Text;
using Bam.Console;
using Bam.Test;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Bam.Encryption.Tests.Unit;

/// <summary>
/// Pins the at-rest format (bam.encryption#37): <c>version || nonce || ciphertext || tag</c> under AES-256-GCM with a
/// random nonce, the version byte authenticated with the caller's associated data, and a typed open result.
/// </summary>
[UnitTestMenu("At Rest Value Should", Selector = "arv")]
public class AtRestValueShould : UnitTestMenuContainer
{
    private static readonly byte[] KnownKey = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    private static readonly byte[] KnownNonce = Convert.FromHexString("cafebabefacedbaddecaf888");
    private static readonly byte[] KnownPlaintext = Encoding.UTF8.GetBytes("4111 1111 1111 1111");
    private static readonly byte[] KnownAssociatedData = Encoding.UTF8.GetBytes("customers/42/card");

    // Sealed by AtRestValue and checked against BouncyCastle's GCM, a separate implementation from .NET's AesGcm.
    private const string KnownValueHex = "01cafebabefacedbaddecaf888be9291178a4b7e2a772b6cec4a2ca90e3c11f10d183154d7fefd047a0ee815198398a0";

    [UnitTest]
    public void SealTheKnownAnswerAndAgreeWithASecondImplementation()
    {
        When.A<AtRestValueShould>("seals a fixed key, nonce, value and associated data, and seals the same with BouncyCastle",
            () => this,
            (_) =>
            {
                using AeadKey key = new AeadKey(KnownKey);
                byte[] value = AtRestValue.Seal(key, KnownNonce, KnownPlaintext, KnownAssociatedData);
                byte[] independent = BouncyCastleSeal(KnownKey, KnownNonce, KnownPlaintext, Concat(new byte[] { AtRestValue.Version }, KnownAssociatedData));
                AtRestOpenResult opened = AtRestValue.Open(key, value, KnownAssociatedData);
                return new KnownAnswerOutcome(
                    Convert.ToHexString(value).ToLowerInvariant(),
                    Convert.ToHexString(independent).ToLowerInvariant(),
                    opened.Status,
                    opened.Plaintext is not null && opened.Plaintext.AsSpan().SequenceEqual(KnownPlaintext));
            })
        .TheTest
        .ShouldPass<KnownAnswerOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the value is version 1, the nonce, then BouncyCastle's ciphertext and tag ({outcome.Value})", outcome.Value == "01" + Convert.ToHexString(KnownNonce).ToLowerInvariant() + outcome.Independent);
            because.ItsTrue($"the value is the pinned bytes ({outcome.Value})", outcome.Value == KnownValueHex);
            because.ItsTrue($"it opens ({outcome.Status})", outcome.Status == AtRestOpenStatus.Opened);
            because.ItsTrue("to the plaintext", outcome.PlaintextMatches);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RoundTripValuesUnderFreshNonces()
    {
        When.A<AtRestValueShould>("seals an empty, a short and a 64 KiB value twice each and opens them",
            () => this,
            (_) =>
            {
                using AeadKey key = AeadKey.Generate();
                byte[] associatedData = Encoding.UTF8.GetBytes("table/id/field");
                List<byte[]> plaintexts = new List<byte[]> { Array.Empty<byte>(), Encoding.UTF8.GetBytes("hello"), new byte[65536] };
                int opened = 0;
                int distinct = 0;
                int lengthsRight = 0;
                foreach (byte[] plaintext in plaintexts)
                {
                    byte[] first = AtRestValue.Seal(key, plaintext, associatedData);
                    byte[] second = AtRestValue.Seal(key, plaintext, associatedData);
                    if (!first.AsSpan(1, AeadKey.NonceLength).SequenceEqual(second.AsSpan(1, AeadKey.NonceLength)) && !first.AsSpan().SequenceEqual(second))
                    {
                        distinct++;
                    }
                    if (first.Length == AtRestValue.MinimumLength + plaintext.Length)
                    {
                        lengthsRight++;
                    }
                    foreach (byte[] value in new[] { first, second })
                    {
                        AtRestOpenResult result = AtRestValue.Open(key, value, associatedData);
                        if (result.Succeeded && result.Plaintext!.AsSpan().SequenceEqual(plaintext))
                        {
                            opened++;
                        }
                    }
                }
                return new RoundTripOutcome(plaintexts.Count, opened, distinct, lengthsRight);
            })
        .TheTest
        .ShouldPass<RoundTripOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"every value opens to its plaintext ({outcome.Opened} of {outcome.Cases * 2})", outcome.Opened == outcome.Cases * 2);
            because.ItsTrue($"sealing the same value twice gives a different nonce and different bytes ({outcome.Distinct} of {outcome.Cases})", outcome.Distinct == outcome.Cases);
            because.ItsTrue($"a value is 29 bytes longer than its plaintext ({outcome.LengthsRight} of {outcome.Cases})", outcome.LengthsRight == outcome.Cases);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseEachDamagedValueWithItsOwnStatus()
    {
        When.A<AtRestValueShould>("opens the known value with a byte flipped in each part, the wrong associated data, the wrong key, truncated, empty, and under other versions",
            () => this,
            (_) =>
            {
                using AeadKey key = new AeadKey(KnownKey);
                using AeadKey otherKey = AeadKey.Generate();
                byte[] value = AtRestValue.Seal(key, KnownNonce, KnownPlaintext, KnownAssociatedData);
                AtRestOpenStatus Opened(byte[] candidate, byte[] associatedData) => AtRestValue.Open(key, candidate, associatedData).Status;
                byte[] Flipped(int index)
                {
                    byte[] copy = (byte[])value.Clone();
                    copy[index] ^= 0x01;
                    return copy;
                }
                byte[] Versioned(byte version)
                {
                    byte[] copy = (byte[])value.Clone();
                    copy[0] = version;
                    return copy;
                }
                List<AtRestOpenStatus> truncations = Enumerable.Range(0, AtRestValue.MinimumLength).Select(length => Opened(value.Take(length).ToArray(), KnownAssociatedData)).ToList();
                return new NegativeOutcome(
                    Opened(Flipped(1), KnownAssociatedData),
                    Opened(Flipped(AtRestValue.HeaderLength), KnownAssociatedData),
                    Opened(Flipped(value.Length - 1), KnownAssociatedData),
                    Opened(value, Encoding.UTF8.GetBytes("customers/43/card")),
                    Opened(value, Array.Empty<byte>()),
                    AtRestValue.Open(otherKey, value, KnownAssociatedData).Status,
                    Opened(value.Take(value.Length - 1).ToArray(), KnownAssociatedData),
                    truncations,
                    Opened(Versioned(0), KnownAssociatedData),
                    Opened(Versioned(2), KnownAssociatedData),
                    Opened(Versioned(0xff), KnownAssociatedData),
                    AtRestValue.Open(key, new byte[] { 2 }, KnownAssociatedData).Status);
            })
        .TheTest
        .ShouldPass<NegativeOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"a flipped nonce byte is Tampered ({outcome.FlippedNonce})", outcome.FlippedNonce == AtRestOpenStatus.Tampered);
            because.ItsTrue($"a flipped ciphertext byte is Tampered ({outcome.FlippedCiphertext})", outcome.FlippedCiphertext == AtRestOpenStatus.Tampered);
            because.ItsTrue($"a flipped tag byte is Tampered ({outcome.FlippedTag})", outcome.FlippedTag == AtRestOpenStatus.Tampered);
            because.ItsTrue($"another record's associated data is Tampered ({outcome.OtherRecord})", outcome.OtherRecord == AtRestOpenStatus.Tampered);
            because.ItsTrue($"no associated data is Tampered ({outcome.NoAssociatedData})", outcome.NoAssociatedData == AtRestOpenStatus.Tampered);
            because.ItsTrue($"the wrong key is Tampered ({outcome.WrongKey})", outcome.WrongKey == AtRestOpenStatus.Tampered);
            because.ItsTrue($"a value one byte short is Tampered, its tag cut ({outcome.OneShort})", outcome.OneShort == AtRestOpenStatus.Tampered);
            because.ItsTrue($"every length below 29 is Malformed ({string.Join(",", outcome.Truncations)})", outcome.Truncations.All(status => status == AtRestOpenStatus.Malformed));
            because.ItsTrue($"version 0 is WrongVersion ({outcome.Version0})", outcome.Version0 == AtRestOpenStatus.WrongVersion);
            because.ItsTrue($"version 2 is WrongVersion ({outcome.Version2})", outcome.Version2 == AtRestOpenStatus.WrongVersion);
            because.ItsTrue($"version 255 is WrongVersion ({outcome.Version255})", outcome.Version255 == AtRestOpenStatus.WrongVersion);
            because.ItsTrue($"a lone unknown version byte is WrongVersion, not Malformed ({outcome.LoneVersion})", outcome.LoneVersion == AtRestOpenStatus.WrongVersion);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AuthenticateTheVersionByte()
    {
        When.A<AtRestValueShould>("seals with BouncyCastle under the caller's associated data alone, without the version byte, and opens it",
            () => this,
            (_) =>
            {
                using AeadKey key = new AeadKey(KnownKey);
                byte[] unbound = Concat(Concat(new byte[] { AtRestValue.Version }, KnownNonce), BouncyCastleSeal(KnownKey, KnownNonce, KnownPlaintext, KnownAssociatedData));
                return AtRestValue.Open(key, unbound, KnownAssociatedData).Status;
            })
        .TheTest
        .ShouldPass<AtRestOpenStatus>((because, _, status) =>
        {
            because.ItsTrue($"a value whose tag doesn't cover the version byte is Tampered ({status})", status == AtRestOpenStatus.Tampered);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void GetOnlyKeysThatWereCreatedOnPurpose()
    {
        When.A<NamedKeyStorageAtRestKeySource>("gets a missing key, creates it, creates it again, gets it, and gets a damaged entry",
            () => new NamedKeyStorageAtRestKeySource(new MemoryKeyStorage()),
            (source) =>
            {
                bool missingIsNull = source.GetKey("profiles") is null;
                bool created = source.CreateKey("profiles");
                bool createdAgain = source.CreateKey("profiles");
                byte[] sealedValue;
                using (AeadKey first = source.GetKey("profiles")!)
                {
                    sealedValue = AtRestValue.Seal(first, KnownPlaintext, KnownAssociatedData);
                }
                bool opensWithSecondGet;
                using (AeadKey second = source.GetKey("profiles")!)
                {
                    opensWithSecondGet = AtRestValue.Open(second, sealedValue, KnownAssociatedData).Succeeded;
                }

                MemoryKeyStorage damagedStorage = new MemoryKeyStorage();
                damagedStorage.SaveNamedKey(NamedKeyStorageAtRestKeySource.KeyNamePrefix + "profiles", new byte[16]);
                NamedKeyStorageAtRestKeySource damaged = new NamedKeyStorageAtRestKeySource(damagedStorage);
                string? damagedError = null;
                try
                {
                    damaged.GetKey("profiles")?.Dispose();
                }
                catch (InvalidOperationException ex)
                {
                    damagedError = ex.Message;
                }
                bool damagedLeftAlone = damagedStorage.GetNamedKey(NamedKeyStorageAtRestKeySource.KeyNamePrefix + "profiles")!.Length == 16;
                return new KeySourceOutcome(missingIsNull, created, createdAgain, opensWithSecondGet, damagedError, damagedLeftAlone);
            })
        .TheTest
        .ShouldPass<KeySourceOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("a missing key is null, not a new key", outcome.MissingIsNull);
            because.ItsTrue("creating it reports that it did", outcome.Created);
            because.ItsTrue("creating it again reports that one was already there", !outcome.CreatedAgain);
            because.ItsTrue("a value sealed with one get opens with the next: the key was kept, not replaced", outcome.OpensWithSecondGet);
            because.ItsTrue($"a 16-byte entry is refused ({outcome.DamagedError})", outcome.DamagedError is not null && outcome.DamagedError.Contains("16 bytes", StringComparison.Ordinal));
            because.ItsTrue("the entry is left as it was", outcome.DamagedLeftAlone);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LeaveTheStoragesOwnArraysAlone()
    {
        When.A<ReferenceKeyStorage>("creates and gets a key over a storage that keeps and returns the very arrays it is given",
            () => new ReferenceKeyStorage(),
            (storage) =>
            {
                NamedKeyStorageAtRestKeySource referenced = new NamedKeyStorageAtRestKeySource(storage);
                string storedName = NamedKeyStorageAtRestKeySource.KeyNamePrefix + "profiles";
                referenced.CreateKey("profiles");
                bool nonZeroAfterCreate = storage.GetNamedKey(storedName)!.Any(value => value != 0);
                byte[] sealedValue;
                using (AeadKey first = referenced.GetKey("profiles")!)
                {
                    sealedValue = AtRestValue.Seal(first, KnownPlaintext, KnownAssociatedData);
                }
                bool nonZeroAfterGet = storage.GetNamedKey(storedName)!.Any(value => value != 0);
                bool opensWithSecondGet;
                using (AeadKey second = referenced.GetKey("profiles")!)
                {
                    opensWithSecondGet = AtRestValue.Open(second, sealedValue, KnownAssociatedData).Succeeded;
                }
                bool createdAgain = referenced.CreateKey("profiles");
                bool nonZeroAfterSecondCreate = storage.GetNamedKey(storedName)!.Any(value => value != 0);
                return new ReferenceOutcome(nonZeroAfterCreate, nonZeroAfterGet, opensWithSecondGet, createdAgain, nonZeroAfterSecondCreate);
            })
        .TheTest
        .ShouldPass<ReferenceOutcome>((because, _, outcome) =>
        {
            because.ItsTrue("the stored key is not zeros after it is created", outcome.NonZeroAfterCreate);
            because.ItsTrue("nor after it is read", outcome.NonZeroAfterGet);
            because.ItsTrue("a value sealed with one get opens with the next", outcome.OpensWithSecondGet);
            because.ItsTrue("creating it again reports that one was already there", !outcome.CreatedAgain);
            because.ItsTrue("the stored key is still intact after that", outcome.NonZeroAfterSecondCreate);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static byte[] BouncyCastleSeal(byte[] key, byte[] nonce, byte[] plaintext, byte[] associatedData)
    {
        GcmBlockCipher cipher = new GcmBlockCipher(new AesEngine());
        cipher.Init(true, new AeadParameters(new KeyParameter(key), AeadKey.TagLength * 8, nonce, associatedData));
        byte[] output = new byte[cipher.GetOutputSize(plaintext.Length)];
        int written = cipher.ProcessBytes(plaintext, 0, plaintext.Length, output, 0);
        cipher.DoFinal(output, written);
        return output;
    }

    private static byte[] Concat(byte[] first, byte[] second)
    {
        byte[] result = new byte[first.Length + second.Length];
        first.CopyTo(result, 0);
        second.CopyTo(result, first.Length);
        return result;
    }

    /// <summary>Keeps the caller's array and hands back that same array, as bam.protocol's test storage does.</summary>
    private sealed class ReferenceKeyStorage : INamedKeyStorage
    {
        private readonly Dictionary<string, byte[]> _keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);

        public bool SaveNamedKey(string keyName, byte[] keyBytes)
        {
            _keys[keyName] = keyBytes;
            return true;
        }

        public byte[]? GetNamedKey(string name)
        {
            return _keys.TryGetValue(name, out byte[]? key) ? key : null;
        }
    }

    private sealed class MemoryKeyStorage : INamedKeyStorage
    {
        private readonly ConcurrentDictionary<string, byte[]> _keys = new ConcurrentDictionary<string, byte[]>(StringComparer.Ordinal);

        public bool SaveNamedKey(string keyName, byte[] keyBytes)
        {
            _keys[keyName] = (byte[])keyBytes.Clone();
            return true;
        }

        public byte[]? GetNamedKey(string name)
        {
            return _keys.TryGetValue(name, out byte[]? key) ? (byte[])key.Clone() : null;
        }
    }

    private sealed record KnownAnswerOutcome(string Value, string Independent, AtRestOpenStatus Status, bool PlaintextMatches);

    private sealed record RoundTripOutcome(int Cases, int Opened, int Distinct, int LengthsRight);

    private sealed record NegativeOutcome(
        AtRestOpenStatus FlippedNonce,
        AtRestOpenStatus FlippedCiphertext,
        AtRestOpenStatus FlippedTag,
        AtRestOpenStatus OtherRecord,
        AtRestOpenStatus NoAssociatedData,
        AtRestOpenStatus WrongKey,
        AtRestOpenStatus OneShort,
        List<AtRestOpenStatus> Truncations,
        AtRestOpenStatus Version0,
        AtRestOpenStatus Version2,
        AtRestOpenStatus Version255,
        AtRestOpenStatus LoneVersion);

    private sealed record ReferenceOutcome(bool NonZeroAfterCreate, bool NonZeroAfterGet, bool OpensWithSecondGet, bool CreatedAgain, bool NonZeroAfterSecondCreate);

    private sealed record KeySourceOutcome(bool MissingIsNull, bool Created, bool CreatedAgain, bool OpensWithSecondGet, string? DamagedError, bool DamagedLeftAlone);
}
