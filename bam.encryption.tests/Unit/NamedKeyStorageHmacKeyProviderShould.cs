using Bam.Console;
using Bam.Test;

namespace Bam.Encryption.Tests.Unit;

/// <summary>
/// Pins bam.encryption#11: named HMAC keys persist in the storage the host chooses, are 256 bits, stay the same
/// across instances over one storage, differ by name, and a damaged entry is refused rather than replaced.
/// </summary>
[UnitTestMenu("Named Key Storage Hmac Key Provider Should", Selector = "nkhk")]
public class NamedKeyStorageHmacKeyProviderShould : UnitTestMenuContainer
{
    [UnitTest]
    public void KeepANamedKeyAcrossInstancesOverTheSameStorage()
    {
        When.A<NamedKeyStorageHmacKeyProviderShould>("asks two providers over one directory for the same and for different names", (test) =>
            {
                string root = Path.Combine(Path.GetTempPath(), "bam-nkhk-" + Guid.NewGuid().ToString("N"));
                try
                {
                    byte[] first = new NamedKeyStorageHmacKeyProvider(new FileNamedKeyStorage(root)).GetNamedHmacKey("opaque-store");
                    NamedKeyStorageHmacKeyProvider second = new NamedKeyStorageHmacKeyProvider(new FileNamedKeyStorage(root));
                    byte[] again = second.GetNamedHmacKey("opaque-store");
                    byte[] other = second.GetNamedHmacKey("another-store");
                    byte[]? stored = new FileNamedKeyStorage(root).GetNamedKey(NamedKeyStorageHmacKeyProvider.KeyNamePrefix + "opaque-store");
                    return new PersistenceOutcome(
                        first.Length,
                        first.AsSpan().SequenceEqual(again),
                        !first.AsSpan().SequenceEqual(other),
                        stored != null && stored.AsSpan().SequenceEqual(first),
                        !second.GetNewHmacKey().AsSpan().SequenceEqual(second.GetNewHmacKey()));
                }
                finally
                {
                    if (Directory.Exists(root))
                    {
                        Directory.Delete(root, recursive: true);
                    }
                }
            })
            .TheTest
            .ShouldPass<PersistenceOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a key is 256 bits ({outcome.Length} bytes)", outcome.Length == NamedKeyStorageHmacKeyProvider.KeyLength);
                because.ItsTrue("a new instance over the same storage returns the same key", outcome.SameAcrossInstances);
                because.ItsTrue("another name gets another key", outcome.DistinctByName);
                because.ItsTrue("the key lives in the host's storage under the prefixed name", outcome.StoredWithTheHost);
                because.ItsTrue("new keys are random", outcome.NewKeysDiffer);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAStoredKeyOfTheWrongLength()
    {
        When.A<NamedKeyStorageHmacKeyProviderShould>("asks for a name whose stored entry is truncated", (test) =>
            {
                string root = Path.Combine(Path.GetTempPath(), "bam-nkhk-" + Guid.NewGuid().ToString("N"));
                try
                {
                    FileNamedKeyStorage storage = new FileNamedKeyStorage(root);
                    byte[] truncated = new byte[] { 1, 2, 3 };
                    storage.SaveNamedKey(NamedKeyStorageHmacKeyProvider.KeyNamePrefix + "damaged", truncated);
                    bool refused = false;
                    try
                    {
                        new NamedKeyStorageHmacKeyProvider(storage).GetNamedHmacKey("damaged");
                    }
                    catch (InvalidOperationException)
                    {
                        refused = true;
                    }

                    byte[]? after = storage.GetNamedKey(NamedKeyStorageHmacKeyProvider.KeyNamePrefix + "damaged");
                    return new DamageOutcome(refused, after != null && after.AsSpan().SequenceEqual(truncated));
                }
                finally
                {
                    if (Directory.Exists(root))
                    {
                        Directory.Delete(root, recursive: true);
                    }
                }
            })
            .TheTest
            .ShouldPass<DamageOutcome>((because, outcome) =>
            {
                because.ItsTrue("a truncated entry is refused", outcome.Refused);
                because.ItsTrue("and left in place for the operator to restore", outcome.LeftInPlace);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAnEmptyStoredKey()
    {
        When.A<NamedKeyStorageHmacKeyProviderShould>("asks for a name whose stored entry is empty", (test) =>
            {
                string root = Path.Combine(Path.GetTempPath(), "bam-nkhk-" + Guid.NewGuid().ToString("N"));
                try
                {
                    FileNamedKeyStorage storage = new FileNamedKeyStorage(root);
                    storage.SaveNamedKey(NamedKeyStorageHmacKeyProvider.KeyNamePrefix + "emptied", Array.Empty<byte>());
                    bool refused = false;
                    try
                    {
                        new NamedKeyStorageHmacKeyProvider(storage).GetNamedHmacKey("emptied");
                    }
                    catch (InvalidOperationException)
                    {
                        refused = true;
                    }

                    byte[]? after = storage.GetNamedKey(NamedKeyStorageHmacKeyProvider.KeyNamePrefix + "emptied");
                    return new DamageOutcome(refused, after is { Length: 0 });
                }
                finally
                {
                    if (Directory.Exists(root))
                    {
                        Directory.Delete(root, recursive: true);
                    }
                }
            })
            .TheTest
            .ShouldPass<DamageOutcome>((because, outcome) =>
            {
                because.ItsTrue("an empty entry is refused, not replaced with a new key", outcome.Refused);
                because.ItsTrue("and left in place, still empty, for the operator to restore", outcome.LeftInPlace);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private sealed record PersistenceOutcome(int Length, bool SameAcrossInstances, bool DistinctByName, bool StoredWithTheHost, bool NewKeysDiffer);

    private sealed record DamageOutcome(bool Refused, bool LeftInPlace);
}
