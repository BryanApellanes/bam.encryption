using System.Text;
using Bam.Test;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;

namespace Bam.Encryption.Tests.Unit;

/// <summary>
/// Pins bam.encryption#62: an ECDH shared secret is always the field size, so a secret whose first byte is zero still
/// gives a 32-byte AES key that both sides agree on.
/// </summary>
[UnitTestMenu("ECDH shared secret length Should", Selector = "ecdhlen")]
public class EcdhSharedSecretLengthShould : UnitTestMenuContainer
{
    private const int SearchLimit = 20000;

    [UnitTest]
    public void KeepALeadingZeroByteOfTheSharedSecret()
    {
        When.A<EccPublicPrivateKeyPair>("agrees a secret whose first byte is zero, found among deterministic key pairs",
            () => new EccPublicPrivateKeyPair(Bob.ToPem(Encoding.UTF8)),
            (bobPair) =>
            {
                for (int index = 1; index <= SearchLimit; index++)
                {
                    AsymmetricCipherKeyPair alice = PairFor(BigInteger.ValueOf(104729L + index));
                    ECDHBasicAgreement raw = new ECDHBasicAgreement();
                    raw.Init(alice.Private);
                    if (raw.CalculateAgreement(Bob.Public).BitLength > 248)
                    {
                        continue;
                    }

                    using EccPublicPrivateKeyPair alicePair = new EccPublicPrivateKeyPair(alice.ToPem(Encoding.UTF8));
                    byte[] aliceSecret = alicePair.GetSharedSecret(bobPair.PublicKeyPem);
                    byte[] bobSecret = bobPair.GetSharedSecret(alicePair.PublicKeyPem);
                    AesKey aliceKey = alicePair.GetSharedAesKey(bobPair.PublicKeyPem);
                    AesKey bobKey = bobPair.GetSharedAesKey(alicePair.PublicKeyPem);
                    string message = "the first byte of this secret is zero";
                    return new LeadingZeroOutcome(index, aliceSecret.Length, aliceSecret[0], aliceSecret.AsSpan().SequenceEqual(bobSecret), aliceKey.Key.Length,
                        bobKey.Decrypt(aliceKey.Encrypt(message)) == message && aliceKey.Decrypt(bobKey.Encrypt(message)) == message);
                }

                return new LeadingZeroOutcome(-1, 0, 0, false, 0, false);
            })
        .TheTest
        .ShouldPass<LeadingZeroOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a pair whose secret starts with a zero byte was found (at {outcome.Index})", outcome.Index > 0);
            because.ItsTrue($"the secret is 32 bytes (was {outcome.SecretLength}), its first byte the zero ({outcome.FirstByte})", outcome.SecretLength == 32 && outcome.FirstByte == 0);
            because.ItsTrue("both sides agree on it", outcome.Agreed);
            because.ItsTrue($"the AES key is 32 bytes (was {outcome.KeyLength})", outcome.KeyLength == 32);
            because.ItsTrue("and each side decrypts what the other encrypted", outcome.RoundTrips);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static readonly ECDomainParameters Domain = DomainFor(ECNamedCurveTable.GetByName("prime256v1"));

    /// <summary>The fixed peer every candidate agrees with; its scalar is arbitrary but deterministic.</summary>
    private static readonly AsymmetricCipherKeyPair Bob = PairFor(BigInteger.ValueOf(7919));

    private static ECDomainParameters DomainFor(X9ECParameters curve) => new ECDomainParameters(curve.Curve, curve.G, curve.N, curve.H, curve.GetSeed());

    private static AsymmetricCipherKeyPair PairFor(BigInteger scalar)
    {
        ECDomainParameters domain = Domain;
        ECPrivateKeyParameters privateKey = new ECPrivateKeyParameters(scalar, domain);
        ECPublicKeyParameters publicKey = new ECPublicKeyParameters(domain.G.Multiply(scalar).Normalize(), domain);
        return new AsymmetricCipherKeyPair(publicKey, privateKey);
    }

    private sealed record LeadingZeroOutcome(int Index, int SecretLength, byte FirstByte, bool Agreed, int KeyLength, bool RoundTrips);
}
