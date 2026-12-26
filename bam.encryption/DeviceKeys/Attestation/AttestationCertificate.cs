using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// One X.509 certificate from an attestation chain, read with strict DER (<see cref="AsnEncodingRules.DER"/>). Only
/// the fields a key-attestation check needs are kept. Every parse failure becomes a message, never an exception:
/// these bytes come from another device.
/// </summary>
internal sealed class AttestationCertificate
{
    /// <summary>The Android key-attestation extension, which carries the KeyDescription.</summary>
    internal const string KeyDescriptionOid = "1.3.6.1.4.1.11129.2.1.17";

    /// <summary>The longest certificate parsed. Real attestation certificates are under 2 KB; an ML-DSA-87 root is
    /// about 7.5 KB.</summary>
    internal const int MaximumLength = 16 * 1024;

    private const string BasicConstraintsOid = "2.5.29.19";

    // Extensions an attestation chain may mark critical: basic constraints and key usage. Any other critical
    // extension is refused, as RFC 5280 requires of a verifier that doesn't understand it. Key usage and the path
    // length are not enforced: under Google's pinned roots only Google, or a key held in a device's secure hardware,
    // can sign an intermediate.
    private static readonly HashSet<string> UnderstoodCritical = new HashSet<string>(StringComparer.Ordinal)
    {
        BasicConstraintsOid,
        "2.5.29.15",
    };

    private AttestationCertificate(byte[] tbs, string signatureAlgorithm, byte[] signature, byte[] serial, byte[] issuer,
        byte[] subject, DateTimeOffset notBefore, DateTimeOffset notAfter, byte[] spki, bool isAuthority, byte[]? keyDescription)
    {
        Tbs = tbs;
        SignatureAlgorithm = signatureAlgorithm;
        Signature = signature;
        Serial = serial;
        Issuer = issuer;
        Subject = subject;
        NotBefore = notBefore;
        NotAfter = notAfter;
        Spki = spki;
        IsAuthority = isAuthority;
        KeyDescription = keyDescription;
    }

    /// <summary>The signed part, as DER.</summary>
    internal byte[] Tbs { get; }

    /// <summary>The signature algorithm's OID.</summary>
    internal string SignatureAlgorithm { get; }

    /// <summary>The issuer's signature over <see cref="Tbs"/>.</summary>
    internal byte[] Signature { get; }

    /// <summary>The serial number's magnitude, big-endian, with no leading zero bytes.</summary>
    internal byte[] Serial { get; }

    /// <summary>The issuer name, as DER.</summary>
    internal byte[] Issuer { get; }

    /// <summary>The subject name, as DER.</summary>
    internal byte[] Subject { get; }

    /// <summary>The start of the validity period.</summary>
    internal DateTimeOffset NotBefore { get; }

    /// <summary>The end of the validity period.</summary>
    internal DateTimeOffset NotAfter { get; }

    /// <summary>The certified public key, as DER SubjectPublicKeyInfo.</summary>
    internal byte[] Spki { get; }

    /// <summary>True when basic constraints say this certificate is a CA.</summary>
    internal bool IsAuthority { get; }

    /// <summary>The KeyDescription's DER, when this certificate has the attestation extension.</summary>
    internal byte[]? KeyDescription { get; }

    /// <summary>The serial number as lowercase hex with no leading zeros, the form Google's status list uses.</summary>
    internal string SerialHex => Serial.Length == 0 ? "0" : Convert.ToHexString(Serial).ToLowerInvariant().TrimStart('0') is { Length: > 0 } hex ? hex : "0";

    /// <summary>True when <paramref name="at"/> is inside the validity period, ends included.</summary>
    internal bool IsValidAt(DateTimeOffset at) => at >= NotBefore && at <= NotAfter;

    /// <summary>
    /// Reads a certificate.
    /// </summary>
    /// <param name="der">The certificate, DER.</param>
    /// <param name="certificate">The certificate, when it parsed.</param>
    /// <param name="error">Why it didn't, when it didn't.</param>
    /// <returns>True when it parsed.</returns>
    internal static bool TryParse(byte[] der, out AttestationCertificate? certificate, out string error)
    {
        certificate = null;
        error = string.Empty;
        if (der == null || der.Length == 0)
        {
            error = "a certificate is empty";
            return false;
        }
        if (der.Length > MaximumLength)
        {
            error = $"a certificate is {der.Length} bytes; the limit is {MaximumLength}";
            return false;
        }
        try
        {
            certificate = Parse(der, out error);
            return certificate != null;
        }
        catch (AsnContentException ex)
        {
            error = $"a certificate isn't strict DER ({ex.Message})";
            return false;
        }
        catch (CryptographicException ex)
        {
            error = $"a certificate couldn't be read ({ex.Message})";
            return false;
        }
        catch (FormatException ex)
        {
            error = $"a certificate couldn't be read ({ex.Message})";
            return false;
        }
        catch (ArgumentException ex)
        {
            error = $"a certificate couldn't be read ({ex.Message})";
            return false;
        }
    }

    private static AttestationCertificate? Parse(byte[] der, out string error)
    {
        error = string.Empty;
        AsnReader outer = new AsnReader(der, AsnEncodingRules.DER);
        AsnReader certificate = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        byte[] tbs = certificate.ReadEncodedValue().ToArray();
        string algorithm = ReadAlgorithm(certificate);
        byte[] signature = certificate.ReadBitString(out int unusedBits);
        certificate.ThrowIfNotEmpty();
        if (unusedBits != 0)
        {
            error = "a certificate's signature isn't a whole number of bytes";
            return null;
        }

        AsnReader tbsReader = new AsnReader(tbs, AsnEncodingRules.DER);
        AsnReader body = tbsReader.ReadSequence();
        tbsReader.ThrowIfNotEmpty();
        Asn1Tag versionTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
        if (!body.PeekTag().HasSameClassAndValue(versionTag))
        {
            error = "a certificate isn't X.509 version 3";
            return null;
        }
        AsnReader versionReader = body.ReadSequence(versionTag);
        if (!versionReader.TryReadInt32(out int version) || version != 2)
        {
            error = "a certificate isn't X.509 version 3";
            return null;
        }
        versionReader.ThrowIfNotEmpty();
        byte[] serial = Magnitude(body.ReadIntegerBytes().ToArray());
        if (ReadAlgorithm(body) != algorithm)
        {
            error = "a certificate names two different signature algorithms";
            return null;
        }
        byte[] issuer = body.ReadEncodedValue().ToArray();
        AsnReader validity = body.ReadSequence();
        DateTimeOffset notBefore = ReadTime(validity);
        DateTimeOffset notAfter = ReadTime(validity);
        validity.ThrowIfNotEmpty();
        byte[] subject = body.ReadEncodedValue().ToArray();
        byte[] spki = body.ReadEncodedValue().ToArray();
        SkipOptional(body, 1);
        SkipOptional(body, 2);

        bool isAuthority = false;
        byte[]? keyDescription = null;
        Asn1Tag extensionsTag = new Asn1Tag(TagClass.ContextSpecific, 3, true);
        if (body.HasData && body.PeekTag().HasSameClassAndValue(extensionsTag))
        {
            AsnReader wrapper = body.ReadSequence(extensionsTag);
            AsnReader extensions = wrapper.ReadSequence();
            wrapper.ThrowIfNotEmpty();
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            while (extensions.HasData)
            {
                AsnReader extension = extensions.ReadSequence();
                string oid = extension.ReadObjectIdentifier();
                bool critical = false;
                if (extension.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
                {
                    critical = extension.ReadBoolean();
                    if (!critical)
                    {
                        // DER never encodes a DEFAULT value, so an explicit FALSE is not DER.
                        error = $"extension {oid} encodes the default 'not critical'";
                        return null;
                    }
                }
                byte[] value = extension.ReadOctetString();
                extension.ThrowIfNotEmpty();
                if (!seen.Add(oid))
                {
                    error = $"a certificate has extension {oid} twice";
                    return null;
                }
                if (oid == BasicConstraintsOid)
                {
                    isAuthority = ReadIsAuthority(value);
                }
                else if (oid == KeyDescriptionOid)
                {
                    keyDescription = value;
                }
                else if (critical && !UnderstoodCritical.Contains(oid))
                {
                    error = $"a certificate has a critical extension this verifier doesn't understand ({oid})";
                    return null;
                }
            }
        }
        body.ThrowIfNotEmpty();
        return new AttestationCertificate(tbs, algorithm, signature, serial, issuer, subject, notBefore, notAfter, spki, isAuthority, keyDescription);
    }

    private static string ReadAlgorithm(AsnReader reader)
    {
        AsnReader algorithm = reader.ReadSequence();
        string oid = algorithm.ReadObjectIdentifier();
        if (algorithm.HasData)
        {
            // RSA PKCS#1 v1.5 carries NULL parameters (RFC 4055). ECDSA (RFC 5758) and ML-DSA (RFC 9881) should carry
            // none, but some real attestation certificates (Google's StrongBox batch certificates among them) write an
            // explicit NULL for ECDSA, so a NULL is tolerated for every algorithm. Nothing else is: the signature covers
            // the TBS copy, and the outer copy must match it.
            algorithm.ReadNull();
        }
        algorithm.ThrowIfNotEmpty();
        return oid;
    }

    private static DateTimeOffset ReadTime(AsnReader reader)
    {
        Asn1Tag tag = reader.PeekTag();
        if (tag.HasSameClassAndValue(Asn1Tag.UtcTime))
        {
            // RFC 5280: two-digit years 50-99 are 19xx, 00-49 are 20xx.
            return reader.ReadUtcTime(2049);
        }
        return reader.ReadGeneralizedTime();
    }

    private static void SkipOptional(AsnReader reader, int tagNumber)
    {
        if (reader.HasData && reader.PeekTag().TagClass == TagClass.ContextSpecific && reader.PeekTag().TagValue == tagNumber)
        {
            reader.ReadEncodedValue();
        }
    }

    private static bool ReadIsAuthority(byte[] value)
    {
        AsnReader outer = new AsnReader(value, AsnEncodingRules.DER);
        AsnReader constraints = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        bool isAuthority = false;
        if (constraints.HasData && constraints.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean))
        {
            isAuthority = constraints.ReadBoolean();
            if (!isAuthority)
            {
                throw new AsnContentException("basic constraints encode the default cA FALSE");
            }
        }
        if (constraints.HasData)
        {
            constraints.ReadIntegerBytes();
        }
        constraints.ThrowIfNotEmpty();
        return isAuthority;
    }

    private static byte[] Magnitude(byte[] twosComplement)
    {
        int start = 0;
        while (start < twosComplement.Length - 1 && twosComplement[start] == 0)
        {
            start++;
        }
        return twosComplement[start..];
    }

    /// <summary>
    /// Checks that this certificate was signed by the key in <paramref name="issuerSpki"/>.
    /// </summary>
    /// <param name="issuerSpki">The issuer's public key, DER SubjectPublicKeyInfo.</param>
    /// <param name="unsupported">True when the signature algorithm isn't one this verifier (or this platform) can check.</param>
    /// <returns>True when the signature verifies.</returns>
    internal bool IsSignedBy(byte[] issuerSpki, out bool unsupported)
    {
        unsupported = false;
        try
        {
            switch (SignatureAlgorithm)
            {
                case "1.2.840.113549.1.1.11":
                    return VerifyRsa(issuerSpki, HashAlgorithmName.SHA256);
                case "1.2.840.113549.1.1.12":
                    return VerifyRsa(issuerSpki, HashAlgorithmName.SHA384);
                case "1.2.840.113549.1.1.13":
                    return VerifyRsa(issuerSpki, HashAlgorithmName.SHA512);
                case "1.2.840.10045.4.3.2":
                    return VerifyEcdsa(issuerSpki, HashAlgorithmName.SHA256);
                case "1.2.840.10045.4.3.3":
                    return VerifyEcdsa(issuerSpki, HashAlgorithmName.SHA384);
                case "1.2.840.10045.4.3.4":
                    return VerifyEcdsa(issuerSpki, HashAlgorithmName.SHA512);
                case "2.16.840.1.101.3.4.3.17":
                case "2.16.840.1.101.3.4.3.18":
                case "2.16.840.1.101.3.4.3.19":
                    if (!MLDsa.IsSupported)
                    {
                        unsupported = true;
                        return false;
                    }
                    // Google's PQC root is ML-DSA-87. .NET 10 still marks ML-DSA's SPKI import as evaluation-only
                    // (SYSLIB5006); the algorithm is FIPS 204, and only the API's shape may change.
#pragma warning disable SYSLIB5006
                    using (MLDsa key = MLDsa.ImportSubjectPublicKeyInfo(issuerSpki))
                    {
                        return key.VerifyData(Tbs, Signature);
                    }
#pragma warning restore SYSLIB5006
                default:
                    unsupported = true;
                    return false;
            }
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException)
        {
            // The issuer's key is not the kind the algorithm needs, doesn't parse, names a curve this platform doesn't
            // support, or holds a point that isn't on its curve.
            return false;
        }
    }

    private bool VerifyRsa(byte[] issuerSpki, HashAlgorithmName hash)
    {
        using RSA rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(issuerSpki, out int read);
        return read == issuerSpki.Length && rsa.VerifyData(Tbs, Signature, hash, RSASignaturePadding.Pkcs1);
    }

    private bool VerifyEcdsa(byte[] issuerSpki, HashAlgorithmName hash)
    {
        using ECDsa ecdsa = ECDsa.Create();
        ecdsa.ImportSubjectPublicKeyInfo(issuerSpki, out int read);
        return read == issuerSpki.Length && ecdsa.VerifyData(Tbs, Signature, hash, DSASignatureFormat.Rfc3279DerSequence);
    }
}
