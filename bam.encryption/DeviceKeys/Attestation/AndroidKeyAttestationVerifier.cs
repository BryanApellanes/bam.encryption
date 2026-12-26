using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// Checks an Android key attestation (<see cref="DeviceKeyAttestation.AndroidKey"/>): the certificate chain to one of
/// Google's pinned roots, revocation against a host-supplied status list, the attested key against the key the device
/// presented, and the KeyDescription against an <see cref="AndroidKeyAttestationPolicy"/>. It never uses the
/// platform's certificate trust store, and it never throws on bad input: every failure is a typed refusal.
/// </summary>
public sealed class AndroidKeyAttestationVerifier
{
    /// <summary>The longest chain accepted. Real chains have three to five certificates.</summary>
    public const int MaximumChainLength = 10;

    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string RsaPublicKeyOid = "1.2.840.113549.1.1.1";

    private static readonly IReadOnlyList<AttestationCertificate> PinnedRoots = LoadRoots();

    private readonly TimeProvider _time;

    /// <summary>
    /// Makes a verifier that checks validity periods at the time <paramref name="time"/> gives.
    /// </summary>
    /// <param name="time">The clock; <see cref="TimeProvider.System"/> in production.</param>
    public AndroidKeyAttestationVerifier(TimeProvider time)
    {
        _time = time ?? throw new ArgumentNullException(nameof(time));
    }

    /// <summary>
    /// Verifies an attestation.
    /// </summary>
    /// <param name="request">What to verify.</param>
    /// <returns>What it proved, or why it was refused.</returns>
    public AndroidKeyAttestationResult Verify(AndroidKeyAttestationRequest request)
    {
        if (request == null || request.Attestation == null)
        {
            return Refuse(AndroidKeyAttestationRefusal.InvalidRequest, "No attestation was given.");
        }
        if (request.ExpectedSpki == null || request.ExpectedSpki.Length == 0)
        {
            return Refuse(AndroidKeyAttestationRefusal.InvalidRequest, "No expected public key was given.");
        }
        if (request.Challenge == null || request.Challenge.Length == 0)
        {
            return Refuse(AndroidKeyAttestationRefusal.InvalidRequest, "No challenge was given.");
        }
        AndroidKeyAttestationPolicy policy = request.Policy ?? AndroidKeyAttestationPolicy.Default;
        DeviceKeyAttestation attestation = request.Attestation;
        if (attestation.Format != DeviceKeyAttestation.AndroidKey)
        {
            return Refuse(AndroidKeyAttestationRefusal.WrongFormat, $"The attestation's format is '{attestation.Format}', not '{DeviceKeyAttestation.AndroidKey}'.");
        }
        IReadOnlyList<byte[]> encoded = attestation.Certificates ?? Array.Empty<byte[]>();
        if (encoded.Count == 0 || encoded.Count > MaximumChainLength)
        {
            return Refuse(AndroidKeyAttestationRefusal.Malformed, $"The chain has {encoded.Count} certificates; it needs 1 to {MaximumChainLength}.");
        }

        List<AttestationCertificate> chain = new List<AttestationCertificate>();
        for (int i = 0; i < encoded.Count; i++)
        {
            if (!AttestationCertificate.TryParse(encoded[i], out AttestationCertificate? certificate, out string error))
            {
                return Refuse(AndroidKeyAttestationRefusal.Malformed, $"Certificate {i}: {error}.");
            }
            chain.Add(certificate!);
        }
        if (chain[0].KeyDescription == null)
        {
            return Refuse(AndroidKeyAttestationRefusal.ExtensionMisplaced, "The first certificate has no key attestation extension.");
        }
        for (int i = 1; i < chain.Count; i++)
        {
            if (chain[i].KeyDescription != null)
            {
                return Refuse(AndroidKeyAttestationRefusal.ExtensionMisplaced, $"Certificate {i} has a key attestation extension; only the first may.");
            }
        }

        DateTimeOffset now = _time.GetUtcNow();
        AndroidKeyAttestationResult? chainRefusal = CheckChain(chain, now);
        if (chainRefusal != null)
        {
            return chainRefusal;
        }

        bool revocationChecked = request.StatusList != null;
        if (!revocationChecked && policy.RequireRevocationCheck)
        {
            return Refuse(AndroidKeyAttestationRefusal.RevocationNotChecked, "No attestation status list was given, and the policy requires revocation to be checked.");
        }
        if (request.StatusList != null)
        {
            for (int i = 0; i < chain.Count; i++)
            {
                string? status = request.StatusList.StatusOf(chain[i].SerialHex);
                if (status != null)
                {
                    return Refuse(AndroidKeyAttestationRefusal.Revoked, $"Certificate {i} (serial {chain[i].SerialHex}) is {status} in the attestation status list.", revocationChecked);
                }
            }
        }

        if (!SameKey(chain[0].Spki, request.ExpectedSpki))
        {
            return Refuse(AndroidKeyAttestationRefusal.KeyMismatch, "The attested key isn't the key the device presented.", revocationChecked);
        }

        if (!AndroidKeyDescription.TryParse(chain[0].KeyDescription!, out AndroidKeyDescription? parsed, out string descriptionError))
        {
            return Refuse(AndroidKeyAttestationRefusal.Malformed, $"The key description: {descriptionError}.", revocationChecked);
        }
        AndroidKeyDescription description = parsed!;
        return CheckDescription(description, KeyAlgorithmOf(chain[0].Spki), request.Challenge, policy, revocationChecked);
    }

    /// <summary>
    /// Checks a parsed KeyDescription against the challenge and the policy. Split out so the description rules can be
    /// tested with descriptions no real device would produce.
    /// </summary>
    internal static AndroidKeyAttestationResult CheckDescription(AndroidKeyDescription description, int? keyAlgorithm, byte[] challenge,
        AndroidKeyAttestationPolicy policy, bool revocationChecked)
    {
        AndroidSecurityLevel attestationLevel = description.AttestationSecurityLevel;
        AndroidSecurityLevel keyMintLevel = description.KeyMintSecurityLevel;
        AndroidKeyAttestationResult Fail(AndroidKeyAttestationRefusal refusal, string message) => new AndroidKeyAttestationResult
        {
            Refusal = refusal,
            Message = message,
            AttestationSecurityLevel = attestationLevel,
            KeyMintSecurityLevel = keyMintLevel,
            RevocationChecked = revocationChecked,
            BootState = description.BootState,
            DeviceLocked = description.DeviceLocked,
            OsPatchLevel = description.OsPatchLevel,
        };

        if (attestationLevel == AndroidSecurityLevel.Software || keyMintLevel == AndroidSecurityLevel.Software)
        {
            return Fail(AndroidKeyAttestationRefusal.SoftwareSecurityLevel, $"The attestation is at {attestationLevel} and the key at {keyMintLevel}; both must be in secure hardware.");
        }
        if (description.Challenge.Length != challenge.Length || !CryptographicOperations.FixedTimeEquals(description.Challenge, challenge))
        {
            return Fail(AndroidKeyAttestationRefusal.ChallengeMismatch, "The attestation's challenge isn't the expected one.");
        }
        if (!description.Purposes.Contains(AndroidKeyDescription.PurposeSign))
        {
            return Fail(AndroidKeyAttestationRefusal.NotHardwareEnforced, "Hardware doesn't enforce that the key signs.");
        }
        if (description.Origin != AndroidKeyDescription.OriginGenerated)
        {
            return Fail(AndroidKeyAttestationRefusal.NotHardwareEnforced, "Hardware doesn't say the key was generated inside it.");
        }
        if (description.Algorithm == null || description.Algorithm != keyAlgorithm)
        {
            return Fail(AndroidKeyAttestationRefusal.NotHardwareEnforced, "Hardware's algorithm for the key doesn't match the attested key.");
        }
        if (policy.RequireUserAuthentication && (description.NoAuthRequired || description.UserAuthType == null || description.UserAuthType == 0))
        {
            return Fail(AndroidKeyAttestationRefusal.UserAuthenticationMissing, "Hardware doesn't require the user to authenticate before the key is used.");
        }
        if (description.BootState == null || description.DeviceLocked == null)
        {
            return Fail(AndroidKeyAttestationRefusal.RootOfTrustRejected, "Hardware gives no root of trust.");
        }
        if (!policy.AllowedBootStates.Contains(description.BootState.Value))
        {
            return Fail(AndroidKeyAttestationRefusal.RootOfTrustRejected, $"The device's boot state is {description.BootState.Value}.");
        }
        if (policy.RequireDeviceLocked && description.DeviceLocked != true)
        {
            return Fail(AndroidKeyAttestationRefusal.RootOfTrustRejected, "The device's bootloader is unlocked.");
        }
        if (policy.MinimumOsPatchLevel != null && (description.OsPatchLevel == null || description.OsPatchLevel < policy.MinimumOsPatchLevel))
        {
            return Fail(AndroidKeyAttestationRefusal.RootOfTrustRejected, $"The OS patch level is {description.OsPatchLevel?.ToString() ?? "not given"}; at least {policy.MinimumOsPatchLevel} is required.");
        }

        // StrongBox only when the StrongBox itself made the attestation: a TEE's word for a StrongBox key counts as
        // hardware.
        DeviceKeyProtection protection = keyMintLevel == AndroidSecurityLevel.StrongBox && attestationLevel == AndroidSecurityLevel.StrongBox
            ? DeviceKeyProtection.StrongBox
            : DeviceKeyProtection.Hardware;
        return new AndroidKeyAttestationResult
        {
            Message = $"Verified: the key is in {keyMintLevel}, attested by {attestationLevel}{(revocationChecked ? string.Empty : "; revocation wasn't checked (no status list)")}.",
            Protection = protection,
            AttestationSecurityLevel = attestationLevel,
            KeyMintSecurityLevel = keyMintLevel,
            RevocationChecked = revocationChecked,
            BootState = description.BootState,
            DeviceLocked = description.DeviceLocked,
            OsPatchLevel = description.OsPatchLevel,
        };
    }

    private static AndroidKeyAttestationResult? CheckChain(List<AttestationCertificate> chain, DateTimeOffset now)
    {
        for (int i = 0; i < chain.Count - 1; i++)
        {
            AttestationCertificate child = chain[i];
            AttestationCertificate issuer = chain[i + 1];
            if (!child.Issuer.AsSpan().SequenceEqual(issuer.Subject))
            {
                return Refuse(AndroidKeyAttestationRefusal.BrokenChain, $"Certificate {i}'s issuer isn't certificate {i + 1}.");
            }
            if (!issuer.IsAuthority)
            {
                return Refuse(AndroidKeyAttestationRefusal.BrokenChain, $"Certificate {i + 1} isn't a CA.");
            }
            if (!child.IsSignedBy(issuer.Spki, out bool unsupported))
            {
                return unsupported
                    ? Refuse(AndroidKeyAttestationRefusal.UnsupportedAlgorithm, $"Certificate {i} is signed with {child.SignatureAlgorithm}, which can't be checked here.")
                    : Refuse(AndroidKeyAttestationRefusal.BrokenChain, $"Certificate {i}'s signature doesn't verify with certificate {i + 1}'s key.");
            }
        }

        AttestationCertificate last = chain[chain.Count - 1];
        AttestationCertificate? anchor = PinnedRoots.FirstOrDefault(root => root.Spki.AsSpan().SequenceEqual(last.Spki));
        int validUpTo = chain.Count;
        if (anchor != null)
        {
            // The chain ends with a copy of a pinned root (perhaps an older certificate for the same key). Anyone can put
            // a pinned key in a certificate, so the copy counts only when it's self-signed by that key and isn't the
            // attested key's own certificate: a lone certificate with a root's key would otherwise pass with no
            // signature checked at all. Then the pinned certificate's validity is trusted, not the copy's.
            if (chain.Count < 2)
            {
                return Refuse(AndroidKeyAttestationRefusal.UntrustedRoot, "The attested key's certificate carries a root's key; a root never attests a device key.");
            }
            if (!last.IsSignedBy(anchor.Spki, out bool copyUnsupported))
            {
                return copyUnsupported
                    ? Refuse(AndroidKeyAttestationRefusal.UnsupportedAlgorithm, $"The chain's root copy is signed with {last.SignatureAlgorithm}, which can't be checked here.")
                    : Refuse(AndroidKeyAttestationRefusal.UntrustedRoot, "The chain's last certificate carries a pinned root's key but isn't signed by it.");
            }
            validUpTo = chain.Count - 1;
        }
        else
        {
            bool unsupported = false;
            foreach (AttestationCertificate root in PinnedRoots)
            {
                if (last.Issuer.AsSpan().SequenceEqual(root.Subject))
                {
                    if (last.IsSignedBy(root.Spki, out bool rootUnsupported))
                    {
                        anchor = root;
                        break;
                    }
                    unsupported |= rootUnsupported;
                }
            }
            if (anchor == null)
            {
                return unsupported
                    ? Refuse(AndroidKeyAttestationRefusal.UnsupportedAlgorithm, "The chain's root is signed with an algorithm that can't be checked here.")
                    : Refuse(AndroidKeyAttestationRefusal.UntrustedRoot, "The chain doesn't end at one of Google's attestation roots.");
            }
        }

        for (int i = 0; i < validUpTo; i++)
        {
            if (!chain[i].IsValidAt(now))
            {
                return Refuse(AndroidKeyAttestationRefusal.NotValidAtTime, $"Certificate {i} is valid {chain[i].NotBefore:u} to {chain[i].NotAfter:u}, not at {now:u}.");
            }
        }
        if (!anchor.IsValidAt(now))
        {
            return Refuse(AndroidKeyAttestationRefusal.NotValidAtTime, $"Google's root is valid {anchor.NotBefore:u} to {anchor.NotAfter:u}, not at {now:u}.");
        }
        return null;
    }

    private static bool SameKey(byte[] attested, byte[] expected)
    {
        DeviceKeyResult<byte[]> attestedCanonical = CanonicalSpki.Canonicalize(attested);
        DeviceKeyResult<byte[]> expectedCanonical = CanonicalSpki.Canonicalize(expected);
        if (attestedCanonical.Succeeded && expectedCanonical.Succeeded)
        {
            return CryptographicOperations.FixedTimeEquals(attestedCanonical.Value!, expectedCanonical.Value!);
        }
        // Not both P-256 (an RSA key, say): the same key has one DER form, so compare the bytes.
        return attested.Length == expected.Length && CryptographicOperations.FixedTimeEquals(attested, expected);
    }

    private static int? KeyAlgorithmOf(byte[] spki)
    {
        try
        {
            AsnReader outer = new AsnReader(spki, AsnEncodingRules.DER);
            AsnReader info = outer.ReadSequence();
            AsnReader algorithm = info.ReadSequence();
            return algorithm.ReadObjectIdentifier() switch
            {
                EcPublicKeyOid => AndroidKeyDescription.AlgorithmEc,
                RsaPublicKeyOid => AndroidKeyDescription.AlgorithmRsa,
                _ => null,
            };
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    private static AndroidKeyAttestationResult Refuse(AndroidKeyAttestationRefusal refusal, string message, bool revocationChecked = false) =>
        new AndroidKeyAttestationResult { Refusal = refusal, Message = message, RevocationChecked = revocationChecked };

    private static IReadOnlyList<AttestationCertificate> LoadRoots()
    {
        List<AttestationCertificate> roots = new List<AttestationCertificate>();
        foreach (string pem in AndroidAttestationRoots.All)
        {
            byte[] der = DerOf(pem);
            if (!AttestationCertificate.TryParse(der, out AttestationCertificate? root, out string error))
            {
                throw new InvalidOperationException($"A pinned attestation root doesn't parse: {error}");
            }
            roots.Add(root!);
        }
        return roots;
    }

    private static byte[] DerOf(string pem)
    {
        PemFields fields = PemEncoding.Find(pem);
        return Convert.FromBase64String(pem[fields.Base64Data]);
    }
}
