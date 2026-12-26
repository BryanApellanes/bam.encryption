using System.Formats.Asn1;

namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// The KeyDescription from an Android key attestation, read with strict DER. Only the hardware-enforced
/// authorization list is kept: a tag in the software-enforced list says what Android's software claims, which an
/// attacker with a compromised OS controls, so the two lists are never merged. Field numbers follow
/// https://source.android.com/docs/security/features/keystore/attestation#schema.
/// </summary>
internal sealed class AndroidKeyDescription
{
    /// <summary>KeyMint's purpose SIGN.</summary>
    internal const int PurposeSign = 2;

    /// <summary>KeyMint's origin GENERATED: the key was made inside the secure hardware.</summary>
    internal const int OriginGenerated = 0;

    /// <summary>KeyMint's algorithm RSA.</summary>
    internal const int AlgorithmRsa = 1;

    /// <summary>KeyMint's algorithm EC.</summary>
    internal const int AlgorithmEc = 3;

    private const int TagPurpose = 1;
    private const int TagAlgorithm = 2;
    private const int TagNoAuthRequired = 503;
    private const int TagUserAuthType = 504;
    private const int TagOrigin = 702;
    private const int TagRootOfTrust = 704;
    private const int TagOsPatchLevel = 706;

    private AndroidKeyDescription()
    {
    }

    /// <summary>The attestation format version.</summary>
    internal int AttestationVersion { get; private set; }

    /// <summary>Where the attestation was made.</summary>
    internal AndroidSecurityLevel AttestationSecurityLevel { get; private set; }

    /// <summary>Where the key lives.</summary>
    internal AndroidSecurityLevel KeyMintSecurityLevel { get; private set; }

    /// <summary>The challenge the key was created with.</summary>
    internal byte[] Challenge { get; private set; } = Array.Empty<byte>();

    /// <summary>The hardware-enforced purposes.</summary>
    internal IReadOnlyList<int> Purposes { get; private set; } = Array.Empty<int>();

    /// <summary>The hardware-enforced algorithm, or null when hardware doesn't say.</summary>
    internal int? Algorithm { get; private set; }

    /// <summary>The hardware-enforced origin, or null when hardware doesn't say.</summary>
    internal int? Origin { get; private set; }

    /// <summary>True when hardware says the key needs no user authentication.</summary>
    internal bool NoAuthRequired { get; private set; }

    /// <summary>The hardware-enforced authenticator types, or null when hardware doesn't say.</summary>
    internal long? UserAuthType { get; private set; }

    /// <summary>The boot state, when hardware carries a root of trust.</summary>
    internal AndroidVerifiedBootState? BootState { get; private set; }

    /// <summary>Whether the bootloader is locked, when hardware carries a root of trust.</summary>
    internal bool? DeviceLocked { get; private set; }

    /// <summary>The OS patch level, YYYYMM, when hardware says.</summary>
    internal int? OsPatchLevel { get; private set; }

    /// <summary>
    /// Reads a KeyDescription.
    /// </summary>
    /// <param name="der">The extension's value.</param>
    /// <param name="description">The description, when it parsed.</param>
    /// <param name="error">Why it didn't, when it didn't.</param>
    /// <returns>True when it parsed.</returns>
    internal static bool TryParse(byte[] der, out AndroidKeyDescription? description, out string error)
    {
        description = null;
        error = string.Empty;
        try
        {
            description = Parse(der, out error);
            return description != null;
        }
        catch (AsnContentException ex)
        {
            error = $"the key description isn't strict DER ({ex.Message})";
            return false;
        }
        catch (ArgumentException ex)
        {
            error = $"the key description couldn't be read ({ex.Message})";
            return false;
        }
    }

    private static AndroidKeyDescription? Parse(byte[] der, out string error)
    {
        error = string.Empty;
        AsnReader outer = new AsnReader(der, AsnEncodingRules.DER);
        AsnReader sequence = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        AndroidKeyDescription description = new AndroidKeyDescription();
        description.AttestationVersion = ReadInt(sequence);
        AndroidSecurityLevel? attestationLevel = ReadLevel(sequence);
        ReadInt(sequence);
        AndroidSecurityLevel? keyMintLevel = ReadLevel(sequence);
        if (attestationLevel == null || keyMintLevel == null)
        {
            error = "the key description has a security level that isn't defined";
            return null;
        }
        description.AttestationSecurityLevel = attestationLevel.Value;
        description.KeyMintSecurityLevel = keyMintLevel.Value;
        description.Challenge = sequence.ReadOctetString();
        sequence.ReadOctetString();
        // The software-enforced list: checked for structure, then ignored.
        if (!ReadList(sequence.ReadSequence(), null, out error))
        {
            error = "software-enforced list: " + error;
            return null;
        }
        if (!ReadList(sequence.ReadSequence(), description, out error))
        {
            error = "hardware-enforced list: " + error;
            return null;
        }
        sequence.ThrowIfNotEmpty();
        return description;
    }

    private static bool ReadList(AsnReader list, AndroidKeyDescription? into, out string error)
    {
        error = string.Empty;
        HashSet<int> seen = new HashSet<int>();
        while (list.HasData)
        {
            Asn1Tag tag = list.PeekTag();
            if (tag.TagClass != TagClass.ContextSpecific || !tag.IsConstructed)
            {
                error = "an entry isn't an explicitly tagged field";
                return false;
            }
            if (!seen.Add(tag.TagValue))
            {
                error = $"tag {tag.TagValue} appears twice";
                return false;
            }
            AsnReader field = list.ReadSequence(tag);
            if (into == null)
            {
                field.ReadEncodedValue();
            }
            else if (!into.ReadField(tag.TagValue, field, out error))
            {
                return false;
            }
            field.ThrowIfNotEmpty();
        }
        return true;
    }

    private bool ReadField(int tag, AsnReader field, out string error)
    {
        error = string.Empty;
        switch (tag)
        {
            case TagPurpose:
                AsnReader set = field.ReadSetOf();
                List<int> purposes = new List<int>();
                while (set.HasData)
                {
                    purposes.Add(ReadInt(set));
                }
                Purposes = purposes;
                return true;
            case TagAlgorithm:
                Algorithm = ReadInt(field);
                return true;
            case TagNoAuthRequired:
                field.ReadNull();
                NoAuthRequired = true;
                return true;
            case TagUserAuthType:
                if (!field.TryReadInt64(out long authType))
                {
                    error = "userAuthType is out of range";
                    return false;
                }
                UserAuthType = authType;
                return true;
            case TagOrigin:
                Origin = ReadInt(field);
                return true;
            case TagRootOfTrust:
                return ReadRootOfTrust(field.ReadSequence(), out error);
            case TagOsPatchLevel:
                OsPatchLevel = ReadInt(field);
                return true;
            default:
                field.ReadEncodedValue();
                return true;
        }
    }

    private bool ReadRootOfTrust(AsnReader root, out string error)
    {
        error = string.Empty;
        root.ReadOctetString();
        DeviceLocked = root.ReadBoolean();
        int state = (int)ReadEnumerated(root);
        if (!Enum.IsDefined(typeof(AndroidVerifiedBootState), state))
        {
            error = "the root of trust has a boot state that isn't defined";
            return false;
        }
        BootState = (AndroidVerifiedBootState)state;
        if (root.HasData)
        {
            // verifiedBootHash, from attestation version 3.
            root.ReadOctetString();
        }
        root.ThrowIfNotEmpty();
        return true;
    }

    private static int ReadInt(AsnReader reader)
    {
        if (!reader.TryReadInt32(out int value))
        {
            throw new AsnContentException("an integer is out of range");
        }
        return value;
    }

    private static long ReadEnumerated(AsnReader reader)
    {
        ReadOnlyMemory<byte> bytes = reader.ReadEnumeratedBytes();
        if (bytes.Length > 4)
        {
            throw new AsnContentException("an enumerated value is out of range");
        }
        long value = (sbyte)bytes.Span[0];
        for (int i = 1; i < bytes.Length; i++)
        {
            value = (value << 8) | bytes.Span[i];
        }
        return value;
    }

    private static AndroidSecurityLevel? ReadLevel(AsnReader reader)
    {
        long level = ReadEnumerated(reader);
        return level is >= 0 and <= 2 ? (AndroidSecurityLevel)level : null;
    }
}
