using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// Builds the payloads device keys and host keys sign. A key never signs bytes another party chose: it signs a
/// payload built from fields it can show or check, beginning with a tag that names what the signature is for, so a
/// signature for one purpose can never be replayed as another.
/// </summary>
/// <remarks>
/// Format: UTF-8, the tag first, then one field per line, separated by <c>\n</c>, with no trailing newline (the
/// format bam.protocol's <c>CanonicalRequest</c> uses). Fields are used exactly as given, never re-formatted, and
/// may not contain control characters, which would make the line framing ambiguous, nor the line and paragraph
/// separators U+2028 and U+2029: they can't break the framing, which splits only on <c>\n</c>, but a screen that shows a
/// payload's fields before someone approves a signature could render one as a line break and make one field look like
/// two (bam.encryption#41).
/// <para>
/// Device keys sign one other kind of bytes: the DER <c>TBSCertificate</c> of an X.509 certificate, through
/// <see cref="DeviceKeySignatureGenerator"/> (bam.encryption#43). DER starts that with a SEQUENCE, byte <c>0x30</c>,
/// and every tag here starts with <c>BAM-</c> (byte <c>0x42</c>), so a payload can't be read as a certificate or a
/// certificate as a payload. A new tag must keep that true; <c>DeviceKeySignatureGeneratorShould</c> pins it.
/// </para>
/// </remarks>
public static class TaggedPayload
{
    /// <summary>Approving a device under a signed-in session (native apps).</summary>
    public const string DeviceKey = "BAM-DEVICE-KEY-1";

    /// <summary>Completing a pairing.</summary>
    public const string DevicePair = "BAM-DEVICE-PAIR-1";

    /// <summary>Renewing a device link.</summary>
    public const string DeviceRenew = "BAM-DEVICE-RENEW-1";

    /// <summary>A sealed-frame session's transcript (bam.protocol#118), which the host signs with its key. It names
    /// the audience, the actor key's fingerprint, the session id, both ephemeral public keys and the expiry.</summary>
    public const string SessionTranscript = "BAM-SESSION-TRANSCRIPT-1";

    /// <summary>An account key chain entry (threeheadz-tracker#45, bam.protocol#103): account id, seq, prev, op and
    /// its fields, then the signer, each as a <c>key:value</c> line.</summary>
    public const string AccountKey = "BAM-ACCOUNT-KEY-1";

    /// <summary>A signed profile projection (threeheadz-tracker#45): account id, domain, version, and the SHA-256 of the
    /// projection.</summary>
    public const string Profile = "BAM-PROFILE-1";

    /// <summary>The sealed-frame label (bam.protocol#118): the prefix of a frame's associated data and of its key
    /// derivation labels. Listed so no signed tag collides with it; it is never signed, so <see cref="Build"/>
    /// refuses it.</summary>
    public const string SealedFrame = "BAM-SEALED-FRAME-1";

    /// <summary>The per-request proof (bam.protocol's <c>CanonicalRequest</c>), listed so no device tag collides with
    /// it. Device keys build it through bam.protocol, not here.</summary>
    public const string RequestProof = "BAM-REQUEST-PROOF-1";

    /// <summary>Version 2 of the per-request proof (bam.protocol#112), which adds the audience. Listed for the same reason
    /// as <see cref="RequestProof"/>; bam.protocol builds it.</summary>
    public const string RequestProof2 = "BAM-REQUEST-PROOF-2";

    /// <summary>A content signature's payload (bam.protocol#122, <c>spec/content-signature.md</c>): account id, media
    /// type, length, SHA-256 and signing time. Listed so no device tag collides with it. A short-lived process key signs
    /// it, never a device key, and bam.protocol builds it, so <see cref="Build"/> refuses it.</summary>
    public const string Content = "BAM-CONTENT-1";

    /// <summary>A domain's receipt for content it received (bam.protocol#103, threeheadz-tracker#45). Listed so no device
    /// tag collides with it. A domain's own key signs it, never a device key, so <see cref="Build"/> refuses it.</summary>
    public const string Receipt = "BAM-RECEIPT-1";

    /// <summary>An AIP package's signature payload (threeheadz-tracker#60): the <c>.aip</c> file that carries a portable AI
    /// identity, its revisions and its memory. The identity's actor key signs it, and that key also signs tokens and request proofs, so the package gets its own
    /// tag. The package library builds it, so <see cref="Build"/> refuses it (bam.encryption#64).</summary>
    public const string AipPackage = "BAM-AIP-PACKAGE-1";

    /// <summary>An AIP identity revision (threeheadz-tracker#60): one link in an identity's signed revision chain, naming
    /// its parent, a reason and its evidence. Listed for the same reason as <see cref="AipPackage"/>; the package library
    /// builds it.</summary>
    public const string AipRevision = "BAM-AIP-REVISION-1";

    /// <summary>An AIP succession record (threeheadz-tracker#60): the old actor key's signature naming the new key set an
    /// identity continues under when it migrates to another host. Listed for the same reason as <see cref="AipPackage"/>;
    /// the package library builds it.</summary>
    public const string AipSuccession = "BAM-AIP-SUCCESSION-1";

    /// <summary>An access statement (bam.protocol#242, threeheadz-tracker#70): one entry in a hash-linked access directory log
    /// that creates or changes a group, its members or its grants. A key of a member of the target group's managing group
    /// signs it, and that key also signs request proofs, so the statement gets its own tag. bam.protocol's access library
    /// builds it, so <see cref="Build"/> refuses it.</summary>
    public const string Access = "BAM-ACCESS-1";

    /// <summary>A key binding entry (bam.protocol#338, threeheadz-tracker#102): one bind or unbind of an SSH or OpenPGP key
    /// in an account's binding log, each as a <c>key:value</c> line. A Hardware device key signs it, one prompt per entry,
    /// so <see cref="Build"/> accepts it like <see cref="AccountKey"/>.</summary>
    public const string KeyBind = "BAM-KEYBIND-1";

    /// <summary>A publisher's acceptance receipt for an unbind (bam.protocol#338): the account id, level, unbind hash,
    /// publisher, publisher key fingerprint and the publisher's chain head. The publisher's host key signs it, never a
    /// device key, and bam.protocol builds it, so <see cref="Build"/> refuses it.</summary>
    public const string KeyBindReceipt = "BAM-KEYBIND-RECEIPT-1";

    /// <summary>An added key's consent to join an account key chain (bam.protocol#374, bam.encryption#88): the level, the
    /// chain id, the listed device key, the listed request key, their protection and a nonce. The device key and the request
    /// key a <c>genesis</c>, <c>add-device</c> or <c>reset-devices</c> entry lists both sign it, so it gets its own tag and
    /// can't be read as an entry, a profile or a request proof. bam.protocol builds it (<c>AddedKeyConsent</c>), so
    /// <see cref="Build"/> refuses it.</summary>
    public const string AccountJoin = "BAM-ACCOUNT-JOIN-1";

    /// <summary>An in-person vouch (bam.protocol#380, bam.encryption#89): the level, the voucher's and the vouchee's chain
    /// ids, the value the two exchanged in person and the time. Both people sign it with a current device key of their own
    /// chain, so it gets its own tag. bam.protocol builds it (<c>VouchStatement</c>), so <see cref="Build"/> refuses
    /// it.</summary>
    public const string Vouch = "BAM-VOUCH-1";

    private static readonly IReadOnlyList<string> SignedTags = Array.AsReadOnly(new[] { DeviceKey, DevicePair, DeviceRenew, SessionTranscript, AccountKey, Profile, KeyBind });

    private static readonly IReadOnlyList<string> Reserved = Array.AsReadOnly(new[] { SealedFrame, RequestProof, RequestProof2, Content, Receipt, AipPackage, AipRevision, AipSuccession, Access, KeyBindReceipt, AccountJoin, Vouch });

    /// <summary>
    /// The tags <see cref="Build"/> accepts.
    /// </summary>
    public static IReadOnlyList<string> Tags => SignedTags;

    /// <summary>
    /// The tags other code builds, never <see cref="Build"/>: listed here so every <c>BAM-</c> tag lives in one place
    /// and none collides with another or with DER. <see cref="Build"/> refuses each one. Most are signed, some by keys
    /// other than device keys and some (the request proofs) by device keys through bam.protocol; the sealed-frame label
    /// is never signed, only used as a prefix.
    /// </summary>
    public static IReadOnlyList<string> ReservedTags => Reserved;

    /// <summary>
    /// Builds a payload.
    /// </summary>
    /// <param name="tag">One of <see cref="Tags"/>.</param>
    /// <param name="fields">The fields, in the order the payload's definition lists them.</param>
    /// <returns>The payload's bytes, or <see cref="DeviceKeyErrorCategory.InvalidRequest"/> for an unknown tag, a null
    /// field, a field with a control character or a line or paragraph separator (U+2028, U+2029), or a field that is
    /// not valid UTF-16 (a lone surrogate).</returns>
    public static DeviceKeyResult<byte[]> Build(string tag, params string[] fields)
    {
        if (tag == null || !SignedTags.Contains(tag, StringComparer.Ordinal))
        {
            return DeviceKeyResult<byte[]>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"Unknown payload tag '{tag}'.");
        }
        if (fields == null || fields.Length == 0)
        {
            return DeviceKeyResult<byte[]>.Failure(DeviceKeyErrorCategory.InvalidRequest, "A payload needs at least one field.");
        }
        for (int index = 0; index < fields.Length; index++)
        {
            string field = fields[index];
            if (field == null)
            {
                return DeviceKeyResult<byte[]>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"Field {index + 1} is null.");
            }
            if (field.Any(char.IsControl))
            {
                return DeviceKeyResult<byte[]>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"Field {index + 1} contains a control character.");
            }
            if (field.Any(IsLineOrParagraphSeparator))
            {
                return DeviceKeyResult<byte[]>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"Field {index + 1} contains a line or paragraph separator.");
            }
            if (HasLoneSurrogate(field))
            {
                return DeviceKeyResult<byte[]>.Failure(DeviceKeyErrorCategory.InvalidRequest, $"Field {index + 1} is not valid text (a lone surrogate).");
            }
        }
        string text = tag + "\n" + string.Join("\n", fields);
        return DeviceKeyResult<byte[]>.Success(new UTF8Encoding(false, true).GetBytes(text));
    }

    /// <summary>
    /// The WebAuthn challenge for a payload: base64url of its SHA-256, so a passkey assertion commits to the same
    /// fields the device key signed. A client compares the challenge it was given with this before prompting.
    /// </summary>
    /// <param name="payload">The payload's bytes.</param>
    /// <returns>The challenge.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="payload"/> is null.</exception>
    public static string ChallengeFor(byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        return SHA256.HashData(payload).ToBase64UrlEncoded();
    }

    // U+2028 and U+2029 are the only characters in the Unicode categories Zl and Zp. They aren't control characters,
    // so char.IsControl lets them through.
    private static bool IsLineOrParagraphSeparator(char character)
    {
        UnicodeCategory category = CharUnicodeInfo.GetUnicodeCategory(character);
        return category == UnicodeCategory.LineSeparator || category == UnicodeCategory.ParagraphSeparator;
    }

    private static bool HasLoneSurrogate(string field)
    {
        for (int i = 0; i < field.Length; i++)
        {
            if (char.IsHighSurrogate(field[i]) && i + 1 < field.Length && char.IsLowSurrogate(field[i + 1]))
            {
                i++;
            }
            else if (char.IsSurrogate(field[i]))
            {
                return true;
            }
        }
        return false;
    }
}
