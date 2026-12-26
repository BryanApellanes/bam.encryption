namespace Bam.Encryption.DeviceKeys;

/// <summary>Where Android says a key, or its attestation, lives (KeyDescription's SecurityLevel).</summary>
public enum AndroidSecurityLevel
{
    /// <summary>In software, in the Android OS.</summary>
    Software = 0,

    /// <summary>In the Trusted Execution Environment.</summary>
    TrustedEnvironment = 1,

    /// <summary>In a separate secure element (StrongBox).</summary>
    StrongBox = 2,
}

/// <summary>What verified boot found when the device started (RootOfTrust's VerifiedBootState).</summary>
public enum AndroidVerifiedBootState
{
    /// <summary>The whole boot chain verified to the manufacturer's key.</summary>
    Verified = 0,

    /// <summary>The boot chain verified to a key the user installed.</summary>
    SelfSigned = 1,

    /// <summary>The device boots anything: an unlocked bootloader.</summary>
    Unverified = 2,

    /// <summary>Verification failed.</summary>
    Failed = 3,
}

/// <summary>Why an attestation was refused.</summary>
public enum AndroidKeyAttestationRefusal
{
    /// <summary>The request was incomplete: no attestation, no expected key or no challenge.</summary>
    InvalidRequest = 1,

    /// <summary>The attestation isn't the <see cref="DeviceKeyAttestation.AndroidKey"/> format.</summary>
    WrongFormat = 2,

    /// <summary>A certificate or the KeyDescription isn't strict DER, or has a field this verifier refuses.</summary>
    Malformed = 3,

    /// <summary>A certificate doesn't chain to the next: the names differ, the signature fails, or an issuer isn't a CA.</summary>
    BrokenChain = 4,

    /// <summary>A certificate isn't valid at the check time.</summary>
    NotValidAtTime = 5,

    /// <summary>The chain doesn't end at one of Google's pinned roots.</summary>
    UntrustedRoot = 6,

    /// <summary>A certificate is signed with an algorithm this verifier, or this platform, can't check.</summary>
    UnsupportedAlgorithm = 7,

    /// <summary>A certificate's serial is revoked or suspended in the status list.</summary>
    Revoked = 8,

    /// <summary>The attested key isn't the key the device presented.</summary>
    KeyMismatch = 9,

    /// <summary>The attestation extension is missing from the first certificate, or appears in another.</summary>
    ExtensionMisplaced = 10,

    /// <summary>The key, or its attestation, is only in software.</summary>
    SoftwareSecurityLevel = 11,

    /// <summary>The attestation challenge isn't the expected one.</summary>
    ChallengeMismatch = 12,

    /// <summary>Hardware doesn't enforce what the key needs: signing, generation in the device, or the key's algorithm.</summary>
    NotHardwareEnforced = 13,

    /// <summary>Hardware doesn't require the user to authenticate before the key is used.</summary>
    UserAuthenticationMissing = 14,

    /// <summary>The device's boot state, lock state or patch level fails the policy.</summary>
    RootOfTrustRejected = 15,

    /// <summary>No status list was given, and the policy requires revocation to be checked.</summary>
    RevocationNotChecked = 16,
}

/// <summary>
/// What an <see cref="AndroidKeyAttestationVerifier"/> requires of the device beyond the chain and the key. The default
/// is strict: a verified boot, a locked bootloader, and a key that needs the user to authenticate.
/// </summary>
public sealed class AndroidKeyAttestationPolicy
{
    /// <summary>The boot states accepted. Default: <see cref="AndroidVerifiedBootState.Verified"/> only.</summary>
    public IReadOnlySet<AndroidVerifiedBootState> AllowedBootStates { get; init; } = new HashSet<AndroidVerifiedBootState> { AndroidVerifiedBootState.Verified };

    /// <summary>Whether the bootloader must be locked. Default: true.</summary>
    public bool RequireDeviceLocked { get; init; } = true;

    /// <summary>The oldest OS patch level accepted, as YYYYMM (202601 is January 2026), or null for any.</summary>
    public int? MinimumOsPatchLevel { get; init; }

    /// <summary>Whether hardware must require user authentication before the key is used: <c>noAuthRequired</c>
    /// absent and <c>userAuthType</c> present in the hardware-enforced list. Default: true.</summary>
    public bool RequireUserAuthentication { get; init; } = true;

    /// <summary>Whether an <see cref="AndroidKeyAttestationRequest.StatusList"/> is required. Default: true, so a
    /// chain under a leaked, revoked attestation key never passes because the host forgot the list.</summary>
    public bool RequireRevocationCheck { get; init; } = true;

    /// <summary>The strict default.</summary>
    public static AndroidKeyAttestationPolicy Default => new AndroidKeyAttestationPolicy();

    /// <summary>For development devices: any boot state, an unlocked bootloader, and no status list required. User
    /// authentication is still required unless set otherwise. Never use it on a production level.</summary>
    public static AndroidKeyAttestationPolicy Development => new AndroidKeyAttestationPolicy
    {
        AllowedBootStates = new HashSet<AndroidVerifiedBootState>(Enum.GetValues<AndroidVerifiedBootState>()),
        RequireDeviceLocked = false,
        RequireRevocationCheck = false,
    };
}

/// <summary>What to verify.</summary>
public sealed class AndroidKeyAttestationRequest
{
    /// <summary>The attestation, as the device's key store returned it.</summary>
    public DeviceKeyAttestation? Attestation { get; init; }

    /// <summary>The public key the device presented, DER SubjectPublicKeyInfo. The attested key must be this key.</summary>
    public byte[] ExpectedSpki { get; init; } = Array.Empty<byte>();

    /// <summary>The challenge the key was created with. It must not be empty; use at least 16 random bytes, fresh for
    /// each attestation, so an old attestation can't be replayed.</summary>
    public byte[] Challenge { get; init; } = Array.Empty<byte>();

    /// <summary>Google's attestation status list, fetched by the host, or null when there is none. The verifier can't
    /// tell a stale list from a fresh one: refresh it at least daily. Without one, the default policy refuses
    /// (<see cref="AndroidKeyAttestationRefusal.RevocationNotChecked"/>); a policy that doesn't require it verifies
    /// and says revocation wasn't checked.</summary>
    public AndroidAttestationStatusList? StatusList { get; init; }

    /// <summary>The device policy. Default: <see cref="AndroidKeyAttestationPolicy.Default"/>.</summary>
    public AndroidKeyAttestationPolicy Policy { get; init; } = AndroidKeyAttestationPolicy.Default;
}

/// <summary>What an attestation proved, or why it was refused.</summary>
public sealed class AndroidKeyAttestationResult
{
    /// <summary>True when nothing was refused.</summary>
    public bool Verified => Refusal == null;

    /// <summary>Why it was refused, or null when it verified.</summary>
    public AndroidKeyAttestationRefusal? Refusal { get; init; }

    /// <summary>A sentence saying what was found, for logs and for the person approving.</summary>
    public string Message { get; init; } = string.Empty;

    /// <summary>The protection proven: <see cref="DeviceKeyProtection.StrongBox"/> when both the key and the
    /// attestation are in StrongBox, otherwise <see cref="DeviceKeyProtection.Hardware"/>; null unless verified.</summary>
    public DeviceKeyProtection? Protection { get; init; }

    /// <summary>Where the attestation was made, once the KeyDescription was read.</summary>
    public AndroidSecurityLevel? AttestationSecurityLevel { get; init; }

    /// <summary>Where the key lives, once the KeyDescription was read.</summary>
    public AndroidSecurityLevel? KeyMintSecurityLevel { get; init; }

    /// <summary>True when the chain's serials were checked against a status list.</summary>
    public bool RevocationChecked { get; init; }

    /// <summary>The device's boot state, when the attestation carried one.</summary>
    public AndroidVerifiedBootState? BootState { get; init; }

    /// <summary>Whether the bootloader was locked, when the attestation said.</summary>
    public bool? DeviceLocked { get; init; }

    /// <summary>The OS patch level, YYYYMM, when the attestation said.</summary>
    public int? OsPatchLevel { get; init; }
}
