# bam.encryption

Asymmetric and symmetric cryptography for the Bam framework, built on BouncyCastle: key pairs
(`RsaPublicPrivateKeyPair`, `EccPublicPrivateKeyPair`), public/private key wrappers with PEM
conversion (`RsaPublicKey`, `EccPublicKey`, `Pem`), signatures over text
(`ISignatureProvider`), certificates (`CertificateIssuer`), and encryption transformers.

## COSE keys and CBOR (`Bam.Encryption.Cose`)

WebAuthn authenticators hand a relying party its credential public key as a COSE_Key inside a
CBOR attestation object. This namespace decodes that subset without a third-party CBOR library:

- `CborReader.Read(bytes)` decodes one definite-length CBOR item (RFC 8949) into a `CborValue`
  tree (`CborInteger`, `CborBytes`, `CborText`, `CborArray`, `CborMap`, `CborSimple`). It is
  strict: indefinite lengths, duplicate map keys, non-integer/text keys, integers outside
  `long`, invalid UTF-8, truncated input, trailing bytes and nesting deeper than
  `CborReader.MaxDepth` raise `CborFormatException`. Tags are skipped transparently.
  `Read(bytes, out int consumed)` decodes a prefix and reports its length.
  The reader is not a canonical-CBOR validator: non-shortest integer encodings and tagged
  map keys are accepted, which is harmless for a relying party because WebAuthn signatures
  cover the raw bytes, never the decoded tree.
- `CborWriter.Encode(value)` is the inverse, emitting definite-length CBOR with shortest-form
  integer arguments. Floating-point `CborSimple` values are always written as 64-bit doubles,
  so a half or single read in re-encodes wider: float round trips are by value, not by bytes.
- `CoseKey.Parse(bytes)` / `CoseKey.From(map)` parse a COSE_Key for `CoseAlgorithm.ES256`,
  `ES384`, `ES512` (EC2 on P-256/P-384/P-521; coordinates must be exactly the field size) or
  `RS256` (RSA; the modulus must be an odd integer of at least 2048 bits with its top bit set
  and no leading zero byte, the exponent an odd integer from 3 up to 8 bytes).
  `ToPublicKey()` returns the framework `EccPublicKey` (point validated on the curve) or
  `RsaPublicKey`; `FromEcc` / `FromRsa` / `ToCbor` go the other way.
- `CoseAlgorithms` maps each algorithm to its BouncyCastle signer name, curve and key type.

## Detached signatures over binary payloads

`ISignatureProvider.VerifySignature` verifies signatures over UTF-8 text. For payloads that are
not text, such as WebAuthn's `authenticatorData || SHA-256(clientDataJSON)`, use
`IDetachedSignatureVerifier`:

```csharp
IDetachedSignatureVerifier verifier = new DetachedSignatureVerifier();
ISignatureVerification result = verifier.Verify(payload, signatureBytes, publicKey,
    CoseAlgorithms.SignerName(CoseAlgorithm.ES256));   // "SHA-256withECDSA"
```

`Verify` never throws for a bad signature, payload or signer name: `Success` is false and
`Message` says why. ECDSA signatures are expected in ASN.1 DER form, as WebAuthn delivers them.

## Verifying an Android key attestation

`AndroidKeyAttestationVerifier` checks the `DeviceKeyAttestation` an Android key store returns (format
`android-key`) before you trust a device's claim that its key is in secure hardware (bam.encryption#82):

```csharp
AndroidKeyAttestationVerifier verifier = new AndroidKeyAttestationVerifier(TimeProvider.System);
AndroidKeyAttestationResult result = verifier.Verify(new AndroidKeyAttestationRequest
{
    Attestation = info.Attestation,          // from the joining device's DeviceKeyInfo
    ExpectedSpki = info.PublicKeySpki,       // the key it presented
    Challenge = nonce,                       // what the key was created with
    StatusList = statusList,                 // Google's revocation list, fetched by the host at least daily; required by default
});
if (result.Verified) { /* result.Protection is Hardware, or StrongBox when StrongBox made the attestation */ }
```

What it checks:
- **The chain:** it must end at one of Google's roots, pinned by key in `AndroidAttestationRoots` (RSA, ECDSA and ML-DSA-87, from https://android.googleapis.com/attestation/root, fetched 2026-12-26). The platform trust store is never used. Each certificate must be valid at the `TimeProvider`'s time.
- **Revocation:** a serial in Google's status list (`AndroidAttestationStatusList.TryParse` reads the published JSON) is refused. The verifier can't tell a stale list from a fresh one, so the host refreshes it at least daily. With no list, the default policy refuses (`RevocationNotChecked`); a policy with `RequireRevocationCheck = false` verifies with `RevocationChecked` false.
- **The key and challenge:** the attested key must be the presented key, and the challenge must match exactly (compared in constant time).
- **The KeyDescription:** strict DER, with only the hardware-enforced list read. Both security levels must be TEE or StrongBox. Hardware must enforce SIGN, a key generated inside it, the key's algorithm and, by default, user authentication.
- **`AndroidKeyAttestationPolicy`:** sets the device's root of trust. `Default` requires a verified boot and a locked bootloader. `Development` accepts unlocked devices and needs no status list; never use it on a production level.

`Verify` never throws on bad input: `Refusal` names the reason and `Message` says what was found.

## Comparing keys

Two PEM strings can encode the same key differently (a named curve OID versus explicit curve
parameters, for example). Compare the parsed key material, not the PEM text.

## Keeping named keys in a directory

`FileNamedKeyStorage` is an `INamedKeyStorage` that keeps each key as a file, `<name>.pem`, under
one directory, so a host's keys survive a restart.

```csharp
INamedKeyStorage keys = new FileNamedKeyStorage("/var/lib/myhost/keys");
keys.SaveNamedKey("server-signing", pemBytes);
byte[]? pem = keys.GetNamedKey("server-signing");   // null when the name was never saved
```

The files are not encrypted. On Unix the directory is created mode 0700 and each file 0600. On
Windows the directory inherits its parent's ACL, so put it under a user profile or a secret
volume. An existing directory is trusted as found: its mode is tightened, but a key file already
in it is read as the host's key. Use a directory no other user could write to before the host
first ran.

Both path separators, `: * ? " < > |` and control characters become `_` in the file name, on
every platform, so a name cannot reach outside the directory and gives the same file wherever the
directory is read. Two names that differ only in those characters share a file, so use names the
host controls.

A save writes a new temporary file and moves it over the key file. A reader never sees a partly
written key, and saves of one name from several threads or processes do not corrupt it; the last
one wins.

On Windows a key file cannot be replaced while anything has it open. A save waits for a gap, for
under a second, and then throws `UnauthorizedAccessException`, leaving the old key in place. A
host that reads one key from several threads without pause can make a save of that key fail, so
read a key once and keep it. Unix has no such limit.
