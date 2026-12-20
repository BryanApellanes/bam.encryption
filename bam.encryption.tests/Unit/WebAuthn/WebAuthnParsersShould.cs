using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Bam.Encryption.Cose;
using Bam.Encryption.WebAuthn;
using Bam.Test;

namespace Bam.Encryption.Tests.Unit.WebAuthn;

/// <summary>
/// The WebAuthn parsers moved here from bam.useraccounts (bam.encryption#67) so bam.protocol can verify passkey-signed
/// account chain entries (bam.protocol#234): authenticator data, client data, and the printable text their errors use.
/// </summary>
[UnitTestMenu("WebAuthnParsersShould", Selector = "wauthn")]
public class WebAuthnParsersShould : UnitTestMenuContainer
{
    [UnitTest]
    public void ParseAuthenticatorDataAndItsAttestedCredential()
    {
        When.A<WebAuthnParsersShould>("parses assertion and registration authenticator data, and refuses short or broken data",
            () => this,
            _ =>
            {
                byte[] rpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes("whoiam.is"));
                AuthenticatorData assertion = AuthenticatorData.Parse(Header(rpIdHash, AuthenticatorFlags.UserPresent | AuthenticatorFlags.UserVerified, 7));

                using EccPublicPrivateKeyPair keyPair = new EccPublicPrivateKeyPair();
                CoseKey cose = CoseKey.FromEcc(keyPair.GetEccPublicKey(), CoseAlgorithm.ES256);
                byte[] credentialId = new byte[] { 9, 8, 7, 6 };
                byte[] aaguid = new byte[16];
                aaguid[0] = 0xAA;
                byte[] keyBytes = CborWriter.Encode(cose.ToCbor());
                byte[] registration = Header(rpIdHash, AuthenticatorFlags.UserPresent | AuthenticatorFlags.AttestedCredentialIncluded, 0)
                    .Concat(aaguid).Concat(Length(credentialId.Length)).Concat(credentialId).Concat(keyBytes).ToArray();
                AuthenticatorData registered = AuthenticatorData.Parse(registration);

                bool shortRefused = !AuthenticatorData.TryParse(new byte[36], out AuthenticatorData? _, out string? shortError) && shortError is not null;
                byte[] zeroLength = Header(rpIdHash, AuthenticatorFlags.AttestedCredentialIncluded, 0).Concat(aaguid).Concat(Length(0)).ToArray();
                bool zeroLengthRefused = !AuthenticatorData.TryParse(zeroLength, out AuthenticatorData? _, out string? _);
                bool parseThrows = Throws(() => AuthenticatorData.Parse(new byte[3]));
                return new AuthenticatorOutcome(assertion, rpIdHash, registered, cose.X!, credentialId, aaguid, shortRefused, zeroLengthRefused, parseThrows);
            })
            .TheTest
            .ShouldPass<AuthenticatorOutcome>((because, outcome) =>
            {
                because.ItsTrue("the RP id hash, flags and sign count are read", outcome.Assertion.RpIdHash.SequenceEqual(outcome.RpIdHash)
                    && outcome.Assertion.UserPresent && outcome.Assertion.UserVerified && outcome.Assertion.SignCount == 7 && outcome.Assertion.AttestedCredential is null);
                because.ItsTrue("an attested credential's aaguid, id and COSE key are read", outcome.Registered.AttestedCredential is not null
                    && outcome.Registered.AttestedCredential.Aaguid.SequenceEqual(outcome.Aaguid)
                    && outcome.Registered.AttestedCredential.CredentialId.SequenceEqual(outcome.CredentialId)
                    && outcome.Registered.AttestedCredential.Key.X!.SequenceEqual(outcome.KeyX));
                because.ItsTrue("data shorter than the 37-byte header is refused with a reason", outcome.ShortRefused);
                because.ItsTrue("a zero-length credential id is refused", outcome.ZeroLengthRefused);
                because.ItsTrue("Parse throws WebAuthnFormatException", outcome.ParseThrows);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ParseClientDataAndRefuseMalformedJson()
    {
        When.A<WebAuthnParsersShould>("parses client data and refuses each malformed shape",
            () => this,
            _ =>
            {
                byte[] raw = Encoding.UTF8.GetBytes("{\"type\":\"webauthn.get\",\"challenge\":\"AAEC\",\"origin\":\"https://whoiam.is\",\"crossOrigin\":false}");
                ClientData parsed = ClientData.Parse(raw);
                return new ClientDataOutcome(parsed, SHA256.HashData(raw),
                    Refused("{\"type\":\"webauthn.get\",\"challenge\":\"AAEC\"}"),
                    Refused("{\"type\":\"webauthn.get\",\"challenge\":\"AAEC\",\"origin\":\"https://whoiam.is\",\"crossOrigin\":\"yes\"}"),
                    Refused("{\"type\":1,\"challenge\":\"AAEC\",\"origin\":\"https://whoiam.is\"}"),
                    Refused("not json"),
                    !ClientData.TryParse(Array.Empty<byte>(), out ClientData? _, out string? _),
                    Throws(() => ClientData.Parse(Encoding.UTF8.GetBytes("[]"))));
            })
            .TheTest
            .ShouldPass<ClientDataOutcome>((because, outcome) =>
            {
                because.ItsTrue("type, challenge, origin and crossOrigin are read", outcome.Parsed.Type == ClientData.TypeGet && outcome.Parsed.Challenge == "AAEC"
                    && outcome.Parsed.Origin == "https://whoiam.is" && !outcome.Parsed.CrossOrigin);
                because.ItsTrue("the hash is the SHA-256 of the exact bytes", outcome.Parsed.Hash().SequenceEqual(outcome.ExpectedHash));
                because.ItsTrue("a missing origin is refused", outcome.MissingOrigin);
                because.ItsTrue("a crossOrigin that isn't a boolean is refused", outcome.CrossOriginNotBoolean);
                because.ItsTrue("a type that isn't a string is refused", outcome.TypeNotString);
                because.ItsTrue("text that isn't JSON is refused", outcome.NotJson);
                because.ItsTrue("empty bytes are refused", outcome.Empty);
                because.ItsTrue("Parse throws WebAuthnFormatException", outcome.ParseThrows);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAuthenticatorDataThatIsNotExactlyOneWellFormedValue()
    {
        When.A<WebAuthnParsersShould>("refuses trailing bytes, broken extensions and broken attested credentials, and accepts a well-formed extension map",
            () => this,
            _ =>
            {
                byte[] rpIdHash = SHA256.HashData(Encoding.UTF8.GetBytes("whoiam.is"));
                byte[] aaguid = new byte[16];
                byte[] credentialId = new byte[] { 1, 2, 3, 4 };
                using EccPublicPrivateKeyPair keyPair = new EccPublicPrivateKeyPair();
                byte[] keyBytes = CborWriter.Encode(CoseKey.FromEcc(keyPair.GetEccPublicKey(), CoseAlgorithm.ES256).ToCbor());
                byte[] emptyMap = CborWriter.Encode(new CborMap(new List<KeyValuePair<CborValue, CborValue>>()));
                byte[] userPresent = Header(rpIdHash, AuthenticatorFlags.UserPresent, 1);
                byte[] withExtensions = Header(rpIdHash, AuthenticatorFlags.UserPresent | AuthenticatorFlags.ExtensionsIncluded, 1);
                byte[] attestedPrefix = Header(rpIdHash, AuthenticatorFlags.UserPresent | AuthenticatorFlags.AttestedCredentialIncluded, 0)
                    .Concat(aaguid).Concat(Length(credentialId.Length)).Concat(credentialId).ToArray();
                byte[] unsupportedKey = CborWriter.Encode(new CborMap(new List<KeyValuePair<CborValue, CborValue>>
                {
                    new KeyValuePair<CborValue, CborValue>(new CborInteger(1), new CborInteger(99)),
                }));

                bool extensionsAccepted = AuthenticatorData.TryParse(withExtensions.Concat(emptyMap).ToArray(), out AuthenticatorData? parsed, out string? _)
                    && parsed!.Flags.HasFlag(AuthenticatorFlags.ExtensionsIncluded);
                return new StrictnessOutcome(
                    extensionsAccepted,
                    RefusedData(userPresent.Concat(new byte[] { 0 }).ToArray()),
                    RefusedData(withExtensions.Concat(emptyMap).Concat(new byte[] { 0 }).ToArray()),
                    RefusedData(withExtensions),
                    RefusedData(withExtensions.Concat(new byte[] { 0xFF }).ToArray()),
                    RefusedData(Header(rpIdHash, AuthenticatorFlags.AttestedCredentialIncluded, 0).Concat(aaguid).ToArray()),
                    RefusedData(Header(rpIdHash, AuthenticatorFlags.AttestedCredentialIncluded, 0).Concat(aaguid).Concat(Length(8)).Concat(credentialId).ToArray()),
                    RefusedData(attestedPrefix.Concat(keyBytes[..^1]).ToArray()),
                    RefusedData(attestedPrefix.Concat(CborWriter.Encode(new CborInteger(5))).ToArray()),
                    RefusedData(attestedPrefix.Concat(unsupportedKey).ToArray()),
                    RefusedData(attestedPrefix.Concat(keyBytes).Concat(new byte[] { 0 }).ToArray()));
            })
            .TheTest
            .ShouldPass<StrictnessOutcome>((because, outcome) =>
            {
                because.ItsTrue("an ED flag followed by one CBOR map is accepted", outcome.ExtensionsAccepted);
                because.ItsTrue("a trailing byte after the header is refused", outcome.TrailingAfterHeader);
                because.ItsTrue("a trailing byte after the extensions is refused", outcome.TrailingAfterExtensions);
                because.ItsTrue("an ED flag with no extension bytes is refused", outcome.ExtensionsMissing);
                because.ItsTrue("an ED flag followed by bytes that aren't CBOR is refused", outcome.ExtensionsInvalid);
                because.ItsTrue("an AT flag with no room for the credential id length is refused", outcome.AttestedTooShortForLength);
                because.ItsTrue("a credential id length past the end of the data is refused", outcome.CredentialIdPastEnd);
                because.ItsTrue("a truncated COSE key is refused", outcome.KeyTruncated);
                because.ItsTrue("a credential key that isn't a CBOR map is refused", outcome.KeyNotMap);
                because.ItsTrue("a credential key that isn't a supported COSE key is refused", outcome.KeyUnsupported);
                because.ItsTrue("a trailing byte after the credential key is refused", outcome.TrailingAfterKey);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ReduceTextToOnePrintableLine()
    {
        When.A<WebAuthnParsersShould>("makes hostile and ordinary strings printable",
            () => this,
            _ => new PrintableOutcome(
                WebAuthnText.Printable(null),
                WebAuthnText.Printable(string.Empty),
                WebAuthnText.Printable("https://lumberjack.live"),
                WebAuthnText.Printable("android:apk-key-hash:-sYXRdwJA3hvue3mKpYrOZ9zSPC7b4mbgzJmdZEDO5w"),
                WebAuthnText.Printable("a\rb\nc\td\0e" + U(0x001B) + "f"),
                WebAuthnText.Printable("a" + U(0x2028) + "b" + U(0x2029) + "c" + U(0x0085) + "d"),
                WebAuthnText.Printable("a" + U(0x202E) + "b" + U(0x200B) + "c" + U(0xFEFF) + "d"),
                WebAuthnText.Printable("a" + U(0xD800) + "b" + U(0xDC00) + "c"),
                WebAuthnText.Printable("jos" + U(0x00E9) + " " + U(0x65E5) + U(0x672C) + " " + U(0x1F511)),
                WebAuthnText.Printable("a" + U(0xE000) + "b"),
                WebAuthnText.Printable(new string('x', 500)),
                WebAuthnText.Printable("abcdef", 3),
                WebAuthnText.Printable("abcdef", 0),
                WebAuthnText.Printable("ab" + U(0x1F511), 3),
                WebAuthnText.Printable("abcdef", 6),
                NotIdempotent(),
                WebAuthnText.Printable(new string('x', 400) + "...(+7 more)", 400),
                WebAuthnText.Printable(new string('x', 400) + " and ...(+7 more) then more text", 400),
                WebAuthnText.Printable(new string('x', 400) + "...(+ more)", 400),
                WebAuthnText.Printable(new string('x', 500) + "...(+7 more)", 400)))
            .TheTest
            .ShouldPass<PrintableOutcome>((because, outcome) =>
            {
                because.ItsTrue("null reads as (none)", outcome.Null == "(none)");
                because.ItsTrue("empty stays empty", outcome.Empty.Length == 0);
                because.ItsTrue("a browser origin is unchanged", outcome.BrowserOrigin == "https://lumberjack.live");
                because.ItsTrue("an app origin is unchanged", outcome.AppOrigin == "android:apk-key-hash:-sYXRdwJA3hvue3mKpYrOZ9zSPC7b4mbgzJmdZEDO5w");
                because.ItsTrue("CR, LF, tab, NUL and escape are replaced", outcome.Controls == "a?b?c?d?e?f");
                because.ItsTrue("line separator, paragraph separator and NEL are replaced", outcome.Separators == "a?b?c?d");
                because.ItsTrue("bidirectional override, zero-width space and BOM are replaced", outcome.Formats == "a?b?c?d");
                because.ItsTrue("lone surrogates are replaced", outcome.LoneSurrogates == "a?b?c");
                because.ItsTrue("accented letters, other scripts and a valid surrogate pair are kept", outcome.International == "jos" + U(0x00E9) + " " + U(0x65E5) + U(0x672C) + " " + U(0x1F511));
                because.ItsTrue("a private-use character is replaced", outcome.PrivateUse == "a?b");
                because.ItsTrue("long text is cut at the default length with a note", outcome.Long == new string('x', 120) + "...(+380 more)");
                because.ItsTrue("a smaller cap is honoured", outcome.Short == "abc...(+3 more)");
                because.ItsTrue("a cap below one keeps one character", outcome.ZeroCap == "a...(+5 more)");
                because.ItsTrue("a surrogate pair split by the cap does not leave half a character", outcome.SplitPair == "ab?...(+1 more)");
                because.ItsTrue("text exactly at the cap gets no note", outcome.ExactlyAtCap == "abcdef");
                because.ItsTrue("a second pass with the same cap changes nothing: " + outcome.NotIdempotent, outcome.NotIdempotent.Length == 0);
                because.ItsTrue("text that already ends in a note within the allowance is kept whole", outcome.AlreadyCut == new string('x', 400) + "...(+7 more)");
                because.ItsTrue("a note in the middle does not exempt the text from the cap", outcome.NoteInMiddle == new string('x', 400) + "...(+32 more)");
                because.ItsTrue("a note without digits is not a note", outcome.NoteWithoutDigits == new string('x', 400) + "...(+11 more)");
                because.ItsTrue("a note cannot carry more than the allowance past the cap", outcome.NoteTooFar == new string('x', 400) + "...(+112 more)");
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void KeepExceptionMessagesToOneBoundedLine()
    {
        When.A<WebAuthnParsersShould>("bounds a hostile exception message and keeps the inner exception",
            () => this,
            _ =>
            {
                FormatException inner = new FormatException("inner\nfull text");
                return new MessageOutcome(
                    new WebAuthnFormatException("line one\nFORGED-ENTRY " + new string('x', 600)).Message,
                    new WebAuthnFormatException("line one\nFORGED-ENTRY", inner));
            })
            .TheTest
            .ShouldPass<MessageOutcome>((because, outcome) =>
            {
                because.ItsTrue($"the message is one line ({outcome.Message.Length})", !outcome.Message.Contains('\n'));
                because.ItsTrue("the message is cut at MaxMessageLength with a note", outcome.Message.Length <= WebAuthnFormatException.MaxMessageLength + 21
                    && outcome.Message.EndsWith(" more)", StringComparison.Ordinal));
                because.ItsTrue("the two-argument constructor sanitizes too and keeps the inner exception's own text",
                    outcome.WithInner.Message == "line one?FORGED-ENTRY" && outcome.WithInner.InnerException!.Message == "inner\nfull text");
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static byte[] Header(byte[] rpIdHash, AuthenticatorFlags flags, uint signCount)
    {
        byte[] header = new byte[37];
        rpIdHash.CopyTo(header, 0);
        header[32] = (byte)flags;
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(33, 4), signCount);
        return header;
    }

    private static byte[] Length(int length)
    {
        byte[] bytes = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, (ushort)length);
        return bytes;
    }

    private static bool RefusedData(byte[] bytes) => !AuthenticatorData.TryParse(bytes, out AuthenticatorData? _, out string? error) && error is not null;

    private static string U(int codePoint)
    {
        // Built from numbers so the source file stays ASCII and no editor can turn an escape into the character.
        return codePoint >= 0xD800 && codePoint <= 0xDFFF ? ((char)codePoint).ToString() : char.ConvertFromUtf32(codePoint);
    }

    private static string NotIdempotent()
    {
        // Every length around the caps in use, with a control character mixed in, at four caps.
        List<string> different = new List<string>();
        foreach (int cap in new int[] { 1, 40, 120, 400 })
        {
            foreach (int length in new int[] { 0, 1, cap - 1, cap, cap + 1, cap + 20, cap + 21, cap + 22, cap + 1000, 70000 })
            {
                if (length < 0)
                {
                    continue;
                }
                string text = length == 0 ? string.Empty : "\n" + new string('y', length - 1);
                string once = WebAuthnText.Printable(text, cap);
                string twice = WebAuthnText.Printable(once, cap);
                string thrice = WebAuthnText.Printable("prefix: " + once, cap + 8);
                if (once != twice || thrice != "prefix: " + once)
                {
                    different.Add(cap + "/" + length);
                }
            }
        }
        return string.Join(" ", different);
    }

    private static bool Refused(string json) => !ClientData.TryParse(Encoding.UTF8.GetBytes(json), out ClientData? _, out string? error) && error is not null;

    private static bool Throws(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (WebAuthnFormatException)
        {
            return true;
        }
    }

    private sealed record AuthenticatorOutcome(AuthenticatorData Assertion, byte[] RpIdHash, AuthenticatorData Registered, byte[] KeyX, byte[] CredentialId, byte[] Aaguid,
        bool ShortRefused, bool ZeroLengthRefused, bool ParseThrows);

    private sealed record ClientDataOutcome(ClientData Parsed, byte[] ExpectedHash, bool MissingOrigin, bool CrossOriginNotBoolean, bool TypeNotString, bool NotJson,
        bool Empty, bool ParseThrows);

    private sealed record StrictnessOutcome(bool ExtensionsAccepted, bool TrailingAfterHeader, bool TrailingAfterExtensions, bool ExtensionsMissing, bool ExtensionsInvalid,
        bool AttestedTooShortForLength, bool CredentialIdPastEnd, bool KeyTruncated, bool KeyNotMap, bool KeyUnsupported, bool TrailingAfterKey);

    private sealed record PrintableOutcome(string Null, string Empty, string BrowserOrigin, string AppOrigin, string Controls, string Separators, string Formats,
        string LoneSurrogates, string International, string PrivateUse, string Long, string Short, string ZeroCap, string SplitPair, string ExactlyAtCap,
        string NotIdempotent, string AlreadyCut, string NoteInMiddle, string NoteWithoutDigits, string NoteTooFar);

    private sealed record MessageOutcome(string Message, WebAuthnFormatException WithInner);
}
