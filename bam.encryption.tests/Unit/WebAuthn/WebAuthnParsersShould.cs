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
    public void KeepErrorTextToOnePrintableLine()
    {
        When.A<WebAuthnParsersShould>("makes hostile text printable and bounds exception messages",
            () => this,
            _ => new TextOutcome(
                WebAuthnText.Printable(null),
                WebAuthnText.Printable("https://whoiam.is"),
                WebAuthnText.Printable("a\rb\nc\td\0e"),
                WebAuthnText.Printable("abcdef", 3),
                new WebAuthnFormatException("line one\nFORGED-ENTRY " + new string('x', 600)).Message))
            .TheTest
            .ShouldPass<TextOutcome>((because, outcome) =>
            {
                because.ItsTrue($"null prints as (none) ({outcome.Null})", outcome.Null == "(none)");
                because.ItsTrue($"ordinary text is kept ({outcome.Ordinary})", outcome.Ordinary == "https://whoiam.is");
                because.ItsTrue($"control characters are replaced ({outcome.Controls})", outcome.Controls == "a?b?c?d?e");
                because.ItsTrue($"long text is cut with a note ({outcome.Cut})", outcome.Cut == "abc...(+3 more)");
                because.ItsTrue($"an exception message is one bounded line ({outcome.Message.Length})",
                    !outcome.Message.Contains('\n') && outcome.Message.Length <= WebAuthnFormatException.MaxMessageLength + 21);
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

    private sealed record TextOutcome(string Null, string Ordinary, string Controls, string Cut, string Message);
}
