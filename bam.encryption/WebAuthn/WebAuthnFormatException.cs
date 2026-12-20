namespace Bam.Encryption.WebAuthn;

/// <summary>
/// Raised when WebAuthn client data or authenticator data is malformed. It only escapes the <c>Parse</c> methods;
/// <c>TryParse</c> reports the reason instead.
/// <para>
/// The message describes bytes a caller chose and often quotes them, so both constructors pass it through
/// <see cref="WebAuthnText.Printable"/>: <see cref="Exception.Message"/> is always one line of at most
/// <see cref="MaxMessageLength"/> characters plus a truncation note. An inner exception keeps its own full text.
/// </para>
/// </summary>
public class WebAuthnFormatException : FormatException
{
    /// <summary>The most characters of a message kept before the truncation note.</summary>
    public const int MaxMessageLength = 400;

    /// <summary>Initializes a new instance with a message.</summary>
    /// <param name="message">What was wrong.</param>
    public WebAuthnFormatException(string message) : base(WebAuthnText.Printable(message, MaxMessageLength))
    {
    }

    /// <summary>Initializes a new instance with a message and cause.</summary>
    /// <param name="message">What was wrong.</param>
    /// <param name="innerException">The underlying cause.</param>
    public WebAuthnFormatException(string message, Exception innerException) : base(WebAuthnText.Printable(message, MaxMessageLength), innerException)
    {
    }
}
