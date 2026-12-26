using System.Text.Json;

namespace Bam.Encryption.DeviceKeys;

/// <summary>
/// Google's attestation status list: the serial numbers of attestation certificates that are revoked or suspended,
/// published at https://android.googleapis.com/attestation/status. This library doesn't fetch it; the host fetches
/// and caches it, and passes it in.
/// </summary>
public sealed class AndroidAttestationStatusList
{
    private readonly Dictionary<string, string> _statusBySerial;

    /// <summary>
    /// Makes a list from serials and their statuses.
    /// </summary>
    /// <param name="statusBySerial">Each serial, as hex, with its status (<c>REVOKED</c> or <c>SUSPENDED</c>).</param>
    public AndroidAttestationStatusList(IReadOnlyDictionary<string, string> statusBySerial)
    {
        ArgumentNullException.ThrowIfNull(statusBySerial);
        _statusBySerial = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (KeyValuePair<string, string> entry in statusBySerial)
        {
            _statusBySerial[Normalize(entry.Key)] = entry.Value;
        }
    }

    /// <summary>How many serials the list holds.</summary>
    public int Count => _statusBySerial.Count;

    /// <summary>
    /// Reads the list in the JSON form Google publishes: <c>{"entries": {"&lt;serial hex&gt;": {"status": "REVOKED", ...}}}</c>.
    /// </summary>
    /// <param name="json">The JSON.</param>
    /// <param name="list">The list, when it parsed.</param>
    /// <param name="error">Why it didn't, when it didn't.</param>
    /// <returns>True when it parsed.</returns>
    public static bool TryParse(string json, out AndroidAttestationStatusList? list, out string error)
    {
        list = null;
        error = string.Empty;
        if (json == null)
        {
            error = "no status list was given";
            return false;
        }
        try
        {
            using JsonDocument document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.TryGetProperty("entries", out JsonElement entries) || entries.ValueKind != JsonValueKind.Object)
            {
                error = "the status list has no \"entries\" object";
                return false;
            }
            Dictionary<string, string> statuses = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (JsonProperty entry in entries.EnumerateObject())
            {
                if (entry.Value.ValueKind != JsonValueKind.Object || !entry.Value.TryGetProperty("status", out JsonElement status) || status.ValueKind != JsonValueKind.String)
                {
                    error = $"the status list's entry {entry.Name} has no status";
                    return false;
                }
                statuses[entry.Name] = status.GetString() ?? string.Empty;
            }
            list = new AndroidAttestationStatusList(statuses);
            return true;
        }
        catch (JsonException ex)
        {
            error = $"the status list isn't JSON ({ex.Message})";
            return false;
        }
    }

    /// <summary>
    /// Returns the status of a serial when the list refuses it (any listed status: REVOKED and SUSPENDED both refuse).
    /// </summary>
    /// <param name="serialHex">The serial as hex.</param>
    /// <returns>The status, or null when the serial isn't listed.</returns>
    public string? StatusOf(string serialHex) => _statusBySerial.TryGetValue(Normalize(serialHex), out string? status) ? status : null;

    // Every key is hex, even one that looks decimal ("6681152659205225093"): Google's own sample code compares against
    // getSerialNumber().toString(16).
    private static string Normalize(string serialHex)
    {
        ArgumentNullException.ThrowIfNull(serialHex);
        string trimmed = serialHex.Trim().ToLowerInvariant().TrimStart('0');
        return trimmed.Length == 0 ? "0" : trimmed;
    }
}
