using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using VoidDns.Blocklists;
using VoidDns.Server;
using VoidDns.Stats;
using VoidDns.Storage;

namespace VoidDns.Web;

// Requests. Properties are nullable where the API tells a missing value from a default one.

internal sealed record ProtectionRequest(bool? Enabled, int? DurationMinutes);

internal sealed record BlocklistRequest(string? Name, string? Url, bool? Enabled);

internal sealed record RuleRequest(
    string? Domain, string? Type, bool? IncludeSubdomains, string? Comment, bool? Enabled);

internal sealed record ClientRequest(string? Name);

internal sealed record TestRequest(string? Domain, [property: JsonPropertyName("qtype")] string? QType, bool? Resolve);

// Responses.

internal sealed record StatusResponse(
    bool ProtectionEnabled,
    DateTime? PausedUntil,
    int BlockedDomainsCount,
    string DnsAddr,
    string BlockMode,
    bool CacheEnabled,
    int CacheEntries,
    long TotalQueries,
    long BlockedQueries,
    double BlockPercentage);

internal sealed record ProtectionResponse(bool ProtectionEnabled, DateTime? PausedUntil);

internal sealed record StatsResponse(
    Summary Summary,
    Dictionary<string, string> ClientNames,
    int BlockedDomainsCount,
    bool ProtectionEnabled,
    DateTime? PausedUntil,
    int CacheEntries);

internal sealed record LogsResponse(IReadOnlyList<QueryEntry> Logs, Dictionary<string, string> ClientNames);

internal sealed record BlocklistsResponse(
    IReadOnlyList<Blocklist> Blocklists,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<Preset>? Presets = null);

internal sealed record RulesResponse(IReadOnlyList<ManualRule> Rules);

internal sealed record ClientsResponse(IReadOnlyList<Client> Clients);

internal sealed record DeletedResponse(string Deleted);

internal sealed record ClearedResponse(bool Cleared);

internal sealed record FlushedResponse(bool Flushed);

internal sealed record ErrorResponse(string Error);

/// <summary>Source-generated JSON metadata. Native AOT has no reflection-based serializer.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(ProtectionRequest))]
[JsonSerializable(typeof(BlocklistRequest))]
[JsonSerializable(typeof(RuleRequest))]
[JsonSerializable(typeof(ClientRequest))]
[JsonSerializable(typeof(TestRequest))]
[JsonSerializable(typeof(StatusResponse))]
[JsonSerializable(typeof(ProtectionResponse))]
[JsonSerializable(typeof(StatsResponse))]
[JsonSerializable(typeof(LogsResponse))]
[JsonSerializable(typeof(BlocklistsResponse))]
[JsonSerializable(typeof(RulesResponse))]
[JsonSerializable(typeof(ClientsResponse))]
[JsonSerializable(typeof(DeletedResponse))]
[JsonSerializable(typeof(ClearedResponse))]
[JsonSerializable(typeof(FlushedResponse))]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(TestLookupResult))]
[JsonSerializable(typeof(LegacyState))]
internal sealed partial class ApiJson : JsonSerializerContext
{
    /// <summary>
    /// Leaves quotes and non-ASCII text readable. That is safe because responses are only ever sent as
    /// application/json, never embedded in HTML.
    /// </summary>
    public static ApiJson Web { get; } = new(new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        PropertyNameCaseInsensitive = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    });
}
