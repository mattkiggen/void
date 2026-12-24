using System.Text.Json.Serialization;
using VoidDns.Protocol;

namespace VoidDns.Storage;

internal static class RuleType
{
    public const string Block = "block";
    public const string Allow = "allow";

    public static bool IsValid(string? type) => type is Block or Allow;
}

/// <summary>Persisted DNS and blocking configuration.</summary>
internal sealed record Settings
{
    public const int DefaultRefreshIntervalHours = 24;

    public static readonly IReadOnlyList<string> DefaultUpstreams = ["1.1.1.1:53", "8.8.8.8:53"];

    public static readonly Settings Default = new()
    {
        Upstreams = DefaultUpstreams,
        BlockMode = Protocol.BlockMode.Null,
        CacheEnabled = true,
        RefreshIntervalHours = DefaultRefreshIntervalHours,
    };

    public IReadOnlyList<string>? Upstreams { get; init; } = [];
    public string? BlockMode { get; init; } = "";
    public bool CacheEnabled { get; init; }
    public int RefreshIntervalHours { get; init; }
}

/// <summary>A remote blocklist subscription.</summary>
internal sealed record Blocklist
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Url { get; init; }
    public bool Enabled { get; init; }
    public int DomainCount { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTime? LastUpdated { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LastError { get; init; }

    public DateTime CreatedAt { get; init; }
}

/// <summary>A user-defined exact or wildcard allow/block rule.</summary>
internal sealed record ManualRule
{
    public required string Id { get; init; }
    public required string Domain { get; init; }
    public required string Type { get; init; }
    public bool IncludeSubdomains { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Comment { get; init; }

    public bool Enabled { get; init; }
    public DateTime CreatedAt { get; init; }
}

/// <summary>A client IP address and the display name the user gave it.</summary>
internal sealed record Client(string Ip, string Name);

/// <summary>The contents of a state.json file, read once to migrate it.</summary>
internal sealed record LegacyState
{
    public Settings? Settings { get; init; }
    public IReadOnlyList<Blocklist>? Blocklists { get; init; }
    public IReadOnlyList<ManualRule>? ManualRules { get; init; }
}

internal enum StoreError
{
    NotFound,
    Duplicate,
    Invalid,
}

/// <summary>A store request that failed because of its input or the current data.</summary>
internal sealed class StoreException(StoreError error, string message) : Exception(message)
{
    public StoreError Error => error;

    public static StoreException NotFound(string message = "not found") => new(StoreError.NotFound, message);
    public static StoreException Duplicate(string detail) => new(StoreError.Duplicate, $"already exists: {detail}");
    public static StoreException Invalid(string detail) => new(StoreError.Invalid, $"invalid input: {detail}");
}
