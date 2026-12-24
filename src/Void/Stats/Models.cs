using System.Text.Json.Serialization;

namespace VoidDns.Stats;

internal static class QueryStatus
{
    public const string Blocked = "blocked";
    public const string Allowed = "allowed";
    public const string Cached = "cached";
    public const string Error = "error";
}

/// <summary>A single resolved or blocked DNS query.</summary>
internal sealed record QueryEntry
{
    public long Id { get; init; }
    public DateTime Timestamp { get; init; } = DateTime.UtcNow;
    public string ClientIp { get; init; } = "";
    public string Domain { get; init; } = "";

    [JsonPropertyName("qtype")]
    public string QType { get; init; } = "";

    public string Status { get; init; } = "";
    public string Reason { get; init; } = "";

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Source { get; init; }

    public double DurationMs { get; init; }
}

/// <summary>Query counts for one minute of the timeline chart.</summary>
internal sealed record TimeBucket(long Minute, string Label, long Blocked, long Allowed);

/// <summary>A ranked count, such as a top blocked domain or a top client.</summary>
internal sealed record CountItem(string Name, long Count);

/// <summary>Query counters since the oldest retained log entry.</summary>
internal readonly record struct Totals(
    long Queries, long Blocked, long Cached, long Allowed, long Errors, double DurationSumMs)
{
    public double BlockPercentage => Percentage(Blocked, Queries);
    public double CacheHitRate => Percentage(Cached, Allowed + Cached);
    public double AverageLatencyMs => Queries > 0 ? DurationSumMs / Queries : 0;

    /// <summary>Adds <paramref name="count"/> queries with the given status, or removes them if negative.</summary>
    public Totals Add(string status, long count, double durationMs) => new(
        Math.Max(0, Queries + count),
        Math.Max(0, Blocked + (status == QueryStatus.Blocked ? count : 0)),
        Math.Max(0, Cached + (status == QueryStatus.Cached ? count : 0)),
        Math.Max(0, Allowed + (status == QueryStatus.Allowed ? count : 0)),
        Math.Max(0, Errors + (status == QueryStatus.Error ? count : 0)),
        Math.Max(0, DurationSumMs + durationMs));

    private static double Percentage(long part, long whole) => whole > 0 ? part * 100.0 / whole : 0;
}

/// <summary>Everything the dashboard shows about recent queries.</summary>
internal sealed record Summary
{
    public required long TotalQueries { get; init; }
    public required long BlockedQueries { get; init; }
    public required long CachedQueries { get; init; }
    public required long AllowedQueries { get; init; }
    public required long ErrorQueries { get; init; }
    public required double BlockPercentage { get; init; }
    public required double CacheHitRate { get; init; }
    public required double AvgLatencyMs { get; init; }
    public required IReadOnlyList<TimeBucket> Timeline { get; init; }
    public required IReadOnlyList<CountItem> TopBlocked { get; init; }
    public required IReadOnlyList<CountItem> TopDomains { get; init; }
    public required IReadOnlyList<CountItem> TopClients { get; init; }
}
