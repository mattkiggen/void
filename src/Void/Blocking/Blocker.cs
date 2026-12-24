using System.Text.Json.Serialization;
using VoidDns.Blocklists;
using VoidDns.Storage;

namespace VoidDns.Blocking;

/// <summary>A blocklist together with its parsed domains.</summary>
internal sealed record ListData(Blocklist List, ParsedList Domains);

/// <summary>The outcome of evaluating a queried domain.</summary>
internal readonly record struct Decision(
    bool Blocked,
    string Reason,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Source = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? MatchedDomain = null);

/// <summary>
/// Evaluates domains against allow rules, block rules and blocklists. Lookups read immutable snapshots
/// that rebuilds swap in, so they never take a lock.
/// </summary>
internal sealed class Blocker
{
    private const long Active = 0;
    private const long PausedIndefinitely = -1;

    private volatile RulesSnapshot _rules = new();
    private volatile ListsSnapshot _lists = new([], 0, 0);
    private long _pausedUntil = Active; // Or PausedIndefinitely, or the UTC ticks at which the pause ends.

    /// <summary>Replaces both the manual rules and the blocklists.</summary>
    public void Rebuild(IEnumerable<ManualRule> rules, IEnumerable<ListData> lists)
    {
        RebuildRules(rules);
        RebuildLists(lists);
    }

    /// <summary>Replaces the manual rules without touching the blocklists.</summary>
    public void RebuildRules(IEnumerable<ManualRule> rules)
    {
        var snapshot = new RulesSnapshot();
        foreach (var rule in rules)
        {
            var domain = NormalizeQuery(rule.Domain);
            if (!rule.Enabled || domain.Length == 0)
            {
                continue;
            }
            var label = string.IsNullOrEmpty(rule.Comment) ? domain : rule.Comment;
            var target = rule.Type == RuleType.Allow ? snapshot.Allow : snapshot.Block;
            (rule.IncludeSubdomains ? target.Suffix : target.Exact)[domain] = label;
        }
        _rules = snapshot;
    }

    /// <summary>Replaces the blocklists. When lists overlap, the first one is reported as the source.</summary>
    public void RebuildLists(IEnumerable<ListData> lists)
    {
        var active = lists.Where(l => l.List.Enabled).ToArray();
        var snapshot = new ListsSnapshot(
            Array.ConvertAll(active, l => l.List.Name),
            active.Sum(l => l.Domains.Exact.Count),
            active.Sum(l => l.Domains.Suffix.Count));

        for (var i = 0; i < active.Length; i++)
        {
            foreach (var domain in active[i].Domains.Exact)
            {
                snapshot.Block.Exact.TryAdd(domain, i);
            }
            foreach (var domain in active[i].Domains.Suffix)
            {
                snapshot.Block.Suffix.TryAdd(domain, i);
            }
        }
        snapshot.UniqueCount = snapshot.Block.CountUnique();
        _lists = snapshot;
    }

    /// <summary>The number of unique blocked domains across rules and lists.</summary>
    public int TotalBlockedDomains
    {
        get
        {
            var block = _rules.Block;
            var lists = _lists;
            return lists.UniqueCount +
                block.Exact.Keys.Union(block.Suffix.Keys).Count(domain => !lists.Block.Contains(domain));
        }
    }

    /// <summary>Pauses blocking for <paramref name="duration"/>, or until resumed if it is null.</summary>
    public void Pause(TimeSpan? duration) =>
        Volatile.Write(ref _pausedUntil, duration is { } d ? (DateTime.UtcNow + d).Ticks : PausedIndefinitely);

    public void Resume() => Volatile.Write(ref _pausedUntil, Active);

    /// <summary>Whether blocking is active and, if it is paused for a limited time, when it resumes.</summary>
    public (bool Enabled, DateTime? PausedUntil) ProtectionStatus
    {
        get
        {
            var value = Volatile.Read(ref _pausedUntil);
            switch (value)
            {
                case Active:
                    return (true, null);
                case PausedIndefinitely:
                    return (false, null);
            }
            var until = new DateTime(value, DateTimeKind.Utc);
            if (DateTime.UtcNow > until)
            {
                Interlocked.CompareExchange(ref _pausedUntil, Active, value);
                return (true, null);
            }
            return (false, until);
        }
    }

    /// <summary>
    /// Evaluates a domain in strict order: paused, manual allow, manual block, blocklists, allowed by default.
    /// </summary>
    public Decision Check(string domain)
    {
        if (!ProtectionStatus.Enabled)
        {
            return new Decision(false, "paused");
        }

        var name = NormalizeQuery(domain);
        if (name.Length == 0)
        {
            return new Decision(false, "default");
        }

        var rules = _rules;
        if (rules.Allow.TryMatch(name, out var matched, out var label))
        {
            return new Decision(false, "allow_manual", label, matched);
        }
        if (rules.Block.TryMatch(name, out matched, out label))
        {
            return new Decision(true, "block_manual", label, matched);
        }
        var lists = _lists;
        if (lists.Block.TryMatch(name, out matched, out var index))
        {
            return new Decision(true, "block_list", lists.Names[index], matched);
        }
        return new Decision(false, "default");
    }

    private static string NormalizeQuery(string domain)
    {
        var name = domain.Trim().ToLowerInvariant();
        return name.EndsWith('.') ? name[..^1] : name;
    }

    private sealed class RulesSnapshot
    {
        public DomainTable<string> Allow { get; } = new();
        public DomainTable<string> Block { get; } = new();
    }

    private sealed class ListsSnapshot(string[] names, int exactCapacity, int suffixCapacity)
    {
        public string[] Names => names;
        public DomainTable<int> Block { get; } = new(exactCapacity, suffixCapacity);
        public int UniqueCount { get; set; }
    }

    /// <summary>Domains that match exactly, and domains that also match all of their subdomains.</summary>
    private sealed class DomainTable<T>(int exactCapacity = 0, int suffixCapacity = 0)
    {
        public Dictionary<string, T> Exact { get; } = new(exactCapacity, StringComparer.Ordinal);
        public Dictionary<string, T> Suffix { get; } = new(suffixCapacity, StringComparer.Ordinal);

        public bool Contains(string domain) => Exact.ContainsKey(domain) || Suffix.ContainsKey(domain);

        public int CountUnique() => Suffix.Count + Exact.Keys.Count(domain => !Suffix.ContainsKey(domain));

        public bool TryMatch(string domain, out string matched, out T value)
        {
            if (Exact.TryGetValue(domain, out value!))
            {
                matched = domain;
                return true;
            }
            if (Suffix.Count > 0)
            {
                // Try the domain, then each parent, without allocating a string per level.
                var lookup = Suffix.GetAlternateLookup<ReadOnlySpan<char>>();
                var rest = domain.AsSpan();
                while (!rest.IsEmpty)
                {
                    if (lookup.TryGetValue(rest, out var key, out value!))
                    {
                        matched = key;
                        return true;
                    }
                    var dot = rest.IndexOf('.');
                    rest = dot < 0 ? default : rest[(dot + 1)..];
                }
            }
            matched = "";
            value = default!;
            return false;
        }
    }
}
