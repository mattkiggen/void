using VoidDns.Net;

namespace VoidDns.Blocklists;

/// <summary>Deduplicated domains from a blocklist: exact matches, and suffixes that include subdomains.</summary>
internal sealed record ParsedList(IReadOnlyList<string> Exact, IReadOnlyList<string> Suffix)
{
    public static readonly ParsedList Empty = new([], []);

    public int TotalCount => Exact.Count + Suffix.Count;
}

/// <summary>Validates and normalizes blockable domain names.</summary>
internal static class DomainName
{
    private static readonly HashSet<string> ReservedLocalHosts = new(StringComparer.Ordinal)
    {
        "localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost",
        "ip6-loopback", "ip6-allnodes", "ip6-allrouters", "local",
    };

    /// <summary>
    /// Normalizes a domain. Returns false for IPs, empty values, local host names and invalid characters.
    /// </summary>
    public static bool TryNormalize(string raw, out string domain)
    {
        domain = "";
        var name = raw.Trim().ToLowerInvariant().Trim('.');
        if (name.Length is 0 or > 253 || ReservedLocalHosts.Contains(name))
        {
            return false;
        }

        // Validate each label per RFC 1035/952, allowing '_' for SRV and DMARC records.
        var labelStart = 0;
        for (var i = 0; i <= name.Length; i++)
        {
            if (i == name.Length || name[i] == '.')
            {
                if (i - labelStart is 0 or > 63 || name[labelStart] == '-' || name[i - 1] == '-')
                {
                    return false;
                }
                labelStart = i + 1;
            }
            else if (name[i] is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_'))
            {
                return false;
            }
        }

        if (char.IsAsciiDigit(name[0]) && IpText.IsAddress(name))
        {
            return false;
        }
        domain = name;
        return true;
    }

    /// <summary>Normalizes a rule domain, where a "*." prefix means "include subdomains".</summary>
    public static bool TryNormalizeRule(string raw, out string domain, out bool wildcard)
    {
        var trimmed = raw.Trim();
        wildcard = trimmed.StartsWith("*.", StringComparison.Ordinal);
        return TryNormalize(wildcard ? trimmed[2..] : trimmed, out domain);
    }
}

/// <summary>
/// Parses hosts files, plain domain lists, wildcards (*.domain.com) and AdGuard-style rules (||domain.com^).
/// </summary>
internal static class BlocklistParser
{
    public static ParsedList Parse(TextReader reader)
    {
        var exact = new HashSet<string>(StringComparer.Ordinal);
        var suffix = new HashSet<string>(StringComparer.Ordinal);
        while (reader.ReadLine() is { } line)
        {
            ParseLine(line.Trim(), exact, suffix);
        }

        // A suffix entry already covers the exact one.
        exact.ExceptWith(suffix);
        return new ParsedList([.. exact], [.. suffix]);
    }

    private static void ParseLine(string line, HashSet<string> exact, HashSet<string> suffix)
    {
        if (line.Length == 0 || IsIgnored(line))
        {
            return;
        }
        if (line.StartsWith("||", StringComparison.Ordinal))
        {
            ParseAdGuardRule(line[2..], suffix);
            return;
        }

        var comment = line.IndexOf('#');
        if (comment >= 0)
        {
            line = line[..comment].Trim();
        }

        var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length == 1)
        {
            if (line.StartsWith("*.", StringComparison.Ordinal))
            {
                Add(line[2..], suffix);
            }
            else
            {
                Add(line, exact);
            }
        }
        else if (fields.Length > 1 && IpText.IsAddress(fields[0]))
        {
            // Hosts line: <ip> <host1> [<host2> ...]
            foreach (var host in fields.AsSpan(1))
            {
                Add(host, exact);
            }
        }
    }

    /// <summary>Matches comments, and AdGuard exceptions, cosmetic rules and regex rules.</summary>
    private static bool IsIgnored(string line) =>
        line[0] is '#' or '!' or ';' ||
        line.StartsWith("//", StringComparison.Ordinal) ||
        line.StartsWith("@@", StringComparison.Ordinal) ||
        line.Contains("##", StringComparison.Ordinal) ||
        line.Contains("#@#", StringComparison.Ordinal) ||
        line.Contains("#?#", StringComparison.Ordinal) ||
        (line[0] == '/' && line[^1] == '/');

    private static void ParseAdGuardRule(string rule, HashSet<string> suffix)
    {
        var modifiers = rule.IndexOf('$');
        if (modifiers >= 0)
        {
            if (rule.AsSpan(modifiers).Contains("badfilter", StringComparison.Ordinal))
            {
                return;
            }
            rule = rule[..modifiers];
        }

        // URL path rules such as ||example.com/ads.js do not apply to DNS.
        if (rule.AsSpan().ContainsAny('/', '?', '*'))
        {
            return;
        }
        if (rule.EndsWith('^'))
        {
            rule = rule[..^1];
        }
        if (rule.EndsWith('|'))
        {
            rule = rule[..^1];
        }
        Add(rule, suffix);
    }

    private static void Add(string raw, HashSet<string> set)
    {
        if (DomainName.TryNormalize(raw, out var domain))
        {
            set.Add(domain);
        }
    }
}
