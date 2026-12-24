using System.Net;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;

namespace VoidDns.Blocklists;

/// <summary>A recommended public blocklist available for one-click import.</summary>
internal sealed record Preset(string Id, string Name, string Url, string Description);

/// <summary>Downloads and parses remote blocklists over HTTP and HTTPS.</summary>
internal sealed class BlocklistFetcher : IDisposable
{
    public const string UserAgent = "Void-DNS/1.0";

    private const int MaxResponseBytes = 50 << 20; // 50 MiB
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public static readonly IReadOnlyList<Preset> Presets =
    [
        new("stevenblack", "StevenBlack Unified Hosts",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            "Consolidated adware + malware hosts file"),
        new("oisd-small", "OISD Small",
            "https://small.oisd.nl/",
            "Balanced AdGuard-format list with low false positives"),
        new("adguard-dns", "AdGuard DNS Filter",
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            "AdGuard's comprehensive DNS-level filter list"),
        new("hagezi-light", "HaGeZi Multi Light",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
            "Lightweight protection against ads, tracking, and telemetry"),
    ];

    private readonly HttpClient _client = new(new SocketsHttpHandler
    {
        AutomaticDecompression = DecompressionMethods.All,
        // Reconnect now and then, so that DNS changes are picked up.
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    })
    {
        Timeout = System.Threading.Timeout.InfiniteTimeSpan, // FetchAsync applies its own, covering the body too.
        DefaultRequestHeaders = { { "User-Agent", UserAgent } },
    };

    /// <summary>Returns why a blocklist URL is unusable, or null if it is valid.</summary>
    public static string? ValidateUrl(string url)
    {
        var isHttp = url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            url.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        if (!isHttp)
        {
            return "URL must use http:// or https://";
        }
        var rest = url.AsSpan(url.IndexOf("://", StringComparison.Ordinal) + 3);
        if (rest.IsEmpty || rest[0] is '/' or '?' or '#')
        {
            return "URL must include a host";
        }
        return Uri.TryCreate(url, UriKind.Absolute, out _) ? null : "invalid URL";
    }

    public async Task<ParsedList> FetchAsync(string url, CancellationToken ct)
    {
        if (ValidateUrl(url) is { } problem)
        {
            throw new FormatException(problem);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(Timeout);
        try
        {
            using var response = await _client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                var status = (int)response.StatusCode;
                throw new HttpRequestException($"HTTP {status} {ReasonPhrases.GetReasonPhrase(status)}");
            }

            await using var body = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var content = new MemoryStream();
            var buffer = new byte[64 * 1024];
            int read;
            while (content.Length < MaxResponseBytes && (read = await body.ReadAsync(buffer, timeout.Token)) > 0)
            {
                content.Write(buffer, 0, (int)Math.Min(read, MaxResponseBytes - content.Length));
            }
            content.Position = 0;
            return BlocklistParser.Parse(new StreamReader(content, Encoding.UTF8));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"request timed out after {Timeout.TotalSeconds:0}s");
        }
    }

    public void Dispose() => _client.Dispose();
}
