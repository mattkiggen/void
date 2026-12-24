using System.Net;
using System.Text;
using VoidDns.Blocklists;

namespace VoidDns.Tests;

public class BlocklistTests
{
    [Theory]
    [InlineData("  Ads.Example.COM. ", "ads.example.com")]
    [InlineData("_dmarc.example.com", "_dmarc.example.com")]
    [InlineData("1.example.com", "1.example.com")]
    [InlineData("1.2.3", "1.2.3")]
    [InlineData("localhost", null)]
    [InlineData("localhost.localdomain", null)]
    [InlineData("127.0.0.1", null)]
    [InlineData("::1", null)]
    [InlineData("example.com/path", null)]
    [InlineData("-bad.example.com", null)]
    [InlineData("bad-.example.com", null)]
    [InlineData("a..b", null)]
    [InlineData("", null)]
    public void NormalizesDomains(string input, string? expected)
    {
        Assert.Equal(expected is not null, DomainName.TryNormalize(input, out var domain));
        Assert.Equal(expected ?? "", domain);
    }

    [Fact]
    public void ParsesAllFormats()
    {
        const string Raw = """

            # Hosts header
            ! AdGuard comment
            ; Semicolon comment

            127.0.0.1 localhost
            ::1 ip6-localhost
            0.0.0.0 ads.example.com tracker.example.com # inline comment
            127.0.0.1 banner.example.org

            # Plain domains
            telemetry.vendor.io # trailing note
            ads.example.com
            two words

            # Wildcards & AdGuard rules
            *.spy.example.net
            spy.example.net
            ||doubleclick.net^
            ||adservice.google.com^$important
            ||ignored.example.com^$badfilter
            ||example.com/path.js
            @@||allowed.example.com^
            example.com##.ad-banner
            /regex-rule/
            """;

        var parsed = BlocklistParser.Parse(new StringReader(Raw));

        Assert.Equal(
            ["ads.example.com", "banner.example.org", "telemetry.vendor.io", "tracker.example.com"],
            parsed.Exact.Order(StringComparer.Ordinal));
        Assert.Equal(
            ["adservice.google.com", "doubleclick.net", "spy.example.net"],
            parsed.Suffix.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task FetchesAndReportsHttpErrors()
    {
        using var server = new ListServer("0.0.0.0 bad.test\n||worse.test^\n");
        using var fetcher = new BlocklistFetcher();

        var parsed = await fetcher.FetchAsync(server.Url, TestContext.Current.CancellationToken);
        Assert.Equal(2, parsed.TotalCount);
        Assert.Equal(BlocklistFetcher.UserAgent, server.LastUserAgent);

        var error = await Assert.ThrowsAsync<HttpRequestException>(
            () => fetcher.FetchAsync($"{server.Url}missing", TestContext.Current.CancellationToken));
        Assert.Equal("HTTP 404 Not Found", error.Message);
    }

    [Theory]
    [InlineData("https://example.com/list.txt", null)]
    [InlineData("HTTP://EXAMPLE.COM", null)]
    [InlineData("ftp://example.com/list.txt", "URL must use http:// or https://")]
    [InlineData("example.com", "URL must use http:// or https://")]
    [InlineData("", "URL must use http:// or https://")]
    [InlineData("https:///list.txt", "URL must include a host")]
    [InlineData("https://bad host/", "invalid URL")]
    public void ValidatesUrls(string url, string? problem) => Assert.Equal(problem, BlocklistFetcher.ValidateUrl(url));
}

/// <summary>Serves a blocklist at its root URL and 404 elsewhere.</summary>
internal sealed class ListServer : IDisposable
{
    private readonly HttpListener _listener;

    public ListServer(string content)
    {
        // HttpListener cannot pick a free port itself, so try until one is available.
        for (var attempt = 0; ; attempt++)
        {
            Url = $"http://127.0.0.1:{Random.Shared.Next(20000, 60000)}/";
            _listener = new HttpListener { Prefixes = { Url } };
            try
            {
                _listener.Start();
                break;
            }
            catch (HttpListenerException) when (attempt < 20)
            {
                // In use.
            }
        }
        _ = ServeAsync(Encoding.UTF8.GetBytes(content));
    }

    public string Url { get; }
    public string? LastUserAgent { get; private set; }

    public void Dispose() => _listener.Close();

    private async Task ServeAsync(byte[] content)
    {
        try
        {
            while (true)
            {
                var context = await _listener.GetContextAsync();
                LastUserAgent = context.Request.UserAgent;
                if (context.Request.Url!.AbsolutePath == "/")
                {
                    context.Response.OutputStream.Write(content);
                }
                else
                {
                    context.Response.StatusCode = 404;
                }
                context.Response.Close();
            }
        }
        catch (Exception e) when (e is HttpListenerException or ObjectDisposedException)
        {
            // Stopped.
        }
    }
}
