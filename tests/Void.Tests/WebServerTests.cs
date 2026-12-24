using System.Net;
using System.Text;
using System.Text.Json;
using VoidDns.Stats;
using VoidDns.Web;

namespace VoidDns.Tests;

public sealed class WebServerTests : IAsyncLifetime
{
    private readonly DnsFixture _dns = new();
    private readonly BlocklistUpdater _updater;
    private readonly WebServer _web;
    private readonly HttpClient _client = new();

    public WebServerTests()
    {
        _updater = new BlocklistUpdater(_dns.Store, _dns.Blocker, _dns.Dns.Cache);
        _web = new WebServer(
            "127.0.0.1:0", ":5300", _dns.Store, _dns.Blocker, _dns.Stats, _dns.Dns, _updater);
    }

    public async ValueTask InitializeAsync()
    {
        await _web.StartAsync();
        _client.BaseAddress = new Uri(_web.Url);
    }

    public async ValueTask DisposeAsync()
    {
        _client.Dispose();
        await _web.DisposeAsync();
        _updater.Dispose();
        await _dns.DisposeAsync();
    }

    [Fact]
    public async Task ServesTheEmbeddedUi()
    {
        foreach (var (path, type, text) in ((string, string, string)[])
        [
            ("/", "text/html", "Void — Network DNS Ad"),
            ("/app.js", "text/javascript", "/api/status"),
            ("/effects.js", "text/javascript", "VoidFx"),
            ("/style.css", "text/css", "{"),
        ])
        {
            using var response = await _client.GetAsync(path, TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(type, response.Content.Headers.ContentType!.MediaType);
            Assert.Contains(text, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }
        await SendAsync("GET", "/missing", null, 404, json: false);
        await SendAsync("GET", "/api/missing", null, 404, json: false);
        await SendAsync("PATCH", "/api/status", null, 405, json: false);
    }

    [Fact]
    public async Task ManagesBlocklistsAndRules()
    {
        using var source = new ListServer("0.0.0.0 tracker.example.com\n||badsite.org^\n");

        var list = await SendAsync("POST", "/api/blocklists", $$"""{"name":"Mock List","url":"{{source.Url}}"}""", 201);
        Assert.Equal(2, list.GetProperty("domain_count").GetInt32());
        Assert.False(list.TryGetProperty("last_error", out _));
        var listPath = $"/api/blocklists/{list.GetProperty("id").GetString()}";
        await SendAsync("POST", "/api/blocklists", $$"""{"name":"Again","url":"{{source.Url}}"}""", 409);
        Assert.Equal("block_list", await ReasonAsync("sub.badsite.org"));

        var rule = await SendAsync(
            "POST", "/api/rules", """{"domain":"sub.badsite.org","type":"allow","comment":"override"}""", 201);
        Assert.Equal("override", rule.GetProperty("comment").GetString());
        var rulePath = $"/api/rules/{rule.GetProperty("id").GetString()}";
        Assert.Equal("allow_manual", await ReasonAsync("sub.badsite.org"));
        await SendAsync("PUT", rulePath, """{"enabled":false}""");
        Assert.Equal("block_list", await ReasonAsync("sub.badsite.org"));
        await SendAsync("PUT", rulePath, """{"domain":"not a domain"}""", 400);
        await SendAsync("PUT", rulePath, """{"type":"other"}""", 400);
        await SendAsync("DELETE", rulePath);
        await SendAsync("DELETE", rulePath, null, 404);

        await SendAsync("PUT", listPath, """{"enabled":false}""");
        Assert.Equal("default", await ReasonAsync("sub.badsite.org"));
        await SendAsync("POST", $"{listPath}/refresh");
        await SendAsync("POST", "/api/blocklists/refresh");
        await SendAsync("POST", "/api/blocklists/nope/refresh", null, 404);

        // A failed download is reported in the list, not as a failed request.
        var broken = await SendAsync("PUT", listPath, $$"""{"enabled":true,"url":"{{source.Url}}missing"}""");
        Assert.Equal("HTTP 404 Not Found", broken.GetProperty("last_error").GetString());

        await SendAsync("DELETE", listPath);
        var all = await SendAsync("GET", "/api/blocklists");
        Assert.Equal(0, all.GetProperty("blocklists").GetArrayLength());
        Assert.Equal(4, all.GetProperty("presets").GetArrayLength());
    }

    [Fact]
    public async Task ManagesProtectionSettingsAndLogs()
    {
        var status = await SendAsync("GET", "/api/status");
        Assert.True(status.GetProperty("protection_enabled").GetBoolean());
        Assert.Equal(JsonValueKind.Null, status.GetProperty("paused_until").ValueKind);
        Assert.Equal(":5300", status.GetProperty("dns_addr").GetString());

        var paused = await SendAsync("POST", "/api/protection", """{"enabled":false,"duration_minutes":5}""");
        Assert.False(paused.GetProperty("protection_enabled").GetBoolean());
        Assert.True(paused.GetProperty("paused_until").GetDateTime() > DateTime.UtcNow);
        var resumed = await SendAsync("POST", "/api/protection", """{"enabled":true}""");
        Assert.True(resumed.GetProperty("protection_enabled").GetBoolean());

        var settings = await SendAsync(
            "PUT", "/api/settings",
            """{"upstreams":["9.9.9.9"],"block_mode":"nxdomain","cache_enabled":true,"refresh_interval_hours":12}""");
        Assert.Equal("9.9.9.9:53", settings.GetProperty("upstreams")[0].GetString());
        Assert.Equal("nxdomain", (await SendAsync("GET", "/api/settings")).GetProperty("block_mode").GetString());
        await SendAsync("PUT", "/api/settings", """{"upstreams":[]}""", 400);
        await SendAsync("PUT", "/api/settings", "not json", 400);
        await SendAsync("PUT", "/api/settings", "null", 400);
        await SendAsync("PUT", "/api/settings", $"\"{new string('x', 2 << 20)}\"", 400);
        await SendAsync("POST", "/api/cache/flush");
        await SendAsync("POST", "/api/test", """{"domain":"not a domain"}""", 400);

        _dns.Stats.Record(new QueryEntry { ClientIp = "10.0.0.5", Domain = "ads.example.com", QType = "A", Status = "blocked" });
        var entry = Assert.Single((await SendAsync("GET", "/api/logs?limit=10&status=blocked"))
            .GetProperty("logs").EnumerateArray().ToArray());
        Assert.Equal("ads.example.com", entry.GetProperty("domain").GetString());
        Assert.Equal("A", entry.GetProperty("qtype").GetString());
        await SendAsync("DELETE", "/api/logs");
        Assert.Equal(0, (await SendAsync("GET", "/api/logs")).GetProperty("logs").GetArrayLength());
    }

    [Fact]
    public async Task NamesClients()
    {
        foreach (var ip in (string[])["192.168.1.10", "192.168.1.11"])
        {
            _dns.Stats.Record(new QueryEntry { ClientIp = ip, Domain = "example.com", Status = "allowed" });
        }
        await SendAsync("PUT", "/api/clients/192.168.1.10", """{"name":"Matt's iPhone"}""");
        await SendAsync("PUT", "/api/clients/fe80%3A%3A1%25en0", """{"name":"TV"}""");
        await SendAsync("PUT", "/api/clients/nope", """{"name":"x"}""", 400);

        var logs = await SendAsync("GET", "/api/logs?search=IPHONE");
        Assert.Equal("192.168.1.10", Assert.Single(logs.GetProperty("logs").EnumerateArray().ToArray())
            .GetProperty("client_ip").GetString());
        var names = logs.GetProperty("client_names");
        Assert.Equal("Matt's iPhone", names.GetProperty("192.168.1.10").GetString());
        Assert.Equal("TV", names.GetProperty("fe80::1%en0").GetString());
        Assert.Equal(2, (await SendAsync("GET", "/api/stats")).GetProperty("client_names").EnumerateObject().Count());

        await SendAsync("DELETE", "/api/clients/192.168.1.10");
        await SendAsync("DELETE", "/api/clients/192.168.1.10", null, 404);
    }

    private async Task<string?> ReasonAsync(string domain) =>
        (await SendAsync("POST", "/api/test", $$"""{"domain":"{{domain}}","resolve":false}"""))
            .GetProperty("decision").GetProperty("reason").GetString();

    private async Task<JsonElement> SendAsync(
        string method, string path, string? body = null, int status = 200, bool json = true)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (body is not null)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
            // The server rejects a body that is too large without reading it. Waiting for its go-ahead keeps the
            // client from still sending when the connection closes, which would hide the response.
            request.Headers.ExpectContinue = true;
        }
        using var response = await _client.SendAsync(request, TestContext.Current.CancellationToken);
        var text = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(status == (int)response.StatusCode, $"{method} {path}: {(int)response.StatusCode} {text}");
        if (!json)
        {
            return default;
        }
        var result = JsonSerializer.Deserialize<JsonElement>(text);
        Assert.Equal(status >= 400, result.TryGetProperty("error", out _));
        return result;
    }
}
