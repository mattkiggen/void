using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using VoidDns.Blocking;
using VoidDns.Blocklists;
using VoidDns.Net;
using VoidDns.Protocol;
using VoidDns.Server;
using VoidDns.Stats;
using VoidDns.Storage;

namespace VoidDns.Web;

/// <summary>Serves the web UI and its JSON API.</summary>
internal sealed class WebServer : IAsyncDisposable
{
    private const int DefaultLogLimit = 200;
    private const int MaxRequestBytes = 1 << 20;
    private static readonly string[] Get = [HttpMethods.Get, HttpMethods.Head];

    private readonly string _dnsAddress;
    private readonly Store _store;
    private readonly Blocker _blocker;
    private readonly StatsCollector _stats;
    private readonly DnsServer _dns;
    private readonly BlocklistUpdater _updater;
    private readonly WebApplication _app;

    public WebServer(
        string address, string dnsAddress, Store store, Blocker blocker, StatsCollector stats, DnsServer dns,
        BlocklistUpdater updater)
    {
        (_dnsAddress, _store, _blocker, _stats, _dns, _updater) = (dnsAddress, store, blocker, stats, dns, updater);

        // The empty builder reads no ASPNETCORE_* settings or appsettings.json, so only our flags apply.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.Services.AddRoutingCore();
        builder.Services.AddSingleton<IHostLifetime, ExternalLifetime>();
        builder.WebHost.UseKestrelCore().ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = MaxRequestBytes;
            options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
            var endpoint = HostPort.ResolveListen(address);
            if (HostPort.IsAny(endpoint.Address))
            {
                options.ListenAnyIP(endpoint.Port);
            }
            else
            {
                options.Listen(endpoint);
            }
        });
        _app = builder.Build();
        MapRoutes(_app);
    }

    /// <summary>The URL in use, which has the actual port once <see cref="StartAsync"/> returns.</summary>
    public string Url => _app.Services.GetRequiredService<IServer>()
        .Features.Get<IServerAddressesFeature>()!.Addresses.First();

    /// <summary>Binds the listener and starts serving in the background.</summary>
    public Task StartAsync() => _app.StartAsync();

    /// <summary>Stops the server, giving active requests until <paramref name="ct"/> is canceled to finish.</summary>
    public Task StopAsync(CancellationToken ct) => _app.StopAsync(ct);

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private void MapRoutes(IEndpointRouteBuilder routes)
    {
        Map("/api/status", Get, GetStatus);
        Map("/api/protection", [HttpMethods.Post], SetProtection);
        Map("/api/stats", Get, GetStats);
        Map("/api/logs", Get, GetLogs);
        Map("/api/logs", [HttpMethods.Delete], ClearLogs);

        Map("/api/blocklists", Get, ListBlocklists);
        Map("/api/blocklists", [HttpMethods.Post], AddBlocklist);
        Map("/api/blocklists/refresh", [HttpMethods.Post], RefreshAllBlocklists);
        Map("/api/blocklists/{id}", [HttpMethods.Put], UpdateBlocklist);
        Map("/api/blocklists/{id}", [HttpMethods.Delete], DeleteBlocklist);
        Map("/api/blocklists/{id}/refresh", [HttpMethods.Post], RefreshBlocklist);

        Map("/api/rules", Get, ListRules);
        Map("/api/rules", [HttpMethods.Post], AddRule);
        Map("/api/rules/{id}", [HttpMethods.Put], UpdateRule);
        Map("/api/rules/{id}", [HttpMethods.Delete], DeleteRule);

        Map("/api/clients", Get, ListClients);
        Map("/api/clients/{ip}", [HttpMethods.Put], SetClientName);
        Map("/api/clients/{ip}", [HttpMethods.Delete], DeleteClient);

        Map("/api/settings", Get, GetSettings);
        Map("/api/settings", [HttpMethods.Put], UpdateSettings);
        Map("/api/cache/flush", [HttpMethods.Post], FlushCache);
        Map("/api/test", [HttpMethods.Post], TestDomain);

        Map("/{**path}", Get, StaticFiles.ServeAsync);

        void Map(string pattern, string[] methods, RequestDelegate handler) =>
            routes.MapMethods(pattern, methods, WithErrorHandling(handler));
    }

    private static RequestDelegate WithErrorHandling(RequestDelegate handler) => async context =>
    {
        try
        {
            await handler(context);
        }
        catch (Exception e) when (!context.Response.HasStarted)
        {
            if (context.RequestAborted.IsCancellationRequested)
            {
                return; // Nobody is waiting for an answer.
            }
            var status = e switch
            {
                StoreException { Error: StoreError.NotFound } => StatusCodes.Status404NotFound,
                StoreException { Error: StoreError.Duplicate } => StatusCodes.Status409Conflict,
                StoreException or BadRequestException => StatusCodes.Status400BadRequest,
                _ => StatusCodes.Status500InternalServerError,
            };
            if (status == StatusCodes.Status500InternalServerError)
            {
                Log.Write($"web: {context.Request.Method} {context.Request.Path}: {e}");
            }
            await WriteAsync(context, new ErrorResponse(e.Message), ApiJson.Web.ErrorResponse, status);
        }
    };

    // Status, protection and stats

    private Task GetStatus(HttpContext context)
    {
        var (enabled, pausedUntil) = _blocker.ProtectionStatus;
        var settings = _store.Settings;
        var totals = _stats.Totals;
        return WriteAsync(context, new StatusResponse(
            enabled, pausedUntil, _blocker.TotalBlockedDomains, _dnsAddress, settings.BlockMode!,
            settings.CacheEnabled, _dns.Cache.Count, totals.Queries, totals.Blocked, totals.BlockPercentage),
            ApiJson.Web.StatusResponse);
    }

    private async Task SetProtection(HttpContext context)
    {
        var body = await ReadAsync(context, ApiJson.Web.ProtectionRequest);
        if (body.Enabled == true)
        {
            _blocker.Resume();
        }
        else
        {
            _blocker.Pause(body.DurationMinutes is > 0 and var minutes ? TimeSpan.FromMinutes((long)minutes) : null);
        }
        _dns.Cache.Flush();
        var (enabled, pausedUntil) = _blocker.ProtectionStatus;
        await WriteAsync(context, new ProtectionResponse(enabled, pausedUntil), ApiJson.Web.ProtectionResponse);
    }

    private Task GetStats(HttpContext context)
    {
        var (enabled, pausedUntil) = _blocker.ProtectionStatus;
        return WriteAsync(context, new StatsResponse(
            _stats.GetSummary(), NamesByIp(_store.ListClients()), _blocker.TotalBlockedDomains,
            enabled, pausedUntil, _dns.Cache.Count),
            ApiJson.Web.StatsResponse);
    }

    private Task GetLogs(HttpContext context)
    {
        var query = context.Request.Query;
        var limit = int.TryParse(query["limit"], out var parsed) && parsed > 0 ? parsed : DefaultLogLimit;
        var search = query["search"].ToString().Trim();
        var clients = _store.ListClients();
        var matchingIps = search.Length == 0
            ? []
            : clients.Where(c => c.Name.Contains(search, StringComparison.OrdinalIgnoreCase)).Select(c => c.Ip).ToList();
        return WriteAsync(context, new LogsResponse(
            _stats.QueryLogs(limit, query["status"], search, matchingIps), NamesByIp(clients)),
            ApiJson.Web.LogsResponse);
    }

    private Task ClearLogs(HttpContext context)
    {
        _stats.Clear();
        return WriteAsync(context, new ClearedResponse(true), ApiJson.Web.ClearedResponse);
    }

    // Blocklists

    private Task ListBlocklists(HttpContext context) => WriteAsync(
        context, new BlocklistsResponse(_store.ListBlocklists(), BlocklistFetcher.Presets),
        ApiJson.Web.BlocklistsResponse);

    private async Task AddBlocklist(HttpContext context)
    {
        var body = await ReadAsync(context, ApiJson.Web.BlocklistRequest);
        var added = _store.AddBlocklist(body.Name, body.Url, body.Enabled ?? true);
        // Still a success if the download fails. The error is part of the result.
        var refreshed = await _updater.RefreshAsync(added.Id, context.RequestAborted);
        await WriteAsync(context, refreshed, ApiJson.Web.Blocklist, StatusCodes.Status201Created);
    }

    private async Task UpdateBlocklist(HttpContext context)
    {
        var id = RouteValue(context, "id");
        var body = await ReadAsync(context, ApiJson.Web.BlocklistRequest);
        var urlChanged = false;
        var updated = _store.UpdateBlocklist(id, list =>
        {
            var name = body.Name is null ? list.Name : body.Name.Trim();
            if (name.Length == 0)
            {
                throw new BadRequestException("name cannot be empty");
            }
            var url = body.Url is null ? list.Url : body.Url.Trim();
            if (BlocklistFetcher.ValidateUrl(url) is { } problem)
            {
                throw new BadRequestException(problem);
            }
            urlChanged = url != list.Url;
            return list with { Name = name, Url = url, Enabled = body.Enabled ?? list.Enabled };
        });

        if (urlChanged && updated.Enabled)
        {
            updated = await _updater.RefreshAsync(id, context.RequestAborted);
        }
        else
        {
            _updater.RebuildAll();
        }
        await WriteAsync(context, updated, ApiJson.Web.Blocklist);
    }

    private Task DeleteBlocklist(HttpContext context)
    {
        var id = RouteValue(context, "id");
        _store.DeleteBlocklist(id);
        _updater.RebuildAll();
        return WriteAsync(context, new DeletedResponse(id), ApiJson.Web.DeletedResponse);
    }

    private async Task RefreshBlocklist(HttpContext context) => await WriteAsync(
        context, await _updater.RefreshAsync(RouteValue(context, "id"), context.RequestAborted),
        ApiJson.Web.Blocklist);

    private async Task RefreshAllBlocklists(HttpContext context) => await WriteAsync(
        context, new BlocklistsResponse(await _updater.RefreshAllAsync(context.RequestAborted)),
        ApiJson.Web.BlocklistsResponse);

    // Manual rules

    private Task ListRules(HttpContext context) =>
        WriteAsync(context, new RulesResponse(_store.ListRules()), ApiJson.Web.RulesResponse);

    private async Task AddRule(HttpContext context)
    {
        var body = await ReadAsync(context, ApiJson.Web.RuleRequest);
        var rule = _store.AddRule(
            body.Domain, body.Type, body.IncludeSubdomains ?? false, body.Comment, body.Enabled ?? true);
        _updater.RebuildRules();
        await WriteAsync(context, rule, ApiJson.Web.ManualRule, StatusCodes.Status201Created);
    }

    private async Task UpdateRule(HttpContext context)
    {
        var body = await ReadAsync(context, ApiJson.Web.RuleRequest);
        var updated = _store.UpdateRule(RouteValue(context, "id"), rule =>
        {
            if (body.Domain is not null)
            {
                if (!DomainName.TryNormalizeRule(body.Domain, out var domain, out var wildcard))
                {
                    throw new BadRequestException("invalid domain");
                }
                rule = rule with { Domain = domain, IncludeSubdomains = rule.IncludeSubdomains || wildcard };
            }
            if (body.Type is not null && !RuleType.IsValid(body.Type))
            {
                throw new BadRequestException("type must be 'block' or 'allow'");
            }
            return rule with
            {
                Type = body.Type ?? rule.Type,
                IncludeSubdomains = body.IncludeSubdomains ?? rule.IncludeSubdomains,
                Comment = body.Comment is null ? rule.Comment : body.Comment.Trim() is { Length: > 0 } text ? text : null,
                Enabled = body.Enabled ?? rule.Enabled,
            };
        });
        _updater.RebuildRules();
        await WriteAsync(context, updated, ApiJson.Web.ManualRule);
    }

    private Task DeleteRule(HttpContext context)
    {
        var id = RouteValue(context, "id");
        _store.DeleteRule(id);
        _updater.RebuildRules();
        return WriteAsync(context, new DeletedResponse(id), ApiJson.Web.DeletedResponse);
    }

    // Client names

    private Task ListClients(HttpContext context) =>
        WriteAsync(context, new ClientsResponse(_store.ListClients()), ApiJson.Web.ClientsResponse);

    private async Task SetClientName(HttpContext context)
    {
        var body = await ReadAsync(context, ApiJson.Web.ClientRequest);
        await WriteAsync(
            context, _store.SetClientName(RouteValue(context, "ip"), body.Name), ApiJson.Web.Client);
    }

    private Task DeleteClient(HttpContext context)
    {
        var ip = RouteValue(context, "ip");
        _store.DeleteClient(ip);
        return WriteAsync(context, new DeletedResponse(ip), ApiJson.Web.DeletedResponse);
    }

    // Settings and diagnostics

    private Task GetSettings(HttpContext context) =>
        WriteAsync(context, _store.Settings, ApiJson.Web.Settings);

    private async Task UpdateSettings(HttpContext context)
    {
        var saved = _store.UpdateSettings(await ReadAsync(context, ApiJson.Web.Settings));
        _dns.Cache.Flush();
        await WriteAsync(context, saved, ApiJson.Web.Settings);
    }

    private Task FlushCache(HttpContext context)
    {
        _dns.Cache.Flush();
        return WriteAsync(context, new FlushedResponse(true), ApiJson.Web.FlushedResponse);
    }

    private async Task TestDomain(HttpContext context)
    {
        var body = await ReadAsync(context, ApiJson.Web.TestRequest);
        if (!DomainName.TryNormalize(body.Domain ?? "", out var domain))
        {
            throw new BadRequestException("invalid domain name");
        }
        var type = body.QType?.Trim().ToUpperInvariant() switch
        {
            "AAAA" => RecordType.AAAA,
            "TXT" => RecordType.TXT,
            "MX" => RecordType.MX,
            "CNAME" => RecordType.CNAME,
            "HTTPS" => RecordType.HTTPS,
            "NS" => RecordType.NS,
            "PTR" => RecordType.PTR,
            _ => RecordType.A,
        };
        await WriteAsync(
            context, await _dns.LookupTestAsync(domain, type, body.Resolve ?? false, context.RequestAborted),
            ApiJson.Web.TestLookupResult);
    }

    // Helpers

    private static Dictionary<string, string> NamesByIp(List<Client> clients) =>
        clients.ToDictionary(c => c.Ip, c => c.Name);

    private static string RouteValue(HttpContext context, string name) => (string)context.Request.RouteValues[name]!;

    private static async Task<T> ReadAsync<T>(HttpContext context, JsonTypeInfo<T> type) where T : class
    {
        try
        {
            return await JsonSerializer.DeserializeAsync(context.Request.Body, type, context.RequestAborted) ??
                throw new BadRequestException("invalid JSON request body");
        }
        catch (Exception e) when (e is JsonException or BadHttpRequestException)
        {
            throw new BadRequestException("invalid JSON request body");
        }
    }

    private static Task WriteAsync<T>(
        HttpContext context, T payload, JsonTypeInfo<T> type, int status = StatusCodes.Status200OK)
    {
        context.Response.StatusCode = status;
        return context.Response.WriteAsJsonAsync(payload, type, "application/json; charset=utf-8");
    }

    /// <summary>A request that cannot be processed. Its message is shown to the user.</summary>
    private sealed class BadRequestException(string message) : Exception(message);

    /// <summary>Leaves Ctrl+C and SIGTERM to Program, which has more than the web server to shut down.</summary>
    private sealed class ExternalLifetime : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
