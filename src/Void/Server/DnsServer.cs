using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;
using VoidDns.Blocking;
using VoidDns.Net;
using VoidDns.Protocol;
using VoidDns.Stats;
using VoidDns.Storage;

namespace VoidDns.Server;

/// <summary>The outcome of a diagnostic lookup.</summary>
internal sealed record TestLookupResult
{
    public required string Domain { get; init; }

    [JsonPropertyName("qtype")]
    public required string QType { get; init; }

    public Decision Decision { get; init; }
    public bool Resolved { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Status { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Rcode { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public ushort AnswerCount { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? UpstreamUsed { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public double DurationMs { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ResolveError { get; init; }
}

/// <summary>Serves DNS over UDP and TCP, applying blocking rules, caching and upstream forwarding.</summary>
internal sealed class DnsServer(string address, Store store, Blocker blocker, StatsCollector stats) : IAsyncDisposable
{
    private const int MaxConcurrentQueries = 512;
    private static readonly TimeSpan TcpClientTimeout = TimeSpan.FromSeconds(5);

    private readonly SemaphoreSlim _slots = new(MaxConcurrentQueries);
    private readonly Lock _lock = new(); // Guards _flights and _stopping.
    private readonly Dictionary<FlightKey, Task<Flight>> _flights = [];
    private Socket? _udp;
    private Socket? _tcp;
    private Task _loops = Task.CompletedTask;
    private Task? _stopping;

    public DnsCache Cache { get; } = new();

    /// <summary>The address in use, which has the actual port once <see cref="Start"/> returns.</summary>
    public string Address { get; private set; } = address;

    /// <summary>Binds the UDP and TCP listeners and starts serving in the background.</summary>
    public void Start()
    {
        var endpoint = HostPort.ResolveListen(Address);
        _udp = Bind(endpoint, SocketType.Dgram, ProtocolType.Udp);
        // If port 0 was requested, TCP has to use the port that UDP was given.
        var bound = (IPEndPoint)_udp.LocalEndPoint!;
        try
        {
            _tcp = Bind(bound, SocketType.Stream, ProtocolType.Tcp);
            _tcp.Listen();
        }
        catch
        {
            _tcp?.Dispose();
            _udp.Dispose();
            throw;
        }
        Address = bound.ToString();
        _loops = Task.WhenAll(ServeUdpAsync(_udp), ServeTcpAsync(_tcp));
    }

    /// <summary>Closes the listeners and waits for active queries to finish.</summary>
    public ValueTask DisposeAsync()
    {
        lock (_lock)
        {
            return new ValueTask(_stopping ??= StopAsync());
        }
    }

    /// <summary>Evaluates a domain against the blocker and, if asked, also resolves it.</summary>
    public async Task<TestLookupResult> LookupTestAsync(
        string domain, ushort type, bool resolve, CancellationToken ct = default)
    {
        var decision = blocker.Check(domain);
        var result = new TestLookupResult
        {
            Domain = domain,
            QType = RecordType.Name(type),
            Decision = decision,
        };
        if (!resolve)
        {
            return result;
        }

        var start = Stopwatch.GetTimestamp();
        var query = DnsMessage.BuildQuery(0xA1B2, domain, type);
        DnsMessage.TryParseQuery(query, out var header, out var questions);
        var question = questions[0];
        var settings = store.Settings;

        if (decision.Blocked)
        {
            return Resolved(
                DnsMessage.BuildBlockedResponse(header, question, settings.BlockMode!), QueryStatus.Blocked);
        }
        if (settings.CacheEnabled && Cache.TryGet(KeyFor(question), header.Id, out var cached))
        {
            return Resolved(cached, QueryStatus.Cached);
        }
        try
        {
            var reply = await UpstreamClient.ForwardAsync(query, settings.Upstreams!, useTcp: false, ct);
            return Resolved(reply.Response, QueryStatus.Allowed) with { UpstreamUsed = reply.Upstream };
        }
        catch (Exception e)
        {
            return result with
            {
                Status = QueryStatus.Error,
                ResolveError = e.Message,
                DurationMs = ElapsedMs(start),
            };
        }

        TestLookupResult Resolved(byte[] response, string status)
        {
            DnsHeader.TryParse(response, out var reply);
            return result with
            {
                Resolved = true,
                Status = status,
                Rcode = Protocol.Rcode.Name(reply.Rcode),
                AnswerCount = reply.AnCount,
                DurationMs = ElapsedMs(start),
            };
        }
    }

    /// <summary>
    /// Creates a bound socket with SO_REUSEADDR, so Void can bind a specific LAN IP even when another process,
    /// such as macOS mDNSResponder started by Colima, holds the wildcard address. Binding the exact same
    /// address twice still fails.
    /// </summary>
    internal static Socket Bind(IPEndPoint endpoint, SocketType socketType, ProtocolType protocol)
    {
        var socket = new Socket(endpoint.AddressFamily, socketType, protocol);
        try
        {
            if (endpoint.Address.Equals(IPAddress.IPv6Any))
            {
                socket.DualMode = true;
            }
            // SocketOptionName.ReuseAddress would also set SO_REUSEPORT, which permits duplicate binds.
            if (OperatingSystem.IsMacOS())
            {
                socket.SetRawSocketOption(0xFFFF, 0x0004, BitConverter.GetBytes(1));
            }
            else if (OperatingSystem.IsLinux())
            {
                socket.SetRawSocketOption(1, 2, BitConverter.GetBytes(1));
            }
            socket.Bind(endpoint);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private async Task StopAsync()
    {
        _udp?.Dispose();
        _tcp?.Dispose();
        await _loops;
        // Every active query holds a slot, so taking them all means that none are left.
        for (var i = 0; i < MaxConcurrentQueries; i++)
        {
            await _slots.WaitAsync();
        }
    }

    private async Task ServeUdpAsync(Socket socket)
    {
        await Task.Yield();
        var anyPeer = new IPEndPoint(
            socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        var buffer = new byte[UpstreamClient.UdpBufferSize];
        while (true)
        {
            SocketReceiveFromResult received;
            try
            {
                received = await socket.ReceiveFromAsync(buffer.AsMemory(), anyPeer);
            }
            catch (Exception e) when (IsClosed(e))
            {
                return;
            }
            catch (SocketException)
            {
                continue;
            }

            var query = buffer.AsSpan(0, received.ReceivedBytes).ToArray();
            var peer = (IPEndPoint)received.RemoteEndPoint;
            if (_slots.Wait(0))
            {
                _ = AnswerUdpAsync(socket, query, peer);
            }
            else
            {
                // Overloaded: fail fast instead of queueing.
                await SendUdpAsync(socket, DnsMessage.BuildServFail(query), peer);
            }
        }
    }

    private async Task AnswerUdpAsync(Socket socket, byte[] query, IPEndPoint peer)
    {
        try
        {
            var response = await HandleQueryAsync(query, IpText.Format(peer.Address), useTcp: false);
            // Cached and shared replies may be larger than this client accepts.
            await SendUdpAsync(socket, DnsMessage.FitUdp(query, response, UpstreamClient.UdpBufferSize), peer);
        }
        catch (Exception e)
        {
            Log.Write($"dns: udp query from {peer}: {e.Message}");
        }
        finally
        {
            _slots.Release();
        }
    }

    private static async ValueTask SendUdpAsync(Socket socket, byte[] response, IPEndPoint peer)
    {
        if (response.Length == 0)
        {
            return;
        }
        try
        {
            await socket.SendToAsync(response, peer);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // The client is unreachable, or the server is stopping.
        }
    }

    private async Task ServeTcpAsync(Socket listener)
    {
        await Task.Yield();
        while (true)
        {
            Socket client;
            try
            {
                client = await listener.AcceptAsync();
            }
            catch (Exception e) when (IsClosed(e))
            {
                return;
            }
            catch (SocketException)
            {
                continue;
            }

            if (_slots.Wait(0))
            {
                _ = AnswerTcpAsync(client);
            }
            else
            {
                client.Dispose();
            }
        }
    }

    private async Task AnswerTcpAsync(Socket client)
    {
        try
        {
            await using var stream = new NetworkStream(client, ownsSocket: true);
            var peer = (IPEndPoint)client.RemoteEndPoint!;
            byte[]? query;
            using (var readTimeout = new CancellationTokenSource(TcpClientTimeout))
            {
                query = await TcpFrame.ReadAsync(stream, readTimeout.Token);
            }
            if (query is null)
            {
                return;
            }

            var response = await HandleQueryAsync(query, IpText.Format(peer.Address), useTcp: true);
            using var writeTimeout = new CancellationTokenSource(TcpClientTimeout);
            await TcpFrame.WriteAsync(stream, response, writeTimeout.Token);
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException)
        {
            // The client went away or was too slow.
        }
        catch (Exception e)
        {
            Log.Write($"dns: tcp query: {e.Message}");
        }
        finally
        {
            client.Dispose();
            _slots.Release();
        }
    }

    private async Task<byte[]> HandleQueryAsync(byte[] packet, string clientIp, bool useTcp)
    {
        var start = Stopwatch.GetTimestamp();
        if (!DnsMessage.TryParseQuery(packet, out var header, out var questions) || questions.Count == 0)
        {
            return DnsMessage.BuildServFail(packet);
        }

        var question = questions[0];
        var settings = store.Settings;
        var decision = blocker.Check(question.Name);
        if (decision.Blocked)
        {
            Record(QueryStatus.Blocked, decision.Reason, decision.Source);
            return DnsMessage.BuildBlockedResponse(header, question, settings.BlockMode!);
        }
        if (settings.CacheEnabled && Cache.TryGet(KeyFor(question), header.Id, out var cached))
        {
            Record(QueryStatus.Cached, "cache");
            return cached;
        }

        var (reply, error) = settings.CacheEnabled
            ? await ForwardSharedAsync(packet, header.Id, KeyFor(question), settings.Upstreams!, useTcp)
            : await ForwardAsync(packet, settings.Upstreams!, useTcp);
        if (reply is null)
        {
            Record(QueryStatus.Error, "upstream_error", error);
            return DnsMessage.BuildServFail(packet);
        }
        Record(QueryStatus.Allowed, decision.Reason, reply.Upstream);
        return reply.Response;

        void Record(string status, string reason, string? source = null) => stats.Record(new QueryEntry
        {
            ClientIp = clientIp,
            Domain = question.Name,
            QType = RecordType.Name(question.Type),
            Status = status,
            Reason = reason,
            Source = source,
            DurationMs = ElapsedMs(start),
        });
    }

    /// <summary>
    /// Forwards a query and caches the reply. Identical queries that arrive meanwhile wait for that reply
    /// instead of asking the upstream again.
    /// </summary>
    private async Task<Flight> ForwardSharedAsync(
        byte[] packet, ushort id, CacheKey key, IReadOnlyList<string> upstreams, bool useTcp)
    {
        var flightKey = new FlightKey(key, useTcp);
        TaskCompletionSource<Flight>? own = null;
        Task<Flight>? flight;
        lock (_lock)
        {
            if (!_flights.TryGetValue(flightKey, out flight))
            {
                own = new TaskCompletionSource<Flight>(TaskCreationOptions.RunContinuationsAsynchronously);
                _flights[flightKey] = own.Task;
            }
        }

        if (own is null)
        {
            var shared = await flight!;
            return shared.Reply is { } reply
                ? new Flight(reply with { Response = DnsMessage.WithTransactionId(reply.Response, id) }, null)
                : shared;
        }

        var result = await ForwardAsync(packet, upstreams, useTcp);
        if (result.Reply is { } fresh &&
            DnsMessage.TryGetCacheInfo(fresh.Response, out var info) &&
            info is { Truncated: false, MinTtl: > 0, Rcode: Rcode.Success or Rcode.NameError })
        {
            Cache.Set(key, fresh.Response, info.MinTtl);
        }
        lock (_lock)
        {
            _flights.Remove(flightKey);
        }
        own.SetResult(result);
        return result;
    }

    private static async Task<Flight> ForwardAsync(byte[] packet, IReadOnlyList<string> upstreams, bool useTcp)
    {
        try
        {
            return new Flight(await UpstreamClient.ForwardAsync(packet, upstreams, useTcp), null);
        }
        catch (Exception e)
        {
            return new Flight(null, e.Message);
        }
    }

    private static CacheKey KeyFor(in DnsQuestion question) => new(question.Name, question.Type, question.Class);

    private static double ElapsedMs(long start) =>
        Math.Floor(Stopwatch.GetElapsedTime(start).TotalMicroseconds) / 1000;

    private static bool IsClosed(Exception e) =>
        e is ObjectDisposedException or SocketException { SocketErrorCode: SocketError.OperationAborted };

    private readonly record struct FlightKey(CacheKey Query, bool UseTcp);

    /// <summary>A forwarding result: a reply, or the reason there is none.</summary>
    private readonly record struct Flight(UpstreamReply? Reply, string? Error);
}
