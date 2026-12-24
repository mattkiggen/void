using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using VoidDns.Blocking;
using VoidDns.Blocklists;
using VoidDns.Protocol;
using VoidDns.Server;
using VoidDns.Storage;

namespace VoidDns.Tests;

public class DnsServerTests
{
    [Fact]
    public async Task ForwardsCachesBlocksAndPauses()
    {
        using var upstream = new MockUpstream();
        await using var fixture = new DnsFixture(upstreams: upstream.Address);
        fixture.Blocker.Rebuild(
            [new ManualRule { Id = "a1", Domain = "allowed.ads.test", Type = RuleType.Allow, Enabled = true }],
            [new ListData(
                new Blocklist { Id = "l1", Name = "TestList", Url = "", Enabled = true },
                new ParsedList([], ["ads.test"]))]);
        fixture.Dns.Start();
        var server = fixture.Dns.Address;

        // Forwarded, then served from the cache with the new ID.
        Assert.Equal(MockUpstream.AnswerIp, (await DnsClient.UdpAsync(server, 1, "example.com"))[^4..]);
        Assert.Equal(1, upstream.Hits);
        Assert.Equal(2, Packets.Header(await DnsClient.UdpAsync(server, 2, "example.com")).Id);
        Assert.Equal(1, upstream.Hits);

        // A flush makes the next query go upstream again, here over TCP.
        fixture.Dns.Cache.Flush();
        Assert.Equal(MockUpstream.AnswerIp, (await DnsClient.TcpAsync(server, 3, "example.com"))[^4..]);
        Assert.Equal(2, upstream.Hits);

        // Blocked.
        Assert.Equal(new byte[4], (await DnsClient.UdpAsync(server, 4, "tracker.ads.test"))[^4..]);
        Assert.Equal(new byte[16], (await DnsClient.UdpAsync(server, 5, "tracker.ads.test", RecordType.AAAA))[^16..]);
        var txt = Packets.Header(await DnsClient.UdpAsync(server, 6, "tracker.ads.test", RecordType.TXT));
        Assert.Equal((0, Rcode.Success), (txt.AnCount, txt.Rcode));
        fixture.Store.UpdateSettings(fixture.Store.Settings with { BlockMode = BlockMode.NxDomain });
        Assert.Equal(Rcode.NameError, Packets.Header(await DnsClient.UdpAsync(server, 7, "tracker.ads.test")).Rcode);

        // An allow rule and a pause both let blocked domains through.
        Assert.Equal(MockUpstream.AnswerIp, (await DnsClient.UdpAsync(server, 8, "allowed.ads.test"))[^4..]);
        fixture.Blocker.Pause(TimeSpan.FromMinutes(1));
        Assert.Equal(MockUpstream.AnswerIp, (await DnsClient.UdpAsync(server, 9, "tracker.ads.test"))[^4..]);

        // All of it was logged.
        Assert.Equal(9, fixture.Stats.GetSummary().TotalQueries);
        var logs = fixture.Stats.QueryLogs(20);
        Assert.Equal(9, logs.Count);
        Assert.All(logs, entry => Assert.Equal("127.0.0.1", entry.ClientIp));
    }

    [Fact]
    public async Task FailsOverFromASilentUpstream()
    {
        using var silent = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var good = new MockUpstream();
        await using var fixture = new DnsFixture(
            upstreams: [silent.Client.LocalEndPoint!.ToString()!, good.Address]);
        fixture.Dns.Start();

        var start = Stopwatch.GetTimestamp();
        var response = await DnsClient.UdpAsync(fixture.Dns.Address, 1, "hedged.example.com");
        Assert.Equal(MockUpstream.AnswerIp, response[^4..]);
        Assert.InRange(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 0, 800);
    }

    [Fact]
    public async Task CoalescesIdenticalQueries()
    {
        using var slow = new MockUpstream(delay: TimeSpan.FromMilliseconds(300));
        await using var fixture = new DnsFixture(upstreams: slow.Address);
        fixture.Dns.Start();

        await Task.WhenAll(Enumerable.Range(0x2000, 10).Select(async id =>
        {
            var response = await DnsClient.UdpAsync(fixture.Dns.Address, (ushort)id, "coalesce.example.com");
            Assert.Equal(id, Packets.Header(response).Id);
            Assert.Equal(MockUpstream.AnswerIp, response[^4..]);
        }));
        Assert.Equal(1, slow.Hits);
    }

    [Fact]
    public async Task AnswersServFailWhenTheUpstreamFails()
    {
        // Nothing listens on this port any more.
        string closed;
        using (var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            closed = socket.Client.LocalEndPoint!.ToString()!;
        }
        await using var fixture = new DnsFixture(upstreams: closed);
        fixture.Dns.Start();

        var header = Packets.Header(await DnsClient.UdpAsync(fixture.Dns.Address, 7, "example.com"));
        Assert.Equal((7, Rcode.ServerFailure), (header.Id, header.Rcode));
        var entry = Assert.Single(fixture.Stats.QueryLogs(10));
        Assert.Equal(("error", "upstream_error"), (entry.Status, entry.Reason));
        Assert.NotNull(entry.Source);
    }

    [Fact]
    public async Task ServesBothIPv4AndIPv6OnAWildcardAddress()
    {
        using var upstream = new MockUpstream();
        await using var fixture = new DnsFixture(":0", upstreams: upstream.Address);
        fixture.Dns.Start();
        var port = IPEndPoint.Parse(fixture.Dns.Address).Port;

        await DnsClient.UdpAsync($"127.0.0.1:{port}", 1, "four.test");
        await DnsClient.TcpAsync($"127.0.0.1:{port}", 2, "four.test");
        await DnsClient.UdpAsync($"[::1]:{port}", 3, "six.test");
        await DnsClient.TcpAsync($"[::1]:{port}", 4, "six.test");

        Assert.Equal(
            ["::1", "::1", "127.0.0.1", "127.0.0.1"], fixture.Stats.QueryLogs(10).Select(e => e.ClientIp));
    }

    [Fact]
    public async Task BindsASpecificAddressNextToAWildcardListener()
    {
        // Another daemon, such as mDNSResponder, holds the wildcard address on the same port.
        var any = new IPEndPoint(IPAddress.Any, 0);
        using var udp = DnsServer.Bind(any, SocketType.Dgram, ProtocolType.Udp);
        var port = ((IPEndPoint)udp.LocalEndPoint!).Port;
        using var tcp = DnsServer.Bind(new IPEndPoint(IPAddress.Any, port), SocketType.Stream, ProtocolType.Tcp);
        tcp.Listen();

        using var upstream = new MockUpstream();
        var address = $"127.0.0.1:{port}";
        await using var fixture = new DnsFixture(address, cache: false, upstream.Address);
        fixture.Dns.Start();

        Assert.Equal(1, Packets.Header(await DnsClient.UdpAsync(address, 0x3131, "udp.example.com")).AnCount);
        Assert.Equal(1, Packets.Header(await DnsClient.TcpAsync(address, 0x3232, "tcp.example.com")).AnCount);

        // The exact same address must still be refused.
        await using var duplicate = new DnsFixture(address);
        Assert.Throws<SocketException>(duplicate.Dns.Start);
    }

    [Theory]
    [InlineData(512, null, false)]
    [InlineData(3000, null, true)]
    [InlineData(3000, 1232, true)]
    [InlineData(3000, 4096, false)]
    [InlineData(12000, 65535, true)]
    public async Task FitsUdpRepliesToTheClientLimit(int size, int? ednsSize, bool truncated)
    {
        await using var fixture = new DnsFixture();
        fixture.Dns.Start();
        const string Domain = "large.example.com";
        var query = DnsMessage.BuildQuery(0x4242, Domain, RecordType.TXT);
        var answer = new byte[size];
        query.CopyTo(answer, 0);
        BinaryPrimitives.WriteUInt16BigEndian(answer.AsSpan(2), 0x8180);
        fixture.Dns.Cache.Set(new CacheKey(Domain, RecordType.TXT, DnsMessage.ClassIN), answer, 60);

        if (ednsSize is { } edns)
        {
            var opt = new byte[11];
            BinaryPrimitives.WriteUInt16BigEndian(opt.AsSpan(1), RecordType.OPT);
            BinaryPrimitives.WriteUInt16BigEndian(opt.AsSpan(3), (ushort)edns);
            BinaryPrimitives.WriteUInt32BigEndian(opt.AsSpan(5), 0x8000);
            query = [.. query, .. opt];
            query[11] = 1; // ARCOUNT=1
        }
        var response = await DnsClient.UdpAsync(fixture.Dns.Address, query);

        var header = Packets.Header(response);
        Assert.Equal((0x4242, truncated), (header.Id, header.Truncated));
        Assert.Equal(truncated ? query.Length : size, response.Length);
        if (truncated)
        {
            Assert.True(DnsMessage.TryParseQuery(response, out _, out _));
            Assert.Equal((1, 0), (header.QdCount, header.AnCount));
            // The TCP retry gets the full answer.
            Assert.Equal(size, (await DnsClient.TcpAsync(fixture.Dns.Address, 1, Domain, RecordType.TXT)).Length);
        }
    }
}

public class UpstreamClientTests
{
    private static readonly byte[] Query = DnsMessage.BuildQuery(0x1234, "failover.example.com", RecordType.A);

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task ResendsLostUdpPackets(int count)
    {
        var upstreams = Enumerable.Range(0, count).Select(_ => new MockUpstream(dropFirst: 1)).ToArray();
        var start = Stopwatch.GetTimestamp();
        await UpstreamClient.ForwardAsync(
            Query, [.. upstreams.Select(u => u.Address)], useTcp: false, TestContext.Current.CancellationToken);
        Assert.InRange(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 0, 1500);
        Assert.Equal(2, upstreams[0].Hits);
        Array.ForEach(upstreams, u => u.Dispose());
    }

    [Fact]
    public async Task HedgesASilentTcpUpstream()
    {
        using var silent = new SilentTcp();
        using var good = new MockUpstream();
        var start = Stopwatch.GetTimestamp();
        var reply = await UpstreamClient.ForwardAsync(
            Query, [silent.Address, good.Address], useTcp: true, TestContext.Current.CancellationToken);
        Assert.Equal(good.Address, reply.Upstream);
        Assert.InRange(Stopwatch.GetElapsedTime(start).TotalMilliseconds, 0, 1500);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GivesUpWhenAllUpstreamsAreSilent(bool useTcp)
    {
        using var first = new SilentTcp();
        using var second = new SilentTcp();
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        string[] upstreams = useTcp ? [first.Address, second.Address] : [udp.Client.LocalEndPoint!.ToString()!];

        var start = Stopwatch.GetTimestamp();
        await Assert.ThrowsAsync<TimeoutException>(
            () => UpstreamClient.ForwardAsync(Query, upstreams, useTcp, TestContext.Current.CancellationToken));
        Assert.True(Stopwatch.GetElapsedTime(start) < UpstreamClient.Timeout + TimeSpan.FromSeconds(1));
    }

    /// <summary>Accepts connections through the listen backlog but never replies.</summary>
    private sealed class SilentTcp : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);

        public SilentTcp() => _listener.Start();

        public string Address => _listener.LocalEndpoint.ToString()!;

        public void Dispose() => _listener.Dispose();
    }
}
