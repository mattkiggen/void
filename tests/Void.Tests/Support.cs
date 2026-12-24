using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using VoidDns.Blocking;
using VoidDns.Protocol;
using VoidDns.Server;
using VoidDns.Stats;
using VoidDns.Storage;

namespace VoidDns.Tests;

/// <summary>A directory that is deleted after the test.</summary>
internal sealed class TempDir : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("void-test-").FullName;

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose() => Directory.Delete(Path, recursive: true);
}

/// <summary>A DNS server with its own store, blocker and stats, on a free port.</summary>
internal sealed class DnsFixture : IAsyncDisposable
{
    private readonly TempDir _dir = new();

    public DnsFixture(string address = "127.0.0.1:0", bool cache = true, params string[] upstreams)
    {
        Store = new Store(_dir.Path);
        Stats = new StatsCollector(Store.Database);
        Dns = new DnsServer(address, Store, Blocker, Stats);
        if (upstreams.Length > 0)
        {
            Store.UpdateSettings(Settings.Default with { Upstreams = upstreams, CacheEnabled = cache });
        }
    }

    public Store Store { get; }
    public Blocker Blocker { get; } = new();
    public StatsCollector Stats { get; }
    public DnsServer Dns { get; }

    public async ValueTask DisposeAsync()
    {
        await Dns.DisposeAsync();
        Stats.Dispose();
        Store.Dispose();
        _dir.Dispose();
    }
}

/// <summary>An upstream DNS server that answers every query with one A record.</summary>
internal sealed class MockUpstream : IDisposable
{
    private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
    private readonly TcpListener _tcp;
    private readonly int _dropFirst;
    private readonly TimeSpan _delay;
    private int _hits;

    public MockUpstream(int dropFirst = 0, TimeSpan delay = default)
    {
        (_dropFirst, _delay) = (dropFirst, delay);
        var endpoint = (IPEndPoint)_udp.Client.LocalEndPoint!;
        Address = endpoint.ToString();
        _tcp = new TcpListener(endpoint);
        _tcp.Start();
        _ = ServeUdpAsync();
        _ = ServeTcpAsync();
    }

    public static byte[] AnswerIp => [93, 184, 216, 34];

    public string Address { get; }
    public int Hits => Volatile.Read(ref _hits);

    public void Dispose()
    {
        _udp.Dispose();
        _tcp.Dispose();
    }

    private async Task ServeUdpAsync()
    {
        while (true)
        {
            UdpReceiveResult received;
            try
            {
                received = await _udp.ReceiveAsync();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                return;
            }
            if (Interlocked.Increment(ref _hits) > _dropFirst)
            {
                _ = ReplyAsync(received);
            }
        }

        async Task ReplyAsync(UdpReceiveResult received)
        {
            await Task.Delay(_delay);
            await _udp.SendAsync(Reply(received.Buffer), received.RemoteEndPoint);
        }
    }

    private async Task ServeTcpAsync()
    {
        try
        {
            while (true)
            {
                using var client = await _tcp.AcceptTcpClientAsync();
                Interlocked.Increment(ref _hits);
                var query = await TcpFrame.ReadAsync(client.GetStream(), CancellationToken.None);
                await TcpFrame.WriteAsync(client.GetStream(), Reply(query!), CancellationToken.None);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException)
        {
            // Stopped.
        }
    }

    private static byte[] Reply(byte[] query) => Packets.WithAnswers(query, 120);
}

internal static class Packets
{
    /// <summary>Turns a query into a response with one A record per TTL.</summary>
    public static byte[] WithAnswers(byte[] query, params uint[] ttls)
    {
        var response = new List<byte>(query);
        foreach (var ttl in ttls)
        {
            var record = new byte[16];
            BinaryPrimitives.WriteUInt16BigEndian(record, 0xC00C);
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(2), RecordType.A);
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(4), DnsMessage.ClassIN);
            BinaryPrimitives.WriteUInt32BigEndian(record.AsSpan(6), ttl);
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(10), 4);
            MockUpstream.AnswerIp.CopyTo(record, 12);
            response.AddRange(record);
        }
        var packet = response.ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6), (ushort)ttls.Length);
        return packet;
    }

    public static DnsHeader Header(byte[] packet)
    {
        Assert.True(DnsHeader.TryParse(packet, out var header));
        return header;
    }
}

internal static class DnsClient
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(4);

    public static Task<byte[]> UdpAsync(string server, ushort id, string domain, ushort type = RecordType.A) =>
        UdpAsync(server, DnsMessage.BuildQuery(id, domain, type));

    public static async Task<byte[]> UdpAsync(string server, byte[] query)
    {
        using var cts = new CancellationTokenSource(Timeout);
        using var client = new UdpClient(IPEndPoint.Parse(server).AddressFamily);
        client.Connect(IPEndPoint.Parse(server));
        await client.SendAsync(query, cts.Token);
        return (await client.ReceiveAsync(cts.Token)).Buffer;
    }

    public static async Task<byte[]> TcpAsync(string server, ushort id, string domain, ushort type = RecordType.A)
    {
        using var cts = new CancellationTokenSource(Timeout);
        using var client = new TcpClient();
        await client.ConnectAsync(IPEndPoint.Parse(server), cts.Token);
        await TcpFrame.WriteAsync(client.GetStream(), DnsMessage.BuildQuery(id, domain, type), cts.Token);
        return (await TcpFrame.ReadAsync(client.GetStream(), cts.Token))!;
    }
}
