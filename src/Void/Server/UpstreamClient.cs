using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using VoidDns.Net;
using VoidDns.Protocol;

namespace VoidDns.Server;

internal sealed record UpstreamReply(byte[] Response, string Upstream);

/// <summary>Forwards queries to upstream DNS servers.</summary>
internal static class UpstreamClient
{
    public const int UdpBufferSize = 4096;
    public static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(2500);

    private static readonly TimeSpan HedgeDelay = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan UdpResendInterval = TimeSpan.FromMilliseconds(500);

    public static Task<UpstreamReply> ForwardAsync(
        ReadOnlyMemory<byte> query, IReadOnlyList<string> upstreams, bool useTcp, CancellationToken ct = default) =>
        useTcp
            ? ForwardHedgedAsync(query, upstreams, QueryTcpAsync, ct)
            : ForwardHedgedAsync(query, upstreams, QueryUdpAsync, ct);

    private delegate Task<byte[]> QueryFunc(ReadOnlyMemory<byte> query, string upstream, CancellationToken ct);

    /// <summary>
    /// Queries upstreams in order, starting the next one whenever one fails or <see cref="HedgeDelay"/>
    /// passes, and returns the first response. The whole attempt is limited by <see cref="Timeout"/>.
    /// </summary>
    private static async Task<UpstreamReply> ForwardHedgedAsync(
        ReadOnlyMemory<byte> query, IReadOnlyList<string> upstreams, QueryFunc send, CancellationToken ct)
    {
        if (upstreams.Count == 0)
        {
            throw new InvalidOperationException("no upstream DNS servers configured");
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(Timeout);
        var pending = new List<Task<UpstreamReply>>(upstreams.Count);
        var next = 0;
        Exception? lastError = null;
        try
        {
            while (true)
            {
                if (next < upstreams.Count)
                {
                    pending.Add(SendAsync(upstreams[next++]));
                }
                else if (pending.Count == 0)
                {
                    break;
                }

                var firstReply = Task.WhenAny(pending);
                if (next < upstreams.Count &&
                    await Task.WhenAny(firstReply, Task.Delay(HedgeDelay, cts.Token)) != firstReply &&
                    !cts.IsCancellationRequested)
                {
                    continue; // Too slow: start the next upstream as well.
                }

                var finished = await firstReply;
                pending.Remove(finished);
                try
                {
                    return await finished;
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception e)
                {
                    lastError = e;
                }
            }
        }
        finally
        {
            // Leave no upstream query running once the answer is known.
            await cts.CancelAsync();
            await ((Task)Task.WhenAll(pending)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        throw lastError ?? new TimeoutException($"upstream query timed out after {Timeout.TotalSeconds}s");

        async Task<UpstreamReply> SendAsync(string upstream) =>
            new(await send(query, upstream, cts.Token), upstream);
    }

    /// <summary>
    /// Sends the query and repeats it every <see cref="UdpResendInterval"/> until a response arrives, so that
    /// one lost packet does not fail the lookup.
    /// </summary>
    private static async Task<byte[]> QueryUdpAsync(ReadOnlyMemory<byte> query, string upstream, CancellationToken ct)
    {
        using var socket = await ConnectAsync(upstream, SocketType.Dgram, ProtocolType.Udp, ct);
        var buffer = new byte[UdpBufferSize];

        // Resends share one receive, so a late reply to an earlier send still counts.
        await socket.SendAsync(query, ct);
        var receive = socket.ReceiveAsync(buffer.AsMemory(), ct).AsTask();
        while (await Task.WhenAny(receive, Task.Delay(UdpResendInterval, ct)) != receive)
        {
            ct.ThrowIfCancellationRequested();
            await socket.SendAsync(query, ct);
        }

        var length = await receive;
        return length >= DnsHeader.Size
            ? buffer[..length]
            : throw new InvalidDataException("dns packet shorter than 12 bytes");
    }

    private static async Task<byte[]> QueryTcpAsync(ReadOnlyMemory<byte> query, string upstream, CancellationToken ct)
    {
        using var socket = await ConnectAsync(upstream, SocketType.Stream, ProtocolType.Tcp, ct);
        await using var stream = new NetworkStream(socket);
        await TcpFrame.WriteAsync(stream, query, ct);
        return await TcpFrame.ReadAsync(stream, ct) ?? throw new InvalidDataException("truncated dns packet");
    }

    private static async Task<Socket> ConnectAsync(
        string upstream, SocketType socketType, ProtocolType protocol, CancellationToken ct)
    {
        var (addresses, port) = await HostPort.ResolveAsync(upstream, ct);
        for (var i = 0; ; i++)
        {
            if (i == addresses.Length)
            {
                throw new SocketException((int)SocketError.HostNotFound);
            }
            var socket = new Socket(addresses[i].AddressFamily, socketType, protocol);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(addresses[i], port), ct);
                return socket;
            }
            catch (SocketException) when (i < addresses.Length - 1)
            {
                socket.Dispose();
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    }
}

/// <summary>DNS messages over TCP, which carry a two-byte length prefix.</summary>
internal static class TcpFrame
{
    /// <summary>Reads one message, or returns null if its length is too small to be one.</summary>
    public static async Task<byte[]?> ReadAsync(Stream stream, CancellationToken ct)
    {
        var prefix = new byte[2];
        await stream.ReadExactlyAsync(prefix, ct);
        var length = BinaryPrimitives.ReadUInt16BigEndian(prefix);
        if (length < DnsHeader.Size)
        {
            return null;
        }
        var message = new byte[length];
        await stream.ReadExactlyAsync(message, ct);
        return message;
    }

    public static async Task WriteAsync(Stream stream, ReadOnlyMemory<byte> message, CancellationToken ct)
    {
        var frame = new byte[2 + message.Length];
        BinaryPrimitives.WriteUInt16BigEndian(frame, checked((ushort)message.Length));
        message.CopyTo(frame.AsMemory(2));
        await stream.WriteAsync(frame, ct);
    }
}
