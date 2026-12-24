using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace VoidDns.Net;

/// <summary>Splits, joins and resolves "host:port" addresses, with IPv6 hosts in brackets.</summary>
internal static class HostPort
{
    public static string Join(string host, string port) =>
        host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";

    public static bool TrySplit(string address, out string host, out string port)
    {
        host = port = "";
        var colon = address.LastIndexOf(':');
        if (colon < 0)
        {
            return false;
        }

        string candidate;
        if (address[0] == '[')
        {
            if (address.IndexOf(']') != colon - 1)
            {
                return false;
            }
            candidate = address[1..(colon - 1)];
        }
        else
        {
            candidate = address[..colon];
            if (candidate.Contains(':'))
            {
                return false;
            }
        }

        var candidatePort = address[(colon + 1)..];
        if (candidate.AsSpan().ContainsAny('[', ']') || candidatePort.AsSpan().ContainsAny('[', ']'))
        {
            return false;
        }
        (host, port) = (candidate, candidatePort);
        return true;
    }

    /// <summary>
    /// Resolves a listen address. An empty or unspecified host means every interface, IPv4 and IPv6.
    /// </summary>
    public static IPEndPoint ResolveListen(string address)
    {
        var (host, port) = SplitWithPort(address);
        if (host.Length == 0)
        {
            return new IPEndPoint(AnyAddress, port);
        }
        if (!IPAddress.TryParse(host, out var ip))
        {
            var found = Dns.GetHostAddresses(host);
            ip = Array.Find(found, a => a.AddressFamily == AddressFamily.InterNetwork) ??
                found.FirstOrDefault() ??
                throw new FormatException($"address {address}: no such host");
        }
        return new IPEndPoint(IsAny(ip) ? AnyAddress : ip, port);
    }

    /// <summary>Resolves an address to connect to, returning every IP of its host.</summary>
    public static async ValueTask<(IPAddress[] Addresses, int Port)> ResolveAsync(string address, CancellationToken ct)
    {
        var (host, port) = SplitWithPort(address);
        return IPAddress.TryParse(host, out var ip)
            ? ([ip], port)
            : (await Dns.GetHostAddressesAsync(host, ct), port);
    }

    public static bool IsAny(IPAddress ip) => ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any);

    private static IPAddress AnyAddress => Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any;

    private static (string Host, int Port) SplitWithPort(string address) =>
        TrySplit(address, out var host, out var port) &&
        ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            ? (host, number)
            : throw new FormatException($"address {address}: expected host:port");
}
