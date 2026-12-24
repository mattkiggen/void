using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace VoidDns.Net;

/// <summary>
/// Strict IP address parsing and canonical formatting. <see cref="IPAddress.TryParse(string, out IPAddress)"/>
/// also accepts shorthand such as "1", and replaces interface names in IPv6 zones with numbers.
/// </summary>
internal static partial class IpText
{
    public static bool IsAddress(string text) => TryNormalize(text, out _);

    /// <summary>
    /// Parses an address and returns its canonical text (RFC 5952). IPv4-mapped IPv6
    /// addresses become plain IPv4, and zones are kept as written.
    /// </summary>
    public static bool TryNormalize(string text, out string normalized)
    {
        normalized = "";
        if (!text.Contains(':'))
        {
            if (!IsStrictIPv4(text))
            {
                return false;
            }
            normalized = text;
            return true;
        }

        var zone = "";
        var percent = text.IndexOf('%');
        if (percent >= 0)
        {
            zone = text[(percent + 1)..];
            text = text[..percent];
            if (zone.Length == 0)
            {
                return false;
            }
        }

        if (text.AsSpan().ContainsAnyExcept("0123456789abcdefABCDEF:.") ||
            !IPAddress.TryParse(text, out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }
        normalized = Format(ip, zone);
        return true;
    }

    /// <summary>Formats a socket peer address the way it appears in query logs.</summary>
    public static string Format(IPAddress ip)
    {
        var zone = ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0
            ? ZoneName((uint)ip.ScopeId)
            : "";
        return Format(ip, zone);
    }

    private static string Format(IPAddress ip, string zone)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return ip.ToString();
        }
        if (ip.IsIPv4MappedToIPv6)
        {
            return ip.MapToIPv4().ToString();
        }

        Span<byte> bytes = stackalloc byte[16];
        ip.TryWriteBytes(bytes, out _);
        Span<ushort> groups = stackalloc ushort[8];
        for (var i = 0; i < 8; i++)
        {
            groups[i] = (ushort)((bytes[i * 2] << 8) | bytes[(i * 2) + 1]);
        }

        // Find the longest run of two or more zero groups to shorten to "::".
        var (zeroStart, zeroEnd) = (-1, -1);
        for (var i = 0; i < 8; i++)
        {
            var end = i;
            while (end < 8 && groups[end] == 0)
            {
                end++;
            }
            if (end - i >= 2 && end - i > zeroEnd - zeroStart)
            {
                (zeroStart, zeroEnd) = (i, end);
            }
            i = Math.Max(i, end);
        }

        var sb = new StringBuilder(45);
        for (var i = 0; i < 8; i++)
        {
            if (i == zeroStart)
            {
                sb.Append("::");
                i = zeroEnd - 1;
                continue;
            }
            if (i > 0 && i != zeroEnd)
            {
                sb.Append(':');
            }
            sb.Append(CultureInfo.InvariantCulture, $"{groups[i]:x}");
        }
        return zone.Length == 0 ? sb.ToString() : sb.Append('%').Append(zone).ToString();
    }

    private static bool IsStrictIPv4(string text)
    {
        var octets = 0;
        foreach (var range in text.AsSpan().Split('.'))
        {
            var part = text.AsSpan(range);
            if (++octets > 4 || part.Length is 0 or > 3 || (part.Length > 1 && part[0] == '0') ||
                part.ContainsAnyExceptInRange('0', '9') ||
                int.Parse(part, CultureInfo.InvariantCulture) > 255)
            {
                return false;
            }
        }
        return octets == 4;
    }

    private static string ZoneName(uint index)
    {
        if (!OperatingSystem.IsWindows())
        {
            Span<byte> name = stackalloc byte[64]; // IF_NAMESIZE is 16 on macOS and Linux.
            name.Clear();
            if (IfIndexToName(index, ref MemoryMarshal.GetReference(name)) != 0)
            {
                return Encoding.UTF8.GetString(name[..name.IndexOf((byte)0)]);
            }
        }
        return index.ToString(CultureInfo.InvariantCulture);
    }

    [LibraryImport("libc", EntryPoint = "if_indextoname")]
    private static partial nint IfIndexToName(uint index, ref byte name);
}
