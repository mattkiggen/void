using System.Net;
using VoidDns.Net;

namespace VoidDns.Tests;

public class NetTests
{
    [Theory]
    [InlineData("192.168.1.10", "192.168.1.10")]
    [InlineData("::ffff:192.168.1.10", "192.168.1.10")]
    [InlineData("FE80::1%en0", "fe80::1%en0")]
    [InlineData("2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111")]
    [InlineData("::", "::")]
    [InlineData("::1", "::1")]
    [InlineData("1::", "1::")]
    [InlineData("1:0:0:2:0:0:0:3", "1:0:0:2::3")]
    [InlineData("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7")]
    [InlineData("1", null)]
    [InlineData("1.2.3", null)]
    [InlineData("01.2.3.4", null)]
    [InlineData("1.2.3.256", null)]
    [InlineData("1.2.3.4.5", null)]
    [InlineData("[::1]:53", null)]
    [InlineData("fe80::1%", null)]
    [InlineData("not-an-ip", null)]
    [InlineData("", null)]
    public void NormalizesAddresses(string text, string? expected)
    {
        Assert.Equal(expected is not null, IpText.TryNormalize(text, out var normalized));
        Assert.Equal(expected ?? "", normalized);
    }

    [Fact]
    public void FormatsZonesByInterfaceName()
    {
        // Interface 1 is the loopback device on both macOS and Linux.
        var loopback = OperatingSystem.IsMacOS() ? "lo0" : "lo";
        Assert.Equal($"fe80::1%{loopback}", IpText.Format(new IPAddress(IPAddress.Parse("fe80::1").GetAddressBytes(), 1)));
    }

    [Theory]
    [InlineData(":53", "", "53")]
    [InlineData("1.2.3.4:53", "1.2.3.4", "53")]
    [InlineData("[::1]:53", "::1", "53")]
    [InlineData("::1", null, null)]
    [InlineData("host", null, null)]
    [InlineData("[::1]", null, null)]
    [InlineData("[::1]x:53", null, null)]
    public void SplitsHostAndPort(string address, string? host, string? port)
    {
        Assert.Equal(host is not null, HostPort.TrySplit(address, out var actualHost, out var actualPort));
        Assert.Equal((host ?? "", port ?? ""), (actualHost, actualPort));
    }
}
