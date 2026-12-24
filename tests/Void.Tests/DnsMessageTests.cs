using System.Buffers.Binary;
using VoidDns.Protocol;

namespace VoidDns.Tests;

public class DnsMessageTests
{
    [Fact]
    public void BuildsAndParsesQueries()
    {
        var packet = DnsMessage.BuildQuery(0x1234, "Ads.Example.COM.", RecordType.A);

        Assert.True(DnsMessage.TryParseQuery(packet, out var header, out var questions));
        Assert.Equal(0x1234, header.Id);
        Assert.True(header.RecursionDesired);
        var question = Assert.Single(questions);
        Assert.Equal("ads.example.com", question.Name);
        Assert.Equal((RecordType.A, DnsMessage.ClassIN), (question.Type, question.Class));
    }

    [Fact]
    public void EnforcesNameLengthLimits()
    {
        var label = new string('a', 63);
        var longest = $"{label}.{label}.{label}.{new string('a', 61)}"; // 255 bytes on the wire.
        Assert.True(DnsMessage.TryParseQuery(DnsMessage.BuildQuery(1, longest, RecordType.A), out _, out var questions));
        Assert.Equal(longest, questions[0].Name);
        Assert.Throws<FormatException>(() => DnsMessage.BuildQuery(1, $"{longest}a", RecordType.A));
        Assert.Throws<FormatException>(() => DnsMessage.BuildQuery(1, $"{label}a.test", RecordType.A));
        Assert.Throws<FormatException>(() => DnsMessage.BuildQuery(1, "a..test", RecordType.A));
    }

    [Fact]
    public void ParsesCompressedNames()
    {
        byte[] packet =
        [
            0xCA, 0xFE, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0,
            3, .. "sub"u8, 7, .. "example"u8, 3, .. "com"u8, 0, 0, 1, 0, 1,
            0xC0, 16, 0, 28, 0, 1, // Points at "example.com" above.
        ];

        Assert.True(DnsMessage.TryParseQuery(packet, out _, out var questions));
        Assert.Equal(["sub.example.com", "example.com"], questions.Select(q => q.Name));
        Assert.Equal(RecordType.AAAA, questions[1].Type);
    }

    [Fact]
    public void RejectsMalformedPackets()
    {
        byte[] pointerLoop = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 0, 0, 0];
        Assert.False(DnsMessage.TryParseQuery(pointerLoop, out _, out _));
        Assert.False(DnsMessage.TryParseQuery(new byte[] { 1, 2, 3 }, out _, out _));
        Assert.Empty(DnsMessage.BuildServFail(new byte[] { 1, 2, 3 }));

        // Every truncation of a valid packet must fail cleanly, never throw.
        var query = DnsMessage.BuildQuery(1, "example.com", RecordType.A);
        for (var length = 0; length < query.Length; length++)
        {
            Assert.False(DnsMessage.TryParseQuery(query.AsMemory(0, length), out _, out _));
        }

        // Random bytes must not throw either.
        var random = new Random(42);
        for (var i = 0; i < 20_000; i++)
        {
            var junk = new byte[random.Next(0, 80)];
            random.NextBytes(junk);
            DnsMessage.TryParseQuery(junk, out _, out _);
            DnsMessage.TryGetCacheInfo(junk, out _);
            DnsMessage.BuildServFail(junk);
            DnsMessage.FitUdp(junk, new byte[600], 4096);
        }
    }

    [Theory]
    [InlineData(RecordType.A, BlockMode.Null, Rcode.Success, 4)]
    [InlineData(RecordType.AAAA, BlockMode.Null, Rcode.Success, 16)]
    [InlineData(RecordType.HTTPS, BlockMode.Null, Rcode.Success, 0)]
    [InlineData(RecordType.A, BlockMode.NxDomain, Rcode.NameError, 0)]
    public void BuildsBlockedResponses(ushort type, string mode, byte rcode, int addressLength)
    {
        var query = DnsMessage.BuildQuery(0x4242, "tracker.test", type);
        DnsMessage.TryParseQuery(query, out var request, out var questions);

        var response = DnsMessage.BuildBlockedResponse(request, questions[0], mode);

        var header = Packets.Header(response);
        Assert.True(header.IsResponse);
        Assert.Equal((ushort)0x4242, header.Id);
        Assert.Equal(rcode, header.Rcode);
        Assert.Equal(addressLength > 0 ? 1 : 0, header.AnCount);
        Assert.Equal(query.Length + (addressLength > 0 ? 12 + addressLength : 0), response.Length);
        Assert.Equal(new byte[addressLength], response[^addressLength..]);
    }

    [Fact]
    public void ReadsCacheInfoAndReplacesIds()
    {
        var response = Packets.WithAnswers(DnsMessage.BuildQuery(0x1111, "example.com", RecordType.A), 120, 45);

        Assert.True(DnsMessage.TryGetCacheInfo(response, out var info));
        Assert.Equal(new CacheInfo(Rcode.Success, false, 45), info);

        var copy = DnsMessage.WithTransactionId(response, 0x9999);
        Assert.Equal(0x9999, BinaryPrimitives.ReadUInt16BigEndian(copy));
        Assert.Equal(0x1111, BinaryPrimitives.ReadUInt16BigEndian(response));
    }
}
