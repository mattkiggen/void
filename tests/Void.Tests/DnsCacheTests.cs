using VoidDns.Protocol;
using VoidDns.Server;

namespace VoidDns.Tests;

public class DnsCacheTests
{
    private static readonly byte[] Packet = DnsMessage.BuildQuery(0x1111, "example.com", RecordType.A);

    [Fact]
    public void EvictsTheOldestEntriesWhenFull()
    {
        var cache = new DnsCache();
        for (var i = 0; i < DnsCache.MaxEntries + 500; i++)
        {
            cache.Set(Key($"host-{i}.test"), Packet, 60);
        }
        Assert.Equal(DnsCache.MaxEntries, cache.Count);
        Assert.False(cache.TryGet(Key("host-499.test"), 1, out _));
        Assert.True(cache.TryGet(Key("host-500.test"), 1, out _));

        // Updating an entry makes it the newest without growing the cache.
        cache.Set(Key("host-500.test"), Packet, 60);
        Assert.Equal(DnsCache.MaxEntries, cache.Count);
        cache.Set(Key("new.test"), Packet, 60);
        Assert.True(cache.TryGet(Key("host-500.test"), 1, out _));
        Assert.False(cache.TryGet(Key("host-501.test"), 1, out _));

        cache.Flush();
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void ReturnsCopiesWithTheRequestedId()
    {
        var cache = new DnsCache();
        cache.Set(Key("a.test"), Packet, 60);
        Assert.True(cache.TryGet(Key("a.test"), 0x3333, out var response));
        Assert.Equal(0x3333, Packets.Header(response).Id);
        Assert.Equal(0x1111, Packets.Header(Packet).Id);
        Assert.False(cache.TryGet(Key("a.test") with { Type = RecordType.AAAA }, 1, out _));
    }

    [Fact]
    public void ExpiresEntriesAndCapsTheirTtl()
    {
        var time = new ManualTime();
        var cache = new DnsCache(time);
        cache.Set(Key("zero.test"), Packet, 0);
        Assert.Equal(0, cache.Count);

        cache.Set(Key("short.test"), Packet, 1);
        cache.Set(Key("long.test"), Packet, uint.MaxValue);
        time.Advance(TimeSpan.FromSeconds(2));
        Assert.False(cache.TryGet(Key("short.test"), 1, out _));
        Assert.True(cache.TryGet(Key("long.test"), 1, out _));
        time.Advance(TimeSpan.FromHours(1));
        Assert.False(cache.TryGet(Key("long.test"), 1, out _));
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void SurvivesConcurrentUse()
    {
        var cache = new DnsCache();
        Parallel.For(0, 20_000, i =>
        {
            var key = Key($"conc-{i % 200}.test");
            if (i % 3 == 0)
            {
                cache.Set(key, Packet, 60);
            }
            else if (cache.TryGet(key, (ushort)i, out var response))
            {
                Assert.Equal((ushort)i, Packets.Header(response).Id);
            }
        });
        Assert.InRange(cache.Count, 1, 200);
    }

    private static CacheKey Key(string domain) => new(domain, RecordType.A, DnsMessage.ClassIN);

    private sealed class ManualTime : TimeProvider
    {
        private long _now;

        public override long GetTimestamp() => _now;

        public void Advance(TimeSpan by) => _now += (long)(by.TotalSeconds * TimestampFrequency);
    }
}
