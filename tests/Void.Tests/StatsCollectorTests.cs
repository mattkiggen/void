using VoidDns.Stats;
using VoidDns.Storage;

namespace VoidDns.Tests;

public class StatsCollectorTests
{
    [Fact]
    public void PersistsSummarizesAndSearches()
    {
        using var dir = new TempDir();
        using (var database = new Database(dir.File("void.db")))
        using (var stats = new StatsCollector(database))
        {
            stats.Record(Entry("192.168.1.10", "ads.test", QueryStatus.Blocked, 0.2) with { Source = "StevenBlack" });
            stats.Record(Entry("192.168.1.10", "ads.test", QueryStatus.Blocked, 0.2) with { Source = "StevenBlack" });
            stats.Record(Entry("192.168.1.11", "golang.org", QueryStatus.Allowed, 12));
            stats.Record(Entry("192.168.1.11", "golang.org", QueryStatus.Cached, 0.4));
            stats.Record(Entry("192.168.1.12", "100%_literal.test", QueryStatus.Allowed, 5));

            var summary = stats.GetSummary();
            Assert.Equal(5, summary.TotalQueries);
            Assert.Equal((2, 2, 1), (summary.BlockedQueries, summary.AllowedQueries, summary.CachedQueries));
            Assert.Equal(40, summary.BlockPercentage);
            Assert.Equal(60, summary.Timeline.Count);
            // The minute may have changed since the entries were recorded.
            Assert.Equal((2, 3), (summary.Timeline.Sum(b => b.Blocked), summary.Timeline.Sum(b => b.Allowed)));
            Assert.Equal([new CountItem("ads.test", 2)], summary.TopBlocked);
            Assert.Equal(["192.168.1.10", "192.168.1.11", "192.168.1.12"], summary.TopClients.Select(c => c.Name));

            Assert.Equal(2, stats.QueryLogs(50, QueryStatus.Blocked).Count);
            Assert.Equal(
                [QueryStatus.Cached, QueryStatus.Allowed], stats.QueryLogs(50, "all", "GOLANG").Select(e => e.Status));
            // SQL wildcards in a search are literal.
            Assert.Equal("100%_literal.test", Assert.Single(stats.QueryLogs(50, "all", "%_literal")).Domain);
            Assert.Single(stats.QueryLogs(50, "all", "%"));
            Assert.Equal(3, stats.QueryLogs(50, "all", "golang", ["192.168.1.12"]).Count);

            for (var i = 0; i < 5050; i++)
            {
                stats.Record(Entry("127.0.0.1", $"d{i}.test", QueryStatus.Allowed, 1));
            }
        }

        // Everything is still there after a restart.
        using var reopened = new Database(dir.File("void.db"));
        using var restarted = new StatsCollector(reopened);
        Assert.Equal(5055, restarted.GetSummary().TotalQueries);
        Assert.Equal("d5049.test", restarted.QueryLogs(5)[0].Domain);
        Assert.Equal(2, restarted.QueryLogs(50, "all", "ads.test").Count);

        restarted.Clear();
        Assert.Equal(0, restarted.GetSummary().TotalQueries);
        Assert.Empty(restarted.QueryLogs(10));
    }

    [Fact]
    public void CountsConcurrentRecords()
    {
        using var dir = new TempDir();
        using var database = new Database(dir.File("void.db"));
        using var stats = new StatsCollector(database);
        Parallel.For(0, 400, i => stats.Record(Entry(
            "10.0.0.1", $"host-{i}.test", i % 2 == 0 ? QueryStatus.Blocked : QueryStatus.Cached, 2)));

        Assert.Equal(new Totals(400, 200, 200, 0, 0, 800), stats.Totals);
        Assert.Equal(400, stats.GetSummary().TotalQueries);
        Assert.Equal(400, stats.QueryLogs(1000).Count);
    }

    [Fact]
    public async Task SavesInTheBackground()
    {
        using var dir = new TempDir();
        using var database = new Database(dir.File("void.db"));
        using var stats = new StatsCollector(database);
        for (var round = 1; round <= 2; round++)
        {
            stats.Record(Entry("10.0.0.1", "a.test", QueryStatus.Allowed, 1));
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (Saved() < round && DateTime.UtcNow < deadline)
            {
                await Task.Delay(20, TestContext.Current.CancellationToken);
            }
            Assert.Equal(round, Saved());
        }

        long Saved() => database.Read(c => c.Query("SELECT COUNT(*) FROM query_logs", r => r.GetInt64(0)))[0];
    }

    [Fact]
    public void PrunesOldEntries()
    {
        using var dir = new TempDir();
        using var database = new Database(dir.File("void.db"));
        using var stats = new StatsCollector(database);
        var now = DateTime.UtcNow;
        var old = now.AddDays(-8);
        stats.Record(Entry("10.0.0.1", "old-blocked.test", QueryStatus.Blocked, 1) with { Timestamp = old });
        stats.Record(Entry("10.0.0.1", "old-allowed.test", QueryStatus.Allowed, 3) with { Timestamp = old });
        stats.Record(Entry("10.0.0.1", "old-cached.test", QueryStatus.Cached, 0.5) with { Timestamp = old });
        stats.Record(Entry("10.0.0.1", "old-error.test", QueryStatus.Error, 5.5) with { Timestamp = old });
        stats.Record(Entry("10.0.0.2", "recent.test", QueryStatus.Blocked, 2) with { Timestamp = now.AddDays(-6) });
        stats.Record(Entry("10.0.0.2", "now.test", QueryStatus.Allowed, 4));
        Assert.Equal(6, stats.GetSummary().TotalQueries); // Also fills the summary cache.

        Assert.Equal(4, stats.Prune(now - StatsCollector.LogRetention));

        Assert.Equal(new Totals(2, 1, 0, 1, 0, 6), stats.Totals);
        Assert.Equal(3, stats.Totals.AverageLatencyMs);
        Assert.Equal(2, stats.GetSummary().TotalQueries);
        Assert.Equal(["now.test", "recent.test"], stats.QueryLogs(50).Select(e => e.Domain));
        Assert.Equal(0, stats.Prune(now - StatsCollector.LogRetention));
    }

    private static QueryEntry Entry(string client, string domain, string status, double durationMs) => new()
    {
        ClientIp = client,
        Domain = domain,
        QType = "A",
        Status = status,
        Reason = "test",
        DurationMs = durationMs,
    };
}
