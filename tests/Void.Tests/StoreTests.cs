using VoidDns.Blocklists;
using VoidDns.Storage;

namespace VoidDns.Tests;

public class StoreTests
{
    [Fact]
    public void PersistsSettingsListsAndRules()
    {
        using var dir = new TempDir();
        string[] upstreams = ["9.9.9.9:53", "[2606:4700:4700::1111]:53"];
        Blocklist list;
        ManualRule rule;
        using (var store = new Store(dir.Path))
        {
            Assert.True(File.Exists(dir.File("void.db")));
            Assert.Equal(Settings.Default.Upstreams, store.Settings.Upstreams);
            Assert.True(store.Settings.CacheEnabled);

            list = store.AddBlocklist("Test List", "https://example.com/hosts.txt", enabled: true);
            store.SaveBlocklistDomains(list.Id, new ParsedList(["ads.example.com"], ["tracker.example.org"]));
            AssertFails(StoreError.Duplicate, () => store.AddBlocklist("Dup", "HTTPS://EXAMPLE.COM/HOSTS.TXT", true));

            rule = store.AddRule("*.ads.com", RuleType.Block, false, "wildcard test", true);
            Assert.Equal(("ads.com", true), (rule.Domain, rule.IncludeSubdomains));
            AssertFails(StoreError.Duplicate, () => store.AddRule("ads.com", RuleType.Block, false, "", true));
            AssertFails(StoreError.Invalid, () => store.AddRule("ads.com", "other", false, "", true));

            var saved = store.UpdateSettings(new Settings
            {
                Upstreams = ["9.9.9.9", "2606:4700:4700::1111", "9.9.9.9:53"],
                BlockMode = "nxdomain",
                CacheEnabled = false,
                RefreshIntervalHours = 12,
            });
            Assert.Equal(upstreams, saved.Upstreams);
            AssertFails(StoreError.Invalid, () => store.UpdateSettings(saved with { RefreshIntervalHours = 169 }));
            AssertFails(StoreError.Invalid, () => store.UpdateSettings(saved with { Upstreams = null }));
            AssertFails(StoreError.Invalid, () => store.UpdateSettings(saved with { BlockMode = "other" }));
        }

        using var reopened = new Store(dir.Path);
        Assert.Equal(upstreams, reopened.Settings.Upstreams);
        Assert.Equal(
            ("nxdomain", false, 12),
            (reopened.Settings.BlockMode, reopened.Settings.CacheEnabled, reopened.Settings.RefreshIntervalHours));
        Assert.Equal([list], reopened.ListBlocklists());
        Assert.Equal([rule], reopened.ListRules());
        Assert.Equal(2, reopened.LoadBlocklistDomains(list.Id).TotalCount);

        reopened.DeleteRule(rule.Id);
        reopened.DeleteBlocklist(list.Id);
        Assert.Empty(reopened.ListRules());
        Assert.Empty(reopened.ListBlocklists());
        Assert.Equal(0, reopened.LoadBlocklistDomains(list.Id).TotalCount);
        AssertFails(StoreError.NotFound, () => reopened.DeleteBlocklist(list.Id));
    }

    [Fact]
    public void FailedUpdatesChangeNothing()
    {
        using var dir = new TempDir();
        using var store = new Store(dir.Path);
        var rule = store.AddRule("ads.com", RuleType.Block, false, null, true);
        store.AddRule("other.com", RuleType.Block, false, null, true);
        AssertFails(StoreError.Duplicate, () => store.UpdateRule(rule.Id, r => r with { Domain = "other.com" }));
        AssertFails(StoreError.NotFound, () => store.UpdateRule("nope", r => r));
        Assert.Throws<InvalidOperationException>(
            () => store.UpdateRule(rule.Id, _ => throw new InvalidOperationException()));
        Assert.Equal(rule, store.ListRules()[0]);
    }

    [Fact]
    public void ImportsLegacyState()
    {
        using var dir = new TempDir();
        Directory.CreateDirectory(dir.File("lists"));
        File.WriteAllText(dir.File("state.json"), """
            {
              "settings": {
                "upstreams": ["9.9.9.9:53"],
                "block_mode": "nxdomain",
                "cache_enabled": false,
                "refresh_interval_hours": 6
              },
              "blocklists": [{
                "id": "bl1", "name": "Legacy List", "url": "https://example.com/legacy.txt",
                "enabled": true, "domain_count": 2,
                "last_updated": "2026-01-02T03:04:05.123456789Z", "created_at": "2026-01-01T00:00:00Z"
              }],
              "manual_rules": [{
                "id": "r1", "domain": "allow.example.com", "type": "allow", "include_subdomains": true,
                "comment": "legacy allow", "enabled": true, "created_at": "2026-01-01T00:00:00Z"
              }]
            }
            """);
        File.WriteAllText(dir.File("lists/bl1.list"), "E:ads.legacy.test\nS:tracker.legacy.test\n");

        for (var open = 0; open < 2; open++) // The import has to last.
        {
            using var store = new Store(dir.Path);
            Assert.Equal(["9.9.9.9:53"], store.Settings.Upstreams);
            Assert.Equal(
                ("nxdomain", false, 6),
                (store.Settings.BlockMode, store.Settings.CacheEnabled, store.Settings.RefreshIntervalHours));
            var list = Assert.Single(store.ListBlocklists());
            Assert.Equal(("bl1", "Legacy List"), (list.Id, list.Name));
            Assert.Equal(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), list.CreatedAt);
            Assert.Equal(5, list.LastUpdated!.Value.Second);
            var rule = Assert.Single(store.ListRules());
            Assert.Equal(("allow.example.com", true), (rule.Domain, rule.IncludeSubdomains));
            var domains = store.LoadBlocklistDomains("bl1");
            Assert.Equal(["ads.legacy.test"], domains.Exact);
            Assert.Equal(["tracker.legacy.test"], domains.Suffix);
            Assert.False(File.Exists(dir.File("state.json")));
            Assert.True(File.Exists(dir.File("state.json.migrated")));
        }
    }

    [Fact]
    public void MovesDomainRowsIntoBlobs()
    {
        using var dir = new TempDir();
        using (var database = new Database(dir.File("void.db")))
        {
            Store.CreateSchema(database);
            database.Execute("""
                INSERT INTO settings VALUES (1, 'null', 1, 24);
                INSERT INTO blocklists (id, name, url, enabled, domain_count, created_at)
                VALUES ('old', 'Old', 'https://example.com/list.txt', 1, 3, '2026-01-01T00:00:00.123456789Z');
                INSERT INTO blocklist_domains VALUES
                    ('old', 'exact', 'exact1.test'), ('old', 'exact', 'exact2.test'), ('old', 'suffix', 'suffix1.test');
                """);
        }

        using var store = new Store(dir.Path);
        var domains = store.LoadBlocklistDomains("old");
        Assert.Equal(["exact1.test", "exact2.test"], domains.Exact.Order(StringComparer.Ordinal));
        Assert.Equal(["suffix1.test"], domains.Suffix);
        Assert.Equal((0, 1), (Count("blocklist_domains"), Count("blocklist_blobs")));

        store.SaveBlocklistDomains("old", ParsedList.Empty);
        Assert.Equal(0, store.LoadBlocklistDomains("old").TotalCount);
        Assert.Equal(0, Count("blocklist_blobs"));

        long Count(string table) =>
            store.Database.Read(c => c.Query($"SELECT COUNT(*) FROM {table}", r => r.GetInt64(0)))[0];
    }

    [Theory]
    [InlineData("1.1.1.1", "1.1.1.1:53")]
    [InlineData("8.8.8.8:5353", "8.8.8.8:5353")]
    [InlineData("2606:4700:4700::1111", "[2606:4700:4700::1111]:53")]
    [InlineData("[2606:4700:4700::1111]:53", "[2606:4700:4700::1111]:53")]
    [InlineData("DNS.example.com", "dns.example.com:53")]
    [InlineData("dns.example.com:54", "dns.example.com:54")]
    [InlineData("", null)]
    [InlineData(null, null)]
    [InlineData("not a host!", null)]
    [InlineData("1.1.1.1:", null)]
    [InlineData(":53", null)]
    public void NormalizesUpstreams(string? input, string? expected)
    {
        if (expected is null)
        {
            AssertFails(StoreError.Invalid, () => Store.NormalizeUpstream(input));
        }
        else
        {
            Assert.Equal(expected, Store.NormalizeUpstream(input));
        }
    }

    [Fact]
    public void NamesClients()
    {
        using var dir = new TempDir();
        using (var store = new Store(dir.Path))
        {
            store.SetClientName("192.168.1.10", "  Old name ");
            // The IPv4-mapped form is the same client.
            Assert.Equal(new Client("192.168.1.10", "Laptop"), store.SetClientName("::ffff:192.168.1.10", "Laptop"));
            store.SetClientName("FE80::1%en0", "Laptop");
            AssertFails(StoreError.Invalid, () => store.SetClientName("not-an-ip", "x"));
            AssertFails(StoreError.Invalid, () => store.SetClientName("10.0.0.1", "  "));
            AssertFails(StoreError.Invalid, () => store.SetClientName("10.0.0.1", new string('é', 65)));
        }

        using var reopened = new Store(dir.Path);
        Assert.Equal(
            [new Client("192.168.1.10", "Laptop"), new Client("fe80::1%en0", "Laptop")], reopened.ListClients());
        reopened.DeleteClient("192.168.1.10");
        AssertFails(StoreError.NotFound, () => reopened.DeleteClient("192.168.1.10"));
    }

    private static void AssertFails(StoreError expected, Action action) =>
        Assert.Equal(expected, Assert.Throws<StoreException>(action).Error);
}
