using VoidDns.Blocking;
using VoidDns.Blocklists;
using VoidDns.Storage;

namespace VoidDns.Tests;

public class BlockerTests
{
    [Fact]
    public void AppliesPrecedenceAndMatching()
    {
        var blocker = new Blocker();
        blocker.Rebuild(
            [
                Rule("ads.example.com", RuleType.Allow) with { Comment = "needed for login" },
                Rule("example.com", RuleType.Block) with { IncludeSubdomains = true },
                Rule("exactonly.org", RuleType.Block),
                Rule("disabled.org", RuleType.Block) with { IncludeSubdomains = true, Enabled = false },
            ],
            [
                List("Default List", ["tracker.net", "ads.example.com"], ["adnetwork.io"]),
                List("Disabled List", ["shouldnotblock.com"], [], enabled: false),
            ]);

        Assert.Equal(
            new Decision(false, "allow_manual", "needed for login", "ads.example.com"),
            blocker.Check("ADS.example.com."));
        Assert.Equal(
            new Decision(true, "block_manual", "example.com", "example.com"), blocker.Check("sub.example.com"));
        Assert.Equal(
            new Decision(true, "block_manual", "exactonly.org", "exactonly.org"), blocker.Check("exactonly.org"));
        Assert.Equal(
            new Decision(true, "block_list", "Default List", "tracker.net"), blocker.Check("tracker.net"));
        Assert.Equal(
            new Decision(true, "block_list", "Default List", "adnetwork.io"), blocker.Check("cdn.adnetwork.io"));
        foreach (var allowed in (string[])
            ["sub.exactonly.org", "sub.disabled.org", "shouldnotblock.com", "notadnetwork.io", "golang.org", ""])
        {
            Assert.Equal(new Decision(false, "default"), blocker.Check(allowed));
        }
        Assert.Equal(5, blocker.TotalBlockedDomains);
    }

    [Fact]
    public async Task PausesAndResumes()
    {
        var blocker = new Blocker();
        blocker.RebuildRules([Rule("bad.test", RuleType.Block)]);
        Assert.True(blocker.Check("bad.test").Blocked);

        blocker.Pause(TimeSpan.FromMilliseconds(150));
        var (enabled, until) = blocker.ProtectionStatus;
        Assert.False(enabled);
        Assert.NotNull(until);
        Assert.Equal(new Decision(false, "paused"), blocker.Check("bad.test"));

        await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.Equal((true, null), blocker.ProtectionStatus);
        Assert.True(blocker.Check("bad.test").Blocked);

        blocker.Pause(null);
        Assert.Equal((false, null), blocker.ProtectionStatus);
        blocker.Resume();
        Assert.True(blocker.Check("bad.test").Blocked);
    }

    [Fact]
    public void ChecksDuringRebuildsSeeACompleteSnapshot()
    {
        var blocker = new Blocker();
        blocker.RebuildRules([Rule("bad.test", RuleType.Block)]);
        Parallel.For(0, 1600, i =>
        {
            if (i % 2 == 0)
            {
                Assert.True(blocker.Check("bad.test").Blocked);
            }
            else
            {
                blocker.Rebuild([Rule("bad.test", RuleType.Block)], []);
            }
        });
    }

    [Fact]
    public void RebuildsRulesAndListsIndependently()
    {
        var blocker = new Blocker();
        blocker.RebuildLists([List("List1", ["exact-only.test", "overlap.test"], ["suffix.test"])]);
        Assert.Equal(3, blocker.TotalBlockedDomains);

        blocker.RebuildRules(
        [
            Rule("overlap.test", RuleType.Block),
            Rule("manual-only.test", RuleType.Block),
            Rule("sub.suffix.test", RuleType.Allow),
        ]);

        Assert.Equal(4, blocker.TotalBlockedDomains);
        Assert.Equal("allow_manual", blocker.Check("sub.suffix.test").Reason);
        Assert.Equal("List1", blocker.Check("other.suffix.test").Source);
        Assert.Equal("block_manual", blocker.Check("manual-only.test").Reason);
    }

    private static ManualRule Rule(string domain, string type) =>
        new() { Id = domain, Domain = domain, Type = type, Enabled = true };

    private static ListData List(string name, string[] exact, string[] suffix, bool enabled = true) =>
        new(new Blocklist { Id = name, Name = name, Url = "", Enabled = enabled }, new ParsedList(exact, suffix));
}
