using VoidDns.Blocking;
using VoidDns.Blocklists;
using VoidDns.Server;
using VoidDns.Storage;

namespace VoidDns.Web;

/// <summary>Downloads blocklists and keeps the blocker and the DNS cache in step with the store.</summary>
internal sealed class BlocklistUpdater(Store store, Blocker blocker, DnsCache cache) : IDisposable
{
    private const int MaxParallelDownloads = 4;

    private readonly BlocklistFetcher _fetcher = new();

    /// <summary>Loads all rules and enabled blocklists into the blocker, then flushes the DNS cache.</summary>
    public void RebuildAll()
    {
        blocker.Rebuild(
            store.ListRules(),
            store.ListBlocklists()
                .Where(list => list.Enabled)
                .Select(list => new ListData(list, store.LoadBlocklistDomains(list.Id)))
                .ToList());
        cache.Flush();

        // Loading lists leaves many times their size in garbage. Rebuilds are rare, so return that memory to
        // the OS now rather than whenever the next full collection happens.
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
    }

    /// <summary>Loads only the manual rules, which is much cheaper than <see cref="RebuildAll"/>.</summary>
    public void RebuildRules()
    {
        blocker.RebuildRules(store.ListRules());
        cache.Flush();
    }

    /// <summary>Downloads one blocklist. A failed download is stored as its last error.</summary>
    public async Task<Blocklist> RefreshAsync(string id, CancellationToken ct)
    {
        var updated = await DownloadAsync(id, ct);
        if (updated.LastError is null)
        {
            RebuildAll();
        }
        return updated;
    }

    /// <summary>Downloads all enabled blocklists.</summary>
    public async Task<List<Blocklist>> RefreshAllAsync(CancellationToken ct)
    {
        // Cancellation shortens each download but does not skip the rebuild for those that finished.
        await Parallel.ForEachAsync(
            store.ListBlocklists().Where(list => list.Enabled),
            new ParallelOptions { MaxDegreeOfParallelism = MaxParallelDownloads, CancellationToken = CancellationToken.None },
            async (list, _) =>
            {
                try
                {
                    await DownloadAsync(list.Id, ct);
                }
                catch (StoreException)
                {
                    // Deleted in the meantime.
                }
            });
        RebuildAll();
        return store.ListBlocklists();
    }

    public void Dispose() => _fetcher.Dispose();

    private async Task<Blocklist> DownloadAsync(string id, CancellationToken ct)
    {
        var url = store.GetBlocklist(id).Url;
        ParsedList domains;
        try
        {
            domains = await _fetcher.FetchAsync(url, ct);
        }
        catch (Exception e)
        {
            return store.UpdateBlocklist(id, list => list with { LastError = e.Message });
        }

        store.SaveBlocklistDomains(id, domains);
        return store.UpdateBlocklist(id, list => list with
        {
            DomainCount = domains.TotalCount,
            LastUpdated = DateTime.UtcNow,
            LastError = null,
        });
    }
}
