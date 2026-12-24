using System.Runtime.InteropServices;
using VoidDns.Blocking;
using VoidDns.Net;
using VoidDns.Server;
using VoidDns.Stats;
using VoidDns.Storage;
using VoidDns.Web;

namespace VoidDns;

internal static class Program
{
    private static readonly TimeSpan ShutdownTimeout = TimeSpan.FromSeconds(5);

    private static async Task<int> Main(string[] args)
    {
        Options? options;
        try
        {
            options = Options.Parse(args, Environment.GetEnvironmentVariable);
        }
        catch (FormatException e)
        {
            Console.Error.WriteLine(e.Message);
            Console.Error.WriteLine(Options.Usage);
            return 2;
        }
        if (options is null)
        {
            Console.Error.WriteLine(Options.Usage);
            return 0;
        }

        try
        {
            await RunAsync(options);
            return 0;
        }
        catch (Exception e)
        {
            Log.Write($"fatal: {e.Message}");
            return 1;
        }
    }

    private static async Task RunAsync(Options options)
    {
        // Canceled on Ctrl+C (SIGINT) or SIGTERM, which triggers shutdown.
        using var stop = new CancellationTokenSource();
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, RequestStop);
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, RequestStop);

        // Disposal runs in reverse order: servers first, then the collector, which saves pending query logs,
        // and last the store, whose database the collector writes to.
        using var store = new Store(options.DataDirectory);
        using var stats = new StatsCollector(store.Database);
        var blocker = new Blocker();
        await using var dns = new DnsServer(options.DnsAddress, store, blocker, stats);
        using var updater = new BlocklistUpdater(store, blocker, dns.Cache);
        await using var web = new WebServer(
            options.HttpAddress, options.DnsAddress, store, blocker, stats, dns, updater);

        // Load saved rules and blocklists before serving DNS, so that the first queries are already filtered.
        updater.RebuildAll();
        dns.Start();
        await web.StartAsync();

        var background = Task.WhenAll(
            RefreshBlocklistsAsync(store, updater, stop.Token),
            PruneLogsAsync(stats, stop.Token));
        PrintBanner(dns.Address, options.HttpAddress, store.DatabasePath, blocker.TotalBlockedDomains);

        await Task.Delay(Timeout.Infinite, stop.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Log.Write("shutting down Void...");
        using var deadline = new CancellationTokenSource(ShutdownTimeout);
        await web.StopAsync(deadline.Token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await background;

        void RequestStop(PosixSignalContext context)
        {
            context.Cancel = true; // Shut down in order instead of exiting right away.
            stop.Cancel();
        }
    }

    /// <summary>Deletes query logs past their retention, at startup and then hourly.</summary>
    private static Task PruneLogsAsync(StatsCollector stats, CancellationToken ct) =>
        RepeatAsync("prune query logs", TimeSpan.FromHours(1), runNow: true, () =>
        {
            var deleted = stats.Prune(DateTime.UtcNow - StatsCollector.LogRetention);
            if (deleted > 0)
            {
                Log.Write($"stats: pruned {deleted} query logs older than {StatsCollector.LogRetention.TotalDays} days");
            }
            return Task.CompletedTask;
        }, ct);

    /// <summary>Refreshes all blocklists once any of them is older than the configured interval.</summary>
    private static Task RefreshBlocklistsAsync(Store store, BlocklistUpdater updater, CancellationToken ct) =>
        RepeatAsync("refresh blocklists", TimeSpan.FromMinutes(30), runNow: false, async () =>
        {
            var oldest = DateTime.UtcNow - TimeSpan.FromHours(store.Settings.RefreshIntervalHours);
            if (store.ListBlocklists().Any(list => list.Enabled && !(list.LastUpdated > oldest)))
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromMinutes(2));
                await updater.RefreshAllAsync(timeout.Token);
            }
        }, ct);

    private static async Task RepeatAsync(
        string name, TimeSpan interval, bool runNow, Func<Task> action, CancellationToken ct)
    {
        await Task.Yield(); // Do not hold up startup.
        using var timer = new PeriodicTimer(interval);
        try
        {
            while (runNow || await timer.WaitForNextTickAsync(ct))
            {
                runNow = false;
                try
                {
                    await action();
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    Log.Write($"{name}: {e.Message}");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Shutting down.
        }
    }

    private static void PrintBanner(string dnsAddress, string httpAddress, string databasePath, int blockedDomains)
    {
        var (dnsHost, dnsPort) = DisplayAddress(dnsAddress, "127.0.0.1");
        var (webHost, webPort) = DisplayAddress(httpAddress, "localhost");
        Console.WriteLine($"""

            Void DNS Network Blocker
              Web UI:          http://{HostPort.Join(webHost, webPort)}
              DNS Server:      {dnsAddress} (UDP + TCP)
              Database:        {databasePath}
              Active Domains:  {blockedDomains}
              Test Query:      dig @{dnsHost} -p {dnsPort} example.com

            """);
    }

    private static (string Host, string Port) DisplayAddress(string address, string localHost)
    {
        HostPort.TrySplit(address, out var host, out var port);
        return (host is "" or "::" or "0.0.0.0" ? localHost : host, port);
    }
}
