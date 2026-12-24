using System.Globalization;
using Microsoft.Data.Sqlite;
using VoidDns.Storage;

namespace VoidDns.Stats;

/// <summary>
/// Stores query logs in SQLite, writing them in batches in the background, and keeps counters in memory
/// so that the dashboard does not have to scan the log.
/// </summary>
internal sealed class StatsCollector : IDisposable
{
    public static readonly TimeSpan LogRetention = TimeSpan.FromDays(7);

    private const int DefaultQueryLimit = 200;
    private const int MaxQueryLimit = 5000;
    private const int TimelineMinutes = 60;
    private const int MaxTopItems = 10;
    private const int MaxQueuedEntries = 8192;
    private const int PruneBatchSize = 5000;
    private static readonly TimeSpan FlushInterval = TimeSpan.FromMilliseconds(100);

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS query_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_unix_ns INTEGER NOT NULL,
            minute_bucket INTEGER NOT NULL,
            client_ip TEXT NOT NULL,
            domain TEXT NOT NULL,
            qtype TEXT NOT NULL,
            status TEXT NOT NULL,
            reason TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT '',
            duration_ms REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_query_logs_minute_status ON query_logs (minute_bucket, status);
        CREATE INDEX IF NOT EXISTS idx_query_logs_status_id ON query_logs (status, id DESC);
        CREATE INDEX IF NOT EXISTS idx_query_logs_status_domain ON query_logs (status, domain);
        CREATE INDEX IF NOT EXISTS idx_query_logs_domain ON query_logs (domain);
        CREATE INDEX IF NOT EXISTS idx_query_logs_client_ip ON query_logs (client_ip);
        """;

    private const string InsertEntry = """
        INSERT INTO query_logs (
            timestamp_unix_ns, minute_bucket, client_ip, domain, qtype, status, reason, source, duration_ms
        ) VALUES ($time, $minute, $client, $domain, $qtype, $status, $reason, $source, $duration)
        """;

    private readonly Database _database;
    private readonly Task _writer;
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _hasEntries = new(0, 1);
    private readonly Lock _flushLock = new(); // Taken before _lock when both are needed.

    private readonly Lock _lock = new(); // Guards everything below.
    private readonly Dictionary<long, (long Blocked, long Allowed)> _minutes = [];
    private List<QueryEntry> _queue = [];
    private Totals _totals;
    private long _generation;
    private bool _closed;
    private (long Generation, long Minute, Summary Summary)? _cachedSummary;

    public StatsCollector(Database database)
    {
        _database = database;
        _database.Execute(Schema);
        LoadCounters();
        _writer = Task.Run(WriteLoopAsync);
    }

    /// <summary>Counts a query and queues it to be saved. Drops it if the queue is full.</summary>
    public void Record(QueryEntry entry)
    {
        lock (_lock)
        {
            if (_closed || _queue.Count >= MaxQueuedEntries)
            {
                return;
            }
            _queue.Add(entry);
            _totals = _totals.Add(entry.Status, 1, entry.DurationMs);

            var minute = ToMinute(entry.Timestamp);
            var counts = _minutes.GetValueOrDefault(minute);
            switch (entry.Status)
            {
                case QueryStatus.Blocked:
                    counts.Blocked++;
                    break;
                case QueryStatus.Allowed or QueryStatus.Cached:
                    counts.Allowed++;
                    break;
            }
            _minutes[minute] = counts;
            _generation++;

            if (_queue.Count == 1 && _hasEntries.CurrentCount == 0)
            {
                _hasEntries.Release();
            }
        }
    }

    /// <summary>Saves every entry recorded so far.</summary>
    public void Flush()
    {
        lock (_flushLock)
        {
            List<QueryEntry> batch;
            lock (_lock)
            {
                if (_queue.Count == 0)
                {
                    return;
                }
                batch = _queue;
                _queue = [];
            }
            try
            {
                _database.Transact(connection => Insert(connection, batch));
            }
            catch (SqliteException e)
            {
                Log.Write($"stats: save query logs: {e.Message}");
            }
        }
    }

    /// <summary>Counters from memory, without any SQL.</summary>
    public Totals Totals
    {
        get
        {
            lock (_lock)
            {
                return _totals;
            }
        }
    }

    /// <summary>
    /// Returns the newest entries that match a status and search text. Entries from
    /// <paramref name="searchIps"/> also match the search, so callers can search by client name.
    /// </summary>
    public List<QueryEntry> QueryLogs(
        int limit, string? status = null, string? search = null, IReadOnlyList<string>? searchIps = null)
    {
        Flush();
        status = status?.Trim().ToLowerInvariant() ?? "";
        search = search?.Trim().ToLowerInvariant() ?? "";

        var clauses = new List<string>();
        var args = new List<object?>();
        if (status is not ("" or "all"))
        {
            clauses.Add($"status = {Parameter(status)}");
        }
        if (search.Length > 0)
        {
            var text = Parameter(search);
            var clause = $"INSTR(LOWER(domain), {text}) > 0 OR INSTR(LOWER(client_ip), {text}) > 0 " +
                $"OR INSTR(LOWER(source), {text}) > 0";
            if (searchIps is { Count: > 0 })
            {
                clause += $" OR client_ip IN ({string.Join(", ", searchIps.Select(Parameter))})";
            }
            clauses.Add($"({clause})");
        }

        var where = clauses.Count > 0 ? $"WHERE {string.Join(" AND ", clauses)}" : "";
        var max = Parameter(limit <= 0 ? DefaultQueryLimit : Math.Min(limit, MaxQueryLimit));
        var sql = $"""
            SELECT id, timestamp_unix_ns, client_ip, domain, qtype, status, reason, source, duration_ms
            FROM query_logs {where} ORDER BY id DESC LIMIT {max}
            """;
        return _database.Read(connection => connection.Query(sql, ReadEntry, args.ToArray()));

        string Parameter(object value)
        {
            args.Add(value);
            return string.Create(CultureInfo.InvariantCulture, $"${args.Count}");
        }
    }

    /// <summary>Returns totals, the last hour minute by minute, and the top domains and clients.</summary>
    public Summary GetSummary()
    {
        var now = ToMinute(DateTime.UtcNow);
        lock (_lock)
        {
            if (_cachedSummary is { } cached && cached.Generation == _generation && cached.Minute == now)
            {
                return cached.Summary;
            }
        }

        Flush();
        var (topBlocked, topDomains, topClients) = _database.Read(connection => (
            Top(connection, "domain", "AND status = 'blocked'"),
            Top(connection, "domain"),
            Top(connection, "client_ip")));

        lock (_lock)
        {
            var first = now - TimelineMinutes + 1;
            foreach (var minute in _minutes.Keys.Where(m => m < first - 5).ToArray())
            {
                _minutes.Remove(minute);
            }

            var timeline = new TimeBucket[TimelineMinutes];
            for (var i = 0; i < timeline.Length; i++)
            {
                var (blocked, allowed) = _minutes.GetValueOrDefault(first + i);
                var time = DateTimeOffset.FromUnixTimeSeconds((first + i) * 60).ToLocalTime();
                timeline[i] = new TimeBucket(
                    first + i, time.ToString("HH:mm", CultureInfo.InvariantCulture), blocked, allowed);
            }

            var summary = new Summary
            {
                TotalQueries = _totals.Queries,
                BlockedQueries = _totals.Blocked,
                CachedQueries = _totals.Cached,
                AllowedQueries = _totals.Allowed,
                ErrorQueries = _totals.Errors,
                BlockPercentage = _totals.BlockPercentage,
                CacheHitRate = _totals.CacheHitRate,
                AvgLatencyMs = _totals.AverageLatencyMs,
                Timeline = timeline,
                TopBlocked = topBlocked,
                TopDomains = topDomains,
                TopClients = topClients,
            };
            _cachedSummary = (_generation, now, summary);
            return summary;
        }
    }

    /// <summary>
    /// Deletes entries older than <paramref name="cutoff"/>, in batches so that writers are not blocked for
    /// long, and returns how many it deleted.
    /// </summary>
    public long Prune(DateTime cutoff)
    {
        var cutoffMinute = ToMinute(cutoff);
        long total = 0;
        while (true)
        {
            var deleted = _database.Write(connection => connection.Query(
                """
                DELETE FROM query_logs
                WHERE id IN (
                    SELECT id FROM query_logs WHERE minute_bucket < $1 ORDER BY id ASC LIMIT $2
                )
                RETURNING status, duration_ms
                """,
                r => (Status: r.GetString(0), DurationMs: r.GetDouble(1)), cutoffMinute, PruneBatchSize));

            if (deleted.Count > 0)
            {
                lock (_lock)
                {
                    foreach (var (status, durationMs) in deleted)
                    {
                        _totals = _totals.Add(status, -1, -durationMs);
                    }
                    _generation++;
                }
                total += deleted.Count;
            }
            if (deleted.Count < PruneBatchSize)
            {
                return total;
            }
        }
    }

    /// <summary>Deletes all query logs and resets the counters.</summary>
    public void Clear()
    {
        Flush();
        _database.Execute("DELETE FROM query_logs");
        lock (_lock)
        {
            _totals = default;
            _minutes.Clear();
            _generation++;
        }
    }

    /// <summary>Stops recording and saves what is still queued.</summary>
    public void Dispose()
    {
        lock (_lock)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
        }
        _stop.Cancel();
        _writer.GetAwaiter().GetResult();
        Flush();
        _stop.Dispose();
        _hasEntries.Dispose();
    }

    /// <summary>Waits for a first entry, gives others a moment to join it, then saves them together.</summary>
    private async Task WriteLoopAsync()
    {
        try
        {
            while (true)
            {
                await _hasEntries.WaitAsync(_stop.Token);
                await Task.Delay(FlushInterval, _stop.Token);
                Flush();
            }
        }
        catch (OperationCanceledException)
        {
            // Dispose saves the remaining entries.
        }
    }

    private static void Insert(SqliteConnection connection, List<QueryEntry> batch)
    {
        using var command = connection.CreateCommand();
        command.CommandText = InsertEntry;
        var time = command.Parameters.Add("$time", SqliteType.Integer);
        var minute = command.Parameters.Add("$minute", SqliteType.Integer);
        var client = command.Parameters.Add("$client", SqliteType.Text);
        var domain = command.Parameters.Add("$domain", SqliteType.Text);
        var qtype = command.Parameters.Add("$qtype", SqliteType.Text);
        var status = command.Parameters.Add("$status", SqliteType.Text);
        var reason = command.Parameters.Add("$reason", SqliteType.Text);
        var source = command.Parameters.Add("$source", SqliteType.Text);
        var duration = command.Parameters.Add("$duration", SqliteType.Real);

        foreach (var entry in batch)
        {
            time.Value = (entry.Timestamp - DateTime.UnixEpoch).Ticks * TimeSpan.NanosecondsPerTick;
            minute.Value = ToMinute(entry.Timestamp);
            client.Value = entry.ClientIp;
            domain.Value = entry.Domain;
            qtype.Value = entry.QType;
            status.Value = entry.Status;
            reason.Value = entry.Reason;
            source.Value = entry.Source ?? "";
            duration.Value = entry.DurationMs;
            command.ExecuteNonQuery();
        }
    }

    private void LoadCounters()
    {
        var (totals, minutes) = _database.Read(connection => (
            connection.Query(
                "SELECT status, COUNT(*), SUM(duration_ms) FROM query_logs GROUP BY status",
                r => (Status: r.GetString(0), Count: r.GetInt64(1), DurationMs: r.GetDouble(2))),
            connection.Query(
                """
                SELECT minute_bucket, SUM(status = 'blocked'), SUM(status IN ('allowed', 'cached'))
                FROM query_logs WHERE minute_bucket >= $1 GROUP BY minute_bucket
                """,
                r => (Minute: r.GetInt64(0), Blocked: r.GetInt64(1), Allowed: r.GetInt64(2)),
                ToMinute(DateTime.UtcNow) - TimelineMinutes - 5)));

        foreach (var (status, count, durationMs) in totals)
        {
            _totals = _totals.Add(status, count, durationMs);
        }
        foreach (var (minute, blocked, allowed) in minutes)
        {
            _minutes[minute] = (blocked, allowed);
        }
    }

    private static List<CountItem> Top(SqliteConnection connection, string column, string filter = "") =>
        connection.Query(
            $"""
            SELECT {column} AS name, COUNT(*) AS cnt
            FROM query_logs
            WHERE {column} != '' {filter}
            GROUP BY {column}
            ORDER BY cnt DESC, name ASC
            LIMIT $1
            """,
            r => new CountItem(r.GetString(0), r.GetInt64(1)), MaxTopItems);

    private static QueryEntry ReadEntry(SqliteDataReader row) => new()
    {
        Id = row.GetInt64(0),
        Timestamp = DateTime.UnixEpoch.AddTicks(row.GetInt64(1) / TimeSpan.NanosecondsPerTick),
        ClientIp = row.GetString(2),
        Domain = row.GetString(3),
        QType = row.GetString(4),
        Status = row.GetString(5),
        Reason = row.GetString(6),
        Source = row.GetString(7) is { Length: > 0 } source ? source : null,
        DurationMs = row.GetDouble(8),
    };

    private static long ToMinute(DateTime time) => (time - DateTime.UnixEpoch).Ticks / TimeSpan.TicksPerMinute;
}
