using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using VoidDns.Blocklists;
using VoidDns.Net;
using VoidDns.Protocol;
using VoidDns.Web;

namespace VoidDns.Storage;

/// <summary>Persists settings, blocklists, manual rules and client names in void.db.</summary>
internal sealed class Store : IDisposable
{
    private const int MaxClientNameLength = 64;
    private const string TimestampFormat = "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'";
    private const string BlocklistColumns =
        "id, name, url, enabled, domain_count, last_updated, last_error, created_at";
    private const string RuleColumns = "id, domain, type, include_subdomains, comment, enabled, created_at";

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            block_mode TEXT NOT NULL,
            cache_enabled INTEGER NOT NULL,
            refresh_interval_hours INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings_upstreams (
            position INTEGER PRIMARY KEY,
            address TEXT NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS blocklists (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            url TEXT NOT NULL COLLATE NOCASE UNIQUE,
            enabled INTEGER NOT NULL,
            domain_count INTEGER NOT NULL DEFAULT 0,
            last_updated TEXT,
            last_error TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS blocklist_domains (
            blocklist_id TEXT NOT NULL,
            match_type TEXT NOT NULL CHECK (match_type IN ('exact', 'suffix')),
            domain TEXT NOT NULL,
            PRIMARY KEY (blocklist_id, match_type, domain),
            FOREIGN KEY (blocklist_id) REFERENCES blocklists(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS blocklist_blobs (
            blocklist_id TEXT PRIMARY KEY,
            data BLOB NOT NULL,
            FOREIGN KEY (blocklist_id) REFERENCES blocklists(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS manual_rules (
            id TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            type TEXT NOT NULL CHECK (type IN ('block', 'allow')),
            include_subdomains INTEGER NOT NULL,
            comment TEXT NOT NULL DEFAULT '',
            enabled INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (domain, type)
        );
        CREATE TABLE IF NOT EXISTS clients (
            ip TEXT PRIMARY KEY,
            name TEXT NOT NULL
        );
        """;

    private readonly string _dataDir;
    private volatile Settings _settings;

    /// <summary>
    /// Opens or creates void.db in <paramref name="dataDir"/>. On first run it imports a legacy
    /// state.json and its lists/*.list files, if present.
    /// </summary>
    public Store(string dataDir)
    {
        if (string.IsNullOrWhiteSpace(dataDir))
        {
            throw StoreException.Invalid("data directory cannot be empty");
        }
        Directory.CreateDirectory(dataDir);
        _dataDir = dataDir;
        DatabasePath = Path.Combine(dataDir, "void.db");
        Database = new Database(DatabasePath);
        try
        {
            CreateSchema(Database);
            InitializeOrMigrate();
            MigrateDomainRows();
            _settings = LoadSettings();
        }
        catch
        {
            Database.Dispose();
            throw;
        }
    }

    public Database Database { get; }

    public string DatabasePath { get; }

    /// <summary>The current settings. The returned object never changes.</summary>
    public Settings Settings => _settings;

    public void Dispose() => Database.Dispose();

    internal static void CreateSchema(Database database) => database.Execute(Schema);

    // Settings

    /// <summary>Validates, normalizes and saves settings.</summary>
    public Settings UpdateSettings(Settings next)
    {
        if (next.Upstreams is not { Count: > 0 })
        {
            throw StoreException.Invalid("at least one upstream DNS server is required");
        }
        var upstreams = next.Upstreams.Select(NormalizeUpstream).Distinct(StringComparer.Ordinal).ToArray();
        if (!BlockMode.IsValid(next.BlockMode))
        {
            throw StoreException.Invalid("block_mode must be 'null' or 'nxdomain'");
        }
        if (next.RefreshIntervalHours is < 1 or > 168)
        {
            throw StoreException.Invalid("refresh_interval_hours must be between 1 and 168");
        }

        var saved = next with { Upstreams = upstreams };
        Database.Transact(connection =>
        {
            WriteSettings(connection, saved);
        });
        _settings = saved;
        return saved;
    }

    /// <summary>Validates an upstream DNS server address and normalizes it to host:port.</summary>
    public static string NormalizeUpstream(string? address)
    {
        var text = address?.Trim() ?? "";
        if (text.Length == 0)
        {
            throw StoreException.Invalid("empty upstream address");
        }
        if (IpText.TryNormalize(text, out var ip))
        {
            return HostPort.Join(ip, "53");
        }
        if (!text.Contains(':') && DomainName.TryNormalize(text, out _))
        {
            return HostPort.Join(text.ToLowerInvariant(), "53");
        }
        if (!HostPort.TrySplit(text, out var host, out var port) || host.Length == 0 || port.Length == 0)
        {
            throw StoreException.Invalid($"invalid upstream \"{address}\"");
        }
        if (!IpText.IsAddress(host) && !DomainName.TryNormalize(host, out _))
        {
            throw StoreException.Invalid($"invalid upstream host \"{host}\"");
        }
        return HostPort.Join(host, port);
    }

    private Settings LoadSettings() => Database.Read(connection =>
    {
        var upstreams = connection.Query(
            "SELECT address FROM settings_upstreams ORDER BY position ASC", r => r.GetString(0));
        return Sanitize(connection.Query(
            "SELECT block_mode, cache_enabled, refresh_interval_hours FROM settings WHERE id = 1",
            r => new Settings
            {
                Upstreams = upstreams,
                BlockMode = r.GetString(0),
                CacheEnabled = r.GetBoolean(1),
                RefreshIntervalHours = r.GetInt32(2),
            }).Single());
    });

    private static Settings Sanitize(Settings settings) => settings with
    {
        Upstreams = settings.Upstreams is { Count: > 0 } ? settings.Upstreams : Settings.DefaultUpstreams,
        BlockMode = BlockMode.IsValid(settings.BlockMode) ? settings.BlockMode : BlockMode.Null,
        RefreshIntervalHours = settings.RefreshIntervalHours > 0
            ? settings.RefreshIntervalHours
            : Settings.DefaultRefreshIntervalHours,
    };

    private static void WriteSettings(SqliteConnection connection, Settings settings)
    {
        connection.Execute(
            """
            INSERT INTO settings (id, block_mode, cache_enabled, refresh_interval_hours)
            VALUES (1, $1, $2, $3)
            ON CONFLICT(id) DO UPDATE SET
                block_mode = excluded.block_mode,
                cache_enabled = excluded.cache_enabled,
                refresh_interval_hours = excluded.refresh_interval_hours
            """,
            settings.BlockMode, settings.CacheEnabled, settings.RefreshIntervalHours);
        connection.Execute("DELETE FROM settings_upstreams");
        for (var i = 0; i < settings.Upstreams!.Count; i++)
        {
            connection.Execute(
                "INSERT INTO settings_upstreams (position, address) VALUES ($1, $2)", i, settings.Upstreams[i]);
        }
    }

    // Blocklists

    public List<Blocklist> ListBlocklists() => Database.Read(connection =>
        connection.Query($"SELECT {BlocklistColumns} FROM blocklists ORDER BY rowid ASC", ReadBlocklist));

    public Blocklist GetBlocklist(string id) => Database.Read(connection => FindBlocklist(connection, id));

    public Blocklist AddBlocklist(string? name, string? url, bool enabled)
    {
        name = name?.Trim() ?? "";
        url = url?.Trim() ?? "";
        if (name.Length == 0)
        {
            throw StoreException.Invalid("blocklist name is required");
        }
        if (BlocklistFetcher.ValidateUrl(url) is { } problem)
        {
            throw StoreException.Invalid(problem);
        }

        var blocklist = new Blocklist
        {
            Id = NewId(),
            Name = name,
            Url = url,
            Enabled = enabled,
            CreatedAt = DateTime.UtcNow,
        };
        Database.Transact(connection =>
        {
            EnsureUrlUnused(connection, blocklist);
            InsertBlocklist(connection, blocklist);
        });
        return blocklist;
    }

    /// <summary>Applies <paramref name="change"/> to a blocklist and saves the result.</summary>
    public Blocklist UpdateBlocklist(string id, Func<Blocklist, Blocklist> change) => Database.Transact(connection =>
    {
        var updated = change(FindBlocklist(connection, id));
        EnsureUrlUnused(connection, updated);
        connection.Execute(
            """
            UPDATE blocklists
            SET name = $1, url = $2, enabled = $3, domain_count = $4, last_updated = $5, last_error = $6
            WHERE id = $7
            """,
            updated.Name, updated.Url, updated.Enabled, updated.DomainCount,
            FormatTimestamp(updated.LastUpdated), updated.LastError ?? "", id);
        return updated;
    });

    /// <summary>Deletes a blocklist. Its cached domains go with it, through a foreign key cascade.</summary>
    public void DeleteBlocklist(string id) => DeleteOne("DELETE FROM blocklists WHERE id = $1", id);

    /// <summary>Replaces the cached domains of a blocklist.</summary>
    public void SaveBlocklistDomains(string id, ParsedList domains) => Database.Transact(connection =>
    {
        FindBlocklist(connection, id);
        ReplaceDomains(connection, id, domains);
    });

    /// <summary>Reads the cached domains of a blocklist, or an empty list if there are none.</summary>
    public ParsedList LoadBlocklistDomains(string id)
    {
        var blob = Database.Read(connection => connection.Query(
            "SELECT data FROM blocklist_blobs WHERE blocklist_id = $1", r => r.GetFieldValue<byte[]>(0), id));
        return blob.Count == 0 ? ParsedList.Empty : DomainBlob.Decode(blob[0]);
    }

    private static Blocklist FindBlocklist(SqliteConnection connection, string id) =>
        connection.Query($"SELECT {BlocklistColumns} FROM blocklists WHERE id = $1", ReadBlocklist, id)
            .SingleOrDefault() ?? throw StoreException.NotFound("blocklist not found");

    private static void EnsureUrlUnused(SqliteConnection connection, Blocklist blocklist)
    {
        if (connection.Exists(
            "SELECT 1 FROM blocklists WHERE url = $1 COLLATE NOCASE AND id != $2 LIMIT 1",
            blocklist.Url, blocklist.Id))
        {
            throw StoreException.Duplicate("blocklist URL already configured");
        }
    }

    private static void InsertBlocklist(SqliteConnection connection, Blocklist blocklist) => connection.Execute(
        $"INSERT INTO blocklists ({BlocklistColumns}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        blocklist.Id, blocklist.Name, blocklist.Url, blocklist.Enabled, blocklist.DomainCount,
        FormatTimestamp(blocklist.LastUpdated), blocklist.LastError ?? "", FormatTimestamp(blocklist.CreatedAt));

    private static void ReplaceDomains(SqliteConnection connection, string id, ParsedList domains)
    {
        connection.Execute("DELETE FROM blocklist_domains WHERE blocklist_id = $1", id);
        if (domains.TotalCount == 0)
        {
            connection.Execute("DELETE FROM blocklist_blobs WHERE blocklist_id = $1", id);
            return;
        }
        connection.Execute(
            """
            INSERT INTO blocklist_blobs (blocklist_id, data) VALUES ($1, $2)
            ON CONFLICT(blocklist_id) DO UPDATE SET data = excluded.data
            """,
            id, DomainBlob.Encode(domains));
    }

    private static Blocklist ReadBlocklist(SqliteDataReader row) => new()
    {
        Id = row.GetString(0),
        Name = row.GetString(1),
        Url = row.GetString(2),
        Enabled = row.GetBoolean(3),
        DomainCount = row.GetInt32(4),
        LastUpdated = row.IsDBNull(5) || row.GetString(5).Length == 0 ? null : ParseTimestamp(row.GetString(5)),
        LastError = NullIfEmpty(row.GetString(6)),
        CreatedAt = ParseTimestamp(row.GetString(7)),
    };

    // Manual rules

    public List<ManualRule> ListRules() => Database.Read(connection =>
        connection.Query($"SELECT {RuleColumns} FROM manual_rules ORDER BY rowid ASC", ReadRule));

    /// <summary>Adds a rule. A "*." prefix on the domain is removed and turns on subdomain matching.</summary>
    public ManualRule AddRule(string? domain, string? type, bool includeSubdomains, string? comment, bool enabled)
    {
        if (!DomainName.TryNormalizeRule(domain ?? "", out var normalized, out var wildcard))
        {
            throw StoreException.Invalid($"invalid domain \"{domain}\"");
        }
        if (!RuleType.IsValid(type))
        {
            throw StoreException.Invalid("rule type must be 'block' or 'allow'");
        }

        var rule = new ManualRule
        {
            Id = NewId(),
            Domain = normalized,
            Type = type!,
            IncludeSubdomains = includeSubdomains || wildcard,
            Comment = NullIfEmpty(comment?.Trim()),
            Enabled = enabled,
            CreatedAt = DateTime.UtcNow,
        };
        Database.Transact(connection =>
        {
            EnsureRuleUnused(connection, rule);
            InsertRule(connection, rule);
        });
        return rule;
    }

    /// <summary>Applies <paramref name="change"/> to a rule and saves the result.</summary>
    public ManualRule UpdateRule(string id, Func<ManualRule, ManualRule> change) => Database.Transact(connection =>
    {
        var current = connection.Query($"SELECT {RuleColumns} FROM manual_rules WHERE id = $1", ReadRule, id)
            .SingleOrDefault() ?? throw StoreException.NotFound();
        var updated = change(current);
        EnsureRuleUnused(connection, updated);
        connection.Execute(
            """
            UPDATE manual_rules
            SET domain = $1, type = $2, include_subdomains = $3, comment = $4, enabled = $5
            WHERE id = $6
            """,
            updated.Domain, updated.Type, updated.IncludeSubdomains, updated.Comment ?? "", updated.Enabled, id);
        return updated;
    });

    public void DeleteRule(string id) => DeleteOne("DELETE FROM manual_rules WHERE id = $1", id);

    private static void EnsureRuleUnused(SqliteConnection connection, ManualRule rule)
    {
        if (connection.Exists(
            "SELECT 1 FROM manual_rules WHERE domain = $1 AND type = $2 AND id != $3 LIMIT 1",
            rule.Domain, rule.Type, rule.Id))
        {
            throw StoreException.Duplicate($"{rule.Type} rule for {rule.Domain} already exists");
        }
    }

    private static void InsertRule(SqliteConnection connection, ManualRule rule) => connection.Execute(
        $"INSERT INTO manual_rules ({RuleColumns}) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        rule.Id, rule.Domain, rule.Type, rule.IncludeSubdomains, rule.Comment ?? "", rule.Enabled,
        FormatTimestamp(rule.CreatedAt));

    private static ManualRule ReadRule(SqliteDataReader row) => new()
    {
        Id = row.GetString(0),
        Domain = row.GetString(1),
        Type = row.GetString(2),
        IncludeSubdomains = row.GetBoolean(3),
        Comment = NullIfEmpty(row.GetString(4)),
        Enabled = row.GetBoolean(5),
        CreatedAt = ParseTimestamp(row.GetString(6)),
    };

    // Client names

    public List<Client> ListClients() => Database.Read(connection => connection.Query(
        "SELECT ip, name FROM clients ORDER BY name COLLATE NOCASE, ip",
        r => new Client(r.GetString(0), r.GetString(1))));

    /// <summary>
    /// Names an IP, replacing any existing name. Several IPs may share a name, such as the IPv4 and IPv6
    /// addresses of one device.
    /// </summary>
    public Client SetClientName(string ip, string? name)
    {
        var client = new Client(NormalizeClientIp(ip), name?.Trim() ?? "");
        if (client.Name.Length == 0)
        {
            throw StoreException.Invalid("name is required");
        }
        if (client.Name.EnumerateRunes().Count() > MaxClientNameLength)
        {
            throw StoreException.Invalid($"name must be at most {MaxClientNameLength} characters");
        }
        Database.Execute(
            """
            INSERT INTO clients (ip, name) VALUES ($1, $2)
            ON CONFLICT(ip) DO UPDATE SET name = excluded.name
            """,
            client.Ip, client.Name);
        return client;
    }

    public void DeleteClient(string ip) => DeleteOne("DELETE FROM clients WHERE ip = $1", NormalizeClientIp(ip));

    /// <summary>Returns the same text the DNS server records in query logs.</summary>
    private static string NormalizeClientIp(string ip) => IpText.TryNormalize(ip.Trim(), out var normalized)
        ? normalized
        : throw StoreException.Invalid($"invalid IP address \"{ip}\"");

    // Migrations

    private void InitializeOrMigrate()
    {
        if (Database.Read(connection => connection.Exists("SELECT 1 FROM settings WHERE id = 1")))
        {
            return;
        }

        var legacyPath = Path.Combine(_dataDir, "state.json");
        if (!File.Exists(legacyPath))
        {
            Database.Transact(connection => WriteSettings(connection, Settings.Default));
            return;
        }

        var state = JsonSerializer.Deserialize(File.ReadAllBytes(legacyPath), ApiJson.Default.LegacyState) ?? new();
        Database.Transact(connection =>
        {
            WriteSettings(connection, Sanitize(state.Settings ?? new()));
            foreach (var blocklist in state.Blocklists ?? [])
            {
                InsertBlocklist(connection, blocklist with { CreatedAt = OrNow(blocklist.CreatedAt) });
                ReplaceDomains(connection, blocklist.Id,
                    ReadLegacyList(Path.Combine(_dataDir, "lists", $"{blocklist.Id}.list")));
            }
            foreach (var rule in state.ManualRules ?? [])
            {
                InsertRule(connection, rule with { CreatedAt = OrNow(rule.CreatedAt) });
            }
        });

        try
        {
            File.Move(legacyPath, $"{legacyPath}.migrated", overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // The rename only marks the file as migrated. The database is what counts from now on.
            Log.Write($"store: rename {legacyPath}: {e.Message}");
        }
    }

    private static ParsedList ReadLegacyList(string path)
    {
        if (!File.Exists(path))
        {
            return ParsedList.Empty;
        }
        var lines = File.ReadAllLines(path);
        return new ParsedList(Entries("E:"), Entries("S:"));

        string[] Entries(string prefix) =>
            [.. lines.Where(l => l.StartsWith(prefix, StringComparison.Ordinal)).Select(l => l[prefix.Length..])];
    }

    /// <summary>Moves domains that an older version stored one per row into compressed blobs.</summary>
    private void MigrateDomainRows()
    {
        var ids = Database.Read(connection =>
            connection.Query("SELECT DISTINCT blocklist_id FROM blocklist_domains", r => r.GetString(0)));
        foreach (var id in ids)
        {
            Database.Transact(connection =>
            {
                var rows = connection.Query(
                    "SELECT match_type, domain FROM blocklist_domains WHERE blocklist_id = $1",
                    r => (Type: r.GetString(0), Domain: r.GetString(1)), id);
                ReplaceDomains(connection, id, new ParsedList(
                    [.. rows.Where(r => r.Type == "exact").Select(r => r.Domain)],
                    [.. rows.Where(r => r.Type == "suffix").Select(r => r.Domain)]));
            });
        }
    }

    // Helpers

    private void DeleteOne(string sql, string key)
    {
        if (Database.Execute(sql, key) == 0)
        {
            throw StoreException.NotFound();
        }
    }

    private static string? FormatTimestamp(DateTime? time) =>
        time?.ToUniversalTime().ToString(TimestampFormat, CultureInfo.InvariantCulture);

    private static DateTime ParseTimestamp(string text) =>
        DateTimeOffset.Parse(text, CultureInfo.InvariantCulture).UtcDateTime;

    private static DateTime OrNow(DateTime time) => time == default ? DateTime.UtcNow : time;

    private static string? NullIfEmpty(string? text) => string.IsNullOrEmpty(text) ? null : text;

    private static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
}
