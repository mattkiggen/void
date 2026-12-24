using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Data.Sqlite;
using SQLitePCL;

namespace VoidDns.Storage;

/// <summary>
/// Owns the SQLite connections: one writer, used by one caller at a time, and a small pool of read-only
/// connections that work alongside it thanks to WAL mode.
/// </summary>
internal sealed class Database : IDisposable
{
    private const int MaxReaders = 4;
    private const int BusyTimeoutSeconds = 5;

    private readonly string _path;
    private readonly SqliteConnection _writer;
    private readonly Lock _writeLock = new();
    private readonly ConcurrentBag<SqliteConnection> _idleReaders = [];
    private readonly SemaphoreSlim _readerSlots = new(MaxReaders);

    static Database()
    {
        if (OperatingSystem.IsLinux())
        {
            // The unversioned libsqlite3.so is only installed with development packages.
            NativeLibrary.SetDllImportResolver(
                typeof(SQLite3Provider_sqlite3).Assembly,
                (name, _, _) => name == "sqlite3" ? NativeLibrary.Load("libsqlite3.so.0") : 0);
        }
        raw.SetProvider(new SQLite3Provider_sqlite3());
    }

    public Database(string path)
    {
        _path = System.IO.Path.GetFullPath(path);
        _writer = Open(SqliteOpenMode.ReadWriteCreate, "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
    }

    /// <summary>Runs <paramref name="action"/> on the writer connection, without a transaction.</summary>
    public T Write<T>(Func<SqliteConnection, T> action)
    {
        lock (_writeLock)
        {
            return action(_writer);
        }
    }

    public int Execute(string sql, params ReadOnlySpan<object?> args)
    {
        lock (_writeLock)
        {
            return _writer.Execute(sql, args);
        }
    }

    /// <summary>Runs <paramref name="action"/> in a transaction, which rolls back if it throws.</summary>
    public T Transact<T>(Func<SqliteConnection, T> action)
    {
        lock (_writeLock)
        {
            using var transaction = _writer.BeginTransaction();
            var result = action(_writer);
            transaction.Commit();
            return result;
        }
    }

    /// <inheritdoc cref="Transact{T}"/>
    public void Transact(Action<SqliteConnection> action) => Transact(connection =>
    {
        action(connection);
        return 0;
    });

    /// <summary>Runs <paramref name="action"/> on a read-only connection.</summary>
    public T Read<T>(Func<SqliteConnection, T> action)
    {
        _readerSlots.Wait();
        try
        {
            if (!_idleReaders.TryTake(out var connection))
            {
                connection = Open(SqliteOpenMode.ReadWrite, "PRAGMA query_only = ON;");
            }
            try
            {
                return action(connection);
            }
            finally
            {
                _idleReaders.Add(connection);
            }
        }
        finally
        {
            _readerSlots.Release();
        }
    }

    public void Dispose()
    {
        while (_idleReaders.TryTake(out var reader))
        {
            reader.Dispose();
        }
        lock (_writeLock)
        {
            _writer.Dispose();
        }
    }

    private SqliteConnection Open(SqliteOpenMode mode, string pragmas)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = _path,
            Mode = mode,
            ForeignKeys = true,
            Pooling = false,
            DefaultTimeout = BusyTimeoutSeconds,
        }.ConnectionString);
        try
        {
            connection.Open();
            connection.Execute($"PRAGMA busy_timeout = {BusyTimeoutSeconds * 1000}; {pragmas}");
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }
}

/// <summary>Shorthand for commands whose parameters are written as $1, $2 and so on.</summary>
internal static class SqliteExtensions
{
    public static int Execute(this SqliteConnection connection, string sql, params ReadOnlySpan<object?> args)
    {
        using var command = connection.Command(sql, args);
        return command.ExecuteNonQuery();
    }

    public static List<T> Query<T>(
        this SqliteConnection connection, string sql, Func<SqliteDataReader, T> map, params ReadOnlySpan<object?> args)
    {
        using var command = connection.Command(sql, args);
        using var reader = command.ExecuteReader();
        var rows = new List<T>();
        while (reader.Read())
        {
            rows.Add(map(reader));
        }
        return rows;
    }

    public static bool Exists(this SqliteConnection connection, string sql, params ReadOnlySpan<object?> args)
    {
        using var command = connection.Command(sql, args);
        return command.ExecuteScalar() is not null;
    }

    private static SqliteCommand Command(this SqliteConnection connection, string sql, ReadOnlySpan<object?> args)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        for (var i = 0; i < args.Length; i++)
        {
            command.Parameters.AddWithValue(
                string.Create(CultureInfo.InvariantCulture, $"${i + 1}"), args[i] ?? DBNull.Value);
        }
        return command;
    }
}
