using System.Diagnostics.CodeAnalysis;
using VoidDns.Protocol;

namespace VoidDns.Server;

internal readonly record struct CacheKey(string Domain, ushort Type, ushort Class);

/// <summary>A bounded, thread-safe cache of raw DNS responses that honors their TTL.</summary>
internal sealed class DnsCache(TimeProvider? timeProvider = null)
{
    public const int MaxEntries = 10_000;

    private const uint MaxTtlSeconds = 3600;
    private const int MaxExpiredSweep = 16;

    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly Lock _lock = new();
    private readonly Dictionary<CacheKey, LinkedListNode<Entry>> _entries = [];
    private readonly LinkedList<Entry> _byAge = []; // Oldest first.

    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _entries.Count;
            }
        }
    }

    /// <summary>Returns a copy of a cached response, with its transaction ID set to <paramref name="id"/>.</summary>
    public bool TryGet(CacheKey key, ushort id, [NotNullWhen(true)] out byte[]? response)
    {
        response = null;
        byte[] cached;
        lock (_lock)
        {
            if (!_entries.TryGetValue(key, out var node))
            {
                return false;
            }
            if (IsExpired(node.Value))
            {
                Remove(node);
                return false;
            }
            cached = node.Value.Response;
        }
        response = DnsMessage.WithTransactionId(cached, id);
        return true;
    }

    public void Set(CacheKey key, byte[] response, uint ttlSeconds)
    {
        if (ttlSeconds == 0 || response.Length < DnsHeader.Size)
        {
            return;
        }
        var expiresAt = _time.GetTimestamp() + (Math.Min(ttlSeconds, MaxTtlSeconds) * _time.TimestampFrequency);

        lock (_lock)
        {
            if (_entries.TryGetValue(key, out var existing))
            {
                Remove(existing);
            }
            // Drop a few expired entries from the old end, then make room if the cache is full.
            for (var i = 0; i < MaxExpiredSweep && _byAge.First is { } oldest && IsExpired(oldest.Value); i++)
            {
                Remove(oldest);
            }
            while (_entries.Count >= MaxEntries)
            {
                Remove(_byAge.First!);
            }
            _entries[key] = _byAge.AddLast(new Entry(key, response, expiresAt));
        }
    }

    public void Flush()
    {
        lock (_lock)
        {
            _entries.Clear();
            _byAge.Clear();
        }
    }

    private bool IsExpired(in Entry entry) => _time.GetTimestamp() > entry.ExpiresAt;

    private void Remove(LinkedListNode<Entry> node)
    {
        _entries.Remove(node.Value.Key);
        _byAge.Remove(node);
    }

    private readonly record struct Entry(CacheKey Key, byte[] Response, long ExpiresAt);
}
