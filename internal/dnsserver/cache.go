package dnsserver

import (
	"sync"
	"time"

	"github.com/mattkiggen/void/internal/dnsmsg"
)

const (
	maxCacheEntries = 10000
	maxCacheTTL     = 3600 * time.Second
)

type cacheKey struct {
	domain string
	qtype  uint16
	qclass uint16
}

type cacheEntry struct {
	rawResp   []byte
	expiresAt time.Time
	inserted  time.Time
}

// Cache is a bounded thread-safe TTL cache for raw DNS wire responses.
type Cache struct {
	mu      sync.Mutex
	entries map[cacheKey]cacheEntry
	maxSize int
}

// NewCache creates a DNS response cache with capacity maxCacheEntries.
func NewCache() *Cache {
	return &Cache{
		entries: make(map[cacheKey]cacheEntry),
		maxSize: maxCacheEntries,
	}
}

// Get returns a copy of the cached response with its Transaction ID rewritten to txID.
func (c *Cache) Get(domain string, qtype, qclass uint16, txID uint16) ([]byte, bool) {
	now := time.Now()
	key := cacheKey{domain: domain, qtype: qtype, qclass: qclass}

	c.mu.Lock()
	entry, ok := c.entries[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	if now.After(entry.expiresAt) {
		delete(c.entries, key)
		c.mu.Unlock()
		return nil, false
	}
	raw := entry.rawResp
	c.mu.Unlock()

	return dnsmsg.SetTransactionID(raw, txID), true
}

// Set stores a DNS response packet in the cache with ttlSeconds (clamped to 3600s).
func (c *Cache) Set(domain string, qtype, qclass uint16, rawResp []byte, ttlSeconds uint32) {
	if ttlSeconds == 0 || len(rawResp) < 12 {
		return
	}
	ttl := time.Duration(ttlSeconds) * time.Second
	if ttl > maxCacheTTL {
		ttl = maxCacheTTL
	}
	now := time.Now()
	copied := make([]byte, len(rawResp))
	copy(copied, rawResp)

	key := cacheKey{domain: domain, qtype: qtype, qclass: qclass}

	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxSize {
		c.evictLocked(now)
	}
	c.entries[key] = cacheEntry{
		rawResp:   copied,
		expiresAt: now.Add(ttl),
		inserted:  now,
	}
}

// Flush removes all cached entries.
func (c *Cache) Flush() {
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

// Len returns the current number of entries in the cache.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *Cache) evictLocked(now time.Time) {
	for k, v := range c.entries {
		if now.After(v.expiresAt) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) < c.maxSize {
		return
	}
	// Evict oldest ~10% of entries.
	toRemove := max(1, c.maxSize/10)
	for toRemove > 0 && len(c.entries) > 0 {
		var oldestKey cacheKey
		var oldestTime time.Time
		first := true
		for k, v := range c.entries {
			if first || v.inserted.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.inserted
				first = false
			}
		}
		delete(c.entries, oldestKey)
		toRemove--
	}
}
