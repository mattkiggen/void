package dnsserver

import (
	"sync"
	"time"

	"github.com/mattkiggen/void/dnsmsg"
)

const (
	maxCacheEntries    = 10000
	maxCacheTTL        = 3600 * time.Second
	maxExpiredSweepSet = 16
)

type cacheKey struct {
	domain string
	qtype  uint16
	qclass uint16
}

type cacheNode struct {
	key       cacheKey
	rawResp   []byte
	expiresAt time.Time
	prev      *cacheNode
	next      *cacheNode
}

// Cache is a bounded thread-safe TTL cache for raw DNS wire responses.
type Cache struct {
	mu      sync.RWMutex
	entries map[cacheKey]*cacheNode
	head    *cacheNode // oldest
	tail    *cacheNode // newest
	maxSize int
}

// NewCache creates a DNS response cache with capacity maxCacheEntries.
func NewCache() *Cache {
	return &Cache{
		entries: make(map[cacheKey]*cacheNode),
		maxSize: maxCacheEntries,
	}
}

// Get returns a copy of the cached response with its Transaction ID rewritten to txID.
func (c *Cache) Get(domain string, qtype, qclass uint16, txID uint16) ([]byte, bool) {
	now := time.Now()
	key := cacheKey{domain: domain, qtype: qtype, qclass: qclass}

	c.mu.RLock()
	node, ok := c.entries[key]
	if !ok {
		c.mu.RUnlock()
		return nil, false
	}
	if !now.After(node.expiresAt) {
		raw := node.rawResp
		c.mu.RUnlock()
		return dnsmsg.SetTransactionID(raw, txID), true
	}
	c.mu.RUnlock()

	c.mu.Lock()
	if cur, exists := c.entries[key]; exists && now.After(cur.expiresAt) {
		c.unlinkLocked(cur)
		delete(c.entries, key)
	}
	c.mu.Unlock()
	return nil, false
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
	expiresAt := now.Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()

	if node, exists := c.entries[key]; exists {
		node.rawResp = copied
		node.expiresAt = expiresAt
		c.unlinkLocked(node)
		c.appendTailLocked(node)
		return
	}

	// Opportunistically evict expired entries from the oldest end in O(1) bounded steps.
	for i := 0; i < maxExpiredSweepSet && c.head != nil; i++ {
		if !now.After(c.head.expiresAt) {
			break
		}
		oldest := c.head
		c.unlinkLocked(oldest)
		delete(c.entries, oldest.key)
	}

	for len(c.entries) >= c.maxSize && c.head != nil {
		oldest := c.head
		c.unlinkLocked(oldest)
		delete(c.entries, oldest.key)
	}

	node := &cacheNode{
		key:       key,
		rawResp:   copied,
		expiresAt: expiresAt,
	}
	c.appendTailLocked(node)
	c.entries[key] = node
}

// Flush removes all cached entries.
func (c *Cache) Flush() {
	c.mu.Lock()
	clear(c.entries)
	c.head = nil
	c.tail = nil
	c.mu.Unlock()
}

// Len returns the current number of entries in the cache.
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

func (c *Cache) unlinkLocked(n *cacheNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		c.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		c.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}

func (c *Cache) appendTailLocked(n *cacheNode) {
	n.prev = c.tail
	n.next = nil
	if c.tail != nil {
		c.tail.next = n
	} else {
		c.head = n
	}
	c.tail = n
}
