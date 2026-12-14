package dnsserver

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/mattkiggen/void/dnsmsg"
)

func TestCacheBoundsExpiryAndConcurrency(t *testing.T) {
	c := NewCache()
	pkt, err := dnsmsg.BuildQuery(0x1111, "example.com", dnsmsg.TypeA, dnsmsg.ClassIN)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}

	// Fill past maxCacheEntries to exercise O(1) eviction.
	for i := 0; i < maxCacheEntries+500; i++ {
		domain := fmt.Sprintf("host-%d.example.com", i)
		c.Set(domain, dnsmsg.TypeA, dnsmsg.ClassIN, pkt, 60)
	}
	if c.Len() != maxCacheEntries {
		t.Fatalf("Len() = %d, want %d", c.Len(), maxCacheEntries)
	}

	// Oldest entries should have been evicted.
	if _, ok := c.Get("host-0.example.com", dnsmsg.TypeA, dnsmsg.ClassIN, 0x2222); ok {
		t.Fatalf("expected oldest entry to be evicted")
	}

	// Newest entry should still be present with rewritten TX ID.
	last := fmt.Sprintf("host-%d.example.com", maxCacheEntries+499)
	got, ok := c.Get(last, dnsmsg.TypeA, dnsmsg.ClassIN, 0x3333)
	if !ok {
		t.Fatalf("expected newest entry to be cached")
	}
	hdr, _ := dnsmsg.ParseHeader(got)
	if hdr.ID != 0x3333 {
		t.Fatalf("expected TX ID 0x3333, got 0x%x", hdr.ID)
	}

	// Updating an existing key refreshes its position without growing Len().
	c.Set(last, dnsmsg.TypeA, dnsmsg.ClassIN, pkt, 120)
	if c.Len() != maxCacheEntries {
		t.Fatalf("Len() after update = %d, want %d", c.Len(), maxCacheEntries)
	}

	// TTL expiration.
	c.Flush()
	if c.Len() != 0 {
		t.Fatalf("expected empty cache after Flush, got %d", c.Len())
	}
	c.Set("short.test", dnsmsg.TypeA, dnsmsg.ClassIN, pkt, 1)
	c.mu.Lock()
	if node, exists := c.entries[cacheKey{domain: "short.test", qtype: dnsmsg.TypeA, qclass: dnsmsg.ClassIN}]; exists {
		node.expiresAt = time.Now().Add(-time.Second)
	}
	c.mu.Unlock()
	if _, ok := c.Get("short.test", dnsmsg.TypeA, dnsmsg.ClassIN, 1); ok {
		t.Fatalf("expected expired entry to miss")
	}

	// Concurrent Get/Set under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				dom := fmt.Sprintf("conc-%d.test", (id*500+i)%200)
				if i%3 == 0 {
					c.Set(dom, dnsmsg.TypeA, dnsmsg.ClassIN, pkt, 60)
				} else {
					c.Get(dom, dnsmsg.TypeA, dnsmsg.ClassIN, uint16(i))
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkCacheEvict(b *testing.B) {
	c := NewCache()
	pkt, _ := dnsmsg.BuildQuery(0x1111, "example.com", dnsmsg.TypeA, dnsmsg.ClassIN)
	keys := make([]string, maxCacheEntries+1000)
	for i := range keys {
		keys[i] = fmt.Sprintf("bench-%d.example.com", i)
	}
	for i := 0; i < maxCacheEntries; i++ {
		c.Set(keys[i], dnsmsg.TypeA, dnsmsg.ClassIN, pkt, 300)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := keys[maxCacheEntries+(i%1000)]
		c.Set(k, dnsmsg.TypeA, dnsmsg.ClassIN, pkt, 300)
	}
}
