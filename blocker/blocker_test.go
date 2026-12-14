package blocker

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/mattkiggen/void/blocklist"
	"github.com/mattkiggen/void/store"
)

func TestBlockerPrecedenceAndMatching(t *testing.T) {
	b := New()

	rules := []store.ManualRule{
		{ID: "1", Domain: "ads.example.com", Type: store.RuleTypeAllow, IncludeSubdomains: false, Comment: "needed for login", Enabled: true},
		{ID: "2", Domain: "example.com", Type: store.RuleTypeBlock, IncludeSubdomains: true, Enabled: true},
		{ID: "3", Domain: "exactonly.org", Type: store.RuleTypeBlock, IncludeSubdomains: false, Enabled: true},
		{ID: "4", Domain: "disabled.org", Type: store.RuleTypeBlock, IncludeSubdomains: true, Enabled: false},
	}
	
	lists := []ListData{
		{
			List: store.Blocklist{ID: "l1", Name: "Default List", Enabled: true},
			Domains: &blocklist.ParsedList{
				Exact:  []string{"tracker.net", "ads.example.com"},
				Suffix: []string{"adnetwork.io"},
			},
		},
		{
			List: store.Blocklist{ID: "l2", Name: "Disabled List", Enabled: false},
			Domains: &blocklist.ParsedList{
				Exact: []string{"shouldnotblock.com"},
			},
		},
	}

	b.Rebuild(rules, lists)

	// Allow rule beats both manual block (suffix) and blocklist.
	if dec := b.Check("ADS.example.com."); dec.Blocked || dec.Reason != "allow_manual" || dec.Source != "needed for login" {
		t.Fatalf("expected allow_manual override, got %+v", dec)
	}

	// Subdomain blocked by manual suffix rule.
	if dec := b.Check("sub.example.com"); !dec.Blocked || dec.Reason != "block_manual" || dec.MatchedDomain != "example.com" {
		t.Fatalf("expected manual block, got %+v", dec)
	}

	// Exact-only rule blocks exact domain, not subdomain.
	if dec := b.Check("exactonly.org"); !dec.Blocked || dec.Reason != "block_manual" {
		t.Fatalf("expected exact block, got %+v", dec)
	}
	if dec := b.Check("sub.exactonly.org"); dec.Blocked {
		t.Fatalf("expected subdomain of exactonly.org to be allowed, got %+v", dec)
	}

	// Disabled rule & disabled list are ignored.
	if dec := b.Check("sub.disabled.org"); dec.Blocked {
		t.Fatalf("expected disabled rule to be ignored")
	}
	if dec := b.Check("shouldnotblock.com"); dec.Blocked {
		t.Fatalf("expected disabled list to be ignored")
	}

	// Blocklist exact & suffix matching.
	if dec := b.Check("tracker.net"); !dec.Blocked || dec.Reason != "block_list" || dec.Source != "Default List" {
		t.Fatalf("expected block_list exact match, got %+v", dec)
	}
	if dec := b.Check("cdn.adnetwork.io"); !dec.Blocked || dec.Reason != "block_list" || dec.MatchedDomain != "adnetwork.io" {
		t.Fatalf("expected block_list suffix match, got %+v", dec)
	}

	// Unlisted domain allowed.
	if dec := b.Check("golang.org"); dec.Blocked || dec.Reason != "default" {
		t.Fatalf("expected default allow, got %+v", dec)
	}

	if b.TotalBlockedDomains() != 5 {
		t.Fatalf("expected 5 unique blocked domains, got %d", b.TotalBlockedDomains())
	}
}

func TestBlockerPauseAndConcurrency(t *testing.T) {
	b := New()
	b.Rebuild([]store.ManualRule{{ID: "1", Domain: "bad.test", Type: store.RuleTypeBlock, Enabled: true}}, nil)

	if !b.Check("bad.test").Blocked {
		t.Fatalf("expected bad.test blocked initially")
	}

	// Timed pause expires quickly.
	b.SetPaused(true, 40*time.Millisecond)
	enabled, until := b.ProtectionStatus()
	if enabled || until == nil {
		t.Fatalf("expected paused with non-nil deadline")
	}
	if dec := b.Check("bad.test"); dec.Blocked || dec.Reason != "paused" {
		t.Fatalf("expected paused decision, got %+v", dec)
	}

	time.Sleep(60 * time.Millisecond)
	enabled, _ = b.ProtectionStatus()
	if !enabled || !b.Check("bad.test").Blocked {
		t.Fatalf("expected protection to resume automatically after timer")
	}

	// Indefinite pause + explicit resume.
	b.SetPaused(true, 0)
	enabled, until = b.ProtectionStatus()
	if enabled || until != nil {
		t.Fatalf("expected indefinite pause")
	}
	b.SetPaused(false, 0)
	if !b.Check("bad.test").Blocked {
		t.Fatalf("expected block after resume")
	}

	// Concurrent reads and rebuilds.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if id%2 == 0 {
					b.Check("bad.test")
				} else {
					b.Rebuild([]store.ManualRule{{ID: "1", Domain: "bad.test", Type: store.RuleTypeBlock, Enabled: true}}, nil)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestBlockerIndependentRulesAndListsRebuild(t *testing.T) {
	b := New()
	b.RebuildLists([]ListData{
		{
			List: store.Blocklist{ID: "l1", Name: "List1", Enabled: true},
			Domains: &blocklist.ParsedList{
				Exact:  []string{"exact-only.test", "overlap.test"},
				Suffix: []string{"suffix.test"},
			},
		},
	})

	if got := b.TotalBlockedDomains(); got != 3 {
		t.Fatalf("TotalBlockedDomains = %d, want 3", got)
	}

	// RebuildRules adds an overlapping manual block and a new manual block without touching lists.
	b.RebuildRules([]store.ManualRule{
		{ID: "r1", Domain: "overlap.test", Type: store.RuleTypeBlock, Enabled: true},
		{ID: "r2", Domain: "manual-only.test", Type: store.RuleTypeBlock, Enabled: true},
		{ID: "r3", Domain: "sub.suffix.test", Type: store.RuleTypeAllow, Enabled: true},
	})

	if got := b.TotalBlockedDomains(); got != 4 {
		t.Fatalf("TotalBlockedDomains with overlap = %d, want 4", got)
	}
	if dec := b.Check("sub.suffix.test"); dec.Blocked || dec.Reason != "allow_manual" {
		t.Fatalf("expected allow_manual, got %+v", dec)
	}
	if dec := b.Check("other.suffix.test"); !dec.Blocked || dec.Source != "List1" {
		t.Fatalf("expected block from List1, got %+v", dec)
	}
	if dec := b.Check("manual-only.test"); !dec.Blocked || dec.Reason != "block_manual" {
		t.Fatalf("expected block_manual, got %+v", dec)
	}
}

func BenchmarkBlockerCheck(b *testing.B) {
	blk := New()
	suffix := make([]string, 50000)
	for i := range suffix {
		suffix[i] = fmt.Sprintf("ad-%d.example.net", i)
	}
	blk.RebuildLists([]ListData{
		{
			List:    store.Blocklist{ID: "l1", Name: "BenchList", Enabled: true},
			Domains: &blocklist.ParsedList{Suffix: suffix},
		},
	})

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		blk.Check("sub.notblocked.example.org")
	}
}

func BenchmarkBlockerRebuild(b *testing.B) {
	blk := New()
	suffix := make([]string, 50000)
	for i := range suffix {
		suffix[i] = fmt.Sprintf("ad-%d.example.net", i)
	}
	lists := []ListData{
		{
			List:    store.Blocklist{ID: "l1", Name: "BenchList", Enabled: true},
			Domains: &blocklist.ParsedList{Suffix: suffix},
		},
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		blk.RebuildLists(lists)
	}
}
