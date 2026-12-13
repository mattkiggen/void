package blocker

import (
	"sync"
	"testing"
	"time"

	"github.com/mattkiggen/void/internal/blocklist"
	"github.com/mattkiggen/void/internal/store"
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
