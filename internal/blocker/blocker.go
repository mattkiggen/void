package blocker

import (
	"strings"
	"sync/atomic"
	"time"

	"github.com/mattkiggen/void/internal/blocklist"
	"github.com/mattkiggen/void/internal/store"
)

// ListData pairs a blocklist's metadata with its parsed domain entries.
type ListData struct {
	List    store.Blocklist
	Domains *blocklist.ParsedList
}

// Decision describes the blocker evaluation outcome for a queried domain.
type Decision struct {
	Blocked       bool   `json:"blocked"`
	Reason        string `json:"reason"`
	Source        string `json:"source,omitempty"`
	MatchedDomain string `json:"matched_domain,omitempty"`
}

type snapshot struct {
	allowExact        map[string]string
	allowSuffix       map[string]string
	manualBlockExact  map[string]string
	manualBlockSuffix map[string]string
	listBlockExact    map[string]string
	listBlockSuffix   map[string]string
	totalBlocked      int
}

// Blocker evaluates domain queries against allowlists, manual rules, and blocklists
// using an atomically swapped lock-free snapshot.
type Blocker struct {
	snap        atomic.Pointer[snapshot]
	pausedUntil atomic.Int64 // 0 = active, -1 = paused indefinitely, >0 = unix nano deadline
}

// New creates a Blocker initialized with an empty snapshot.
func New() *Blocker {
	b := &Blocker{}
	b.snap.Store(&snapshot{
		allowExact:        map[string]string{},
		allowSuffix:       map[string]string{},
		manualBlockExact:  map[string]string{},
		manualBlockSuffix: map[string]string{},
		listBlockExact:    map[string]string{},
		listBlockSuffix:   map[string]string{},
	})
	return b
}

// Rebuild constructs a new matching snapshot from rules and enabled blocklists
// and swaps it atomically.
func (b *Blocker) Rebuild(rules []store.ManualRule, lists []ListData) {
	s := &snapshot{
		allowExact:        make(map[string]string),
		allowSuffix:       make(map[string]string),
		manualBlockExact:  make(map[string]string),
		manualBlockSuffix: make(map[string]string),
		listBlockExact:    make(map[string]string),
		listBlockSuffix:   make(map[string]string),
	}

	uniqueBlocked := make(map[string]struct{})

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Domain)), ".")
		if d == "" {
			continue
		}
		label := d
		if r.Comment != "" {
			label = r.Comment
		}
		switch r.Type {
		case store.RuleTypeAllow:
			if r.IncludeSubdomains {
				s.allowSuffix[d] = label
			} else {
				s.allowExact[d] = label
			}
		case store.RuleTypeBlock:
			uniqueBlocked[d] = struct{}{}
			if r.IncludeSubdomains {
				s.manualBlockSuffix[d] = label
			} else {
				s.manualBlockExact[d] = label
			}
		}
	}

	for _, item := range lists {
		if !item.List.Enabled || item.Domains == nil {
			continue
		}
		name := item.List.Name
		for _, d := range item.Domains.Exact {
			uniqueBlocked[d] = struct{}{}
			if _, exists := s.listBlockExact[d]; !exists {
				s.listBlockExact[d] = name
			}
		}
		for _, d := range item.Domains.Suffix {
			uniqueBlocked[d] = struct{}{}
			if _, exists := s.listBlockSuffix[d]; !exists {
				s.listBlockSuffix[d] = name
			}
		}
	}

	s.totalBlocked = len(uniqueBlocked)
	b.snap.Store(s)
}

// TotalBlockedDomains returns the number of unique blocked domains in the active snapshot.
func (b *Blocker) TotalBlockedDomains() int {
	return b.snap.Load().totalBlocked
}

// SetPaused pauses or resumes DNS blocking. When paused is true and duration <= 0,
// blocking is paused indefinitely until resumed.
func (b *Blocker) SetPaused(paused bool, duration time.Duration) {
	if !paused {
		b.pausedUntil.Store(0)
		return
	}
	if duration <= 0 {
		b.pausedUntil.Store(-1)
		return
	}
	b.pausedUntil.Store(time.Now().Add(duration).UnixNano())
}

// ProtectionStatus reports whether blocking is currently active and, if temporarily paused,
// the pause expiration time.
func (b *Blocker) ProtectionStatus() (enabled bool, pausedUntil *time.Time) {
	val := b.pausedUntil.Load()
	if val == 0 {
		return true, nil
	}
	if val == -1 {
		return false, nil
	}
	until := time.Unix(0, val).UTC()
	if time.Now().After(until) {
		b.pausedUntil.CompareAndSwap(val, 0)
		return true, nil
	}
	return false, &until
}

// Check evaluates a domain according to strict precedence:
// paused -> manual allow -> manual block -> blocklists -> allowed by default.
func (b *Blocker) Check(domain string) Decision {
	if enabled, _ := b.ProtectionStatus(); !enabled {
		return Decision{
			Blocked: false,
			Reason:  "paused",
		}
	}

	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return Decision{Blocked: false, Reason: "default"}
	}

	s := b.snap.Load()

	if src, ok := s.allowExact[d]; ok {
		return Decision{Blocked: false, Reason: "allow_manual", Source: src, MatchedDomain: d}
	}
	if matched, src, ok := matchSuffix(d, s.allowSuffix); ok {
		return Decision{Blocked: false, Reason: "allow_manual", Source: src, MatchedDomain: matched}
	}

	if src, ok := s.manualBlockExact[d]; ok {
		return Decision{Blocked: true, Reason: "block_manual", Source: src, MatchedDomain: d}
	}
	if matched, src, ok := matchSuffix(d, s.manualBlockSuffix); ok {
		return Decision{Blocked: true, Reason: "block_manual", Source: src, MatchedDomain: matched}
	}

	if src, ok := s.listBlockExact[d]; ok {
		return Decision{Blocked: true, Reason: "block_list", Source: src, MatchedDomain: d}
	}
	if matched, src, ok := matchSuffix(d, s.listBlockSuffix); ok {
		return Decision{Blocked: true, Reason: "block_list", Source: src, MatchedDomain: matched}
	}

	return Decision{Blocked: false, Reason: "default"}
}

func matchSuffix(domain string, table map[string]string) (matched string, source string, ok bool) {
	if len(table) == 0 {
		return "", "", false
	}
	cur := domain
	for {
		if src, exists := table[cur]; exists {
			return cur, src, true
		}
		idx := strings.IndexByte(cur, '.')
		if idx == -1 || idx+1 >= len(cur) {
			return "", "", false
		}
		cur = cur[idx+1:]
	}
}
