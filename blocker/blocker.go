package blocker

import (
	"math"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mattkiggen/void/blocklist"
	"github.com/mattkiggen/void/store"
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

type rulesSnapshot struct {
	allowExact        map[string]string
	allowSuffix       map[string]string
	manualBlockExact  map[string]string
	manualBlockSuffix map[string]string
	manualBlocked     []string
}

type listsSnapshot struct {
	listNames       []string
	listBlockExact  map[string]uint16
	listBlockSuffix map[string]uint16
	uniqueCount     int
}

// Blocker evaluates domain queries against allowlists, manual rules, and blocklists
// using atomically swapped lock-free snapshots.
type Blocker struct {
	rulesSnap   atomic.Pointer[rulesSnapshot]
	listsSnap   atomic.Pointer[listsSnapshot]
	pausedUntil atomic.Int64 // 0 = active, -1 = paused indefinitely, >0 = unix nano deadline
}

// New creates a Blocker initialized with empty snapshots.
func New() *Blocker {
	b := &Blocker{}
	b.rulesSnap.Store(&rulesSnapshot{})
	b.listsSnap.Store(&listsSnapshot{})
	return b
}

// Rebuild constructs new matching snapshots from rules and enabled blocklists
// and swaps them atomically.
func (b *Blocker) Rebuild(rules []store.ManualRule, lists []ListData) {
	b.RebuildRules(rules)
	b.RebuildLists(lists)
}

// RebuildRules constructs a new manual-rules snapshot and swaps it atomically
// without reloading blocklists.
func (b *Blocker) RebuildRules(rules []store.ManualRule) {
	rs := &rulesSnapshot{
		allowExact:        make(map[string]string),
		allowSuffix:       make(map[string]string),
		manualBlockExact:  make(map[string]string),
		manualBlockSuffix: make(map[string]string),
	}

	var seenManual map[string]struct{}

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		d := normalizeQueryDomain(r.Domain)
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
				rs.allowSuffix[d] = label
			} else {
				rs.allowExact[d] = label
			}
		case store.RuleTypeBlock:
			if seenManual == nil {
				seenManual = make(map[string]struct{}, len(rules))
			}
			if _, ok := seenManual[d]; !ok {
				seenManual[d] = struct{}{}
				rs.manualBlocked = append(rs.manualBlocked, d)
			}
			if r.IncludeSubdomains {
				rs.manualBlockSuffix[d] = label
			} else {
				rs.manualBlockExact[d] = label
			}
		}
	}

	b.rulesSnap.Store(rs)
}

// RebuildLists constructs a new blocklists snapshot with pre-sized maps and
// interned list names, then swaps it atomically.
func (b *Blocker) RebuildLists(lists []ListData) {
	totalExact := 0
	totalSuffix := 0
	enabledCount := 0
	for _, item := range lists {
		if !item.List.Enabled || item.Domains == nil {
			continue
		}
		enabledCount++
		totalExact += len(item.Domains.Exact)
		totalSuffix += len(item.Domains.Suffix)
	}

	ls := &listsSnapshot{
		listNames:       make([]string, 0, enabledCount),
		listBlockExact:  make(map[string]uint16, totalExact),
		listBlockSuffix: make(map[string]uint16, totalSuffix),
	}

	type indexedList struct {
		idx     uint16
		domains *blocklist.ParsedList
	}
	active := make([]indexedList, 0, enabledCount)

	for _, item := range lists {
		if !item.List.Enabled || item.Domains == nil {
			continue
		}
		if len(ls.listNames) >= math.MaxUint16 {
			break
		}
		idx := uint16(len(ls.listNames))
		ls.listNames = append(ls.listNames, item.List.Name)
		active = append(active, indexedList{idx: idx, domains: item.Domains})
	}

	for _, item := range active {
		for _, d := range item.domains.Suffix {
			if _, exists := ls.listBlockSuffix[d]; !exists {
				ls.listBlockSuffix[d] = item.idx
			}
		}
	}

	exactOnly := 0
	for _, item := range active {
		for _, d := range item.domains.Exact {
			if _, exists := ls.listBlockExact[d]; !exists {
				ls.listBlockExact[d] = item.idx
				if _, inSuffix := ls.listBlockSuffix[d]; !inSuffix {
					exactOnly++
				}
			}
		}
	}

	ls.uniqueCount = len(ls.listBlockSuffix) + exactOnly
	b.listsSnap.Store(ls)
}

// TotalBlockedDomains returns the number of unique blocked domains across active snapshots.
func (b *Blocker) TotalBlockedDomains() int {
	rs := b.rulesSnap.Load()
	ls := b.listsSnap.Load()
	count := ls.uniqueCount
	for _, d := range rs.manualBlocked {
		if _, inExact := ls.listBlockExact[d]; inExact {
			continue
		}
		if _, inSuffix := ls.listBlockSuffix[d]; inSuffix {
			continue
		}
		count++
	}
	return count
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

	d := normalizeQueryDomain(domain)
	if d == "" {
		return Decision{Blocked: false, Reason: "default"}
	}

	rs := b.rulesSnap.Load()
	if len(rs.allowExact) > 0 {
		if src, ok := rs.allowExact[d]; ok {
			return Decision{Blocked: false, Reason: "allow_manual", Source: src, MatchedDomain: d}
		}
	}
	if len(rs.allowSuffix) > 0 {
		if matched, src, ok := matchSuffix(d, rs.allowSuffix); ok {
			return Decision{Blocked: false, Reason: "allow_manual", Source: src, MatchedDomain: matched}
		}
	}

	if len(rs.manualBlockExact) > 0 {
		if src, ok := rs.manualBlockExact[d]; ok {
			return Decision{Blocked: true, Reason: "block_manual", Source: src, MatchedDomain: d}
		}
	}
	if len(rs.manualBlockSuffix) > 0 {
		if matched, src, ok := matchSuffix(d, rs.manualBlockSuffix); ok {
			return Decision{Blocked: true, Reason: "block_manual", Source: src, MatchedDomain: matched}
		}
	}

	ls := b.listsSnap.Load()
	if len(ls.listBlockExact) > 0 {
		if idx, ok := ls.listBlockExact[d]; ok {
			return Decision{Blocked: true, Reason: "block_list", Source: ls.listNames[idx], MatchedDomain: d}
		}
	}
	if len(ls.listBlockSuffix) > 0 {
		if matched, idx, ok := matchSuffixIdx(d, ls.listBlockSuffix); ok {
			return Decision{Blocked: true, Reason: "block_list", Source: ls.listNames[idx], MatchedDomain: matched}
		}
	}

	return Decision{Blocked: false, Reason: "default"}
}

func normalizeQueryDomain(domain string) string {
	n := len(domain)
	if n == 0 {
		return ""
	}
	if domain[0] > ' ' && domain[n-1] > ' ' && domain[n-1] != '.' {
		needsLower := false
		for i := 0; i < n; i++ {
			c := domain[i]
			if c >= 'A' && c <= 'Z' {
				needsLower = true
				break
			}
		}
		if !needsLower {
			return domain
		}
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func matchSuffix(domain string, table map[string]string) (matched string, source string, ok bool) {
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

func matchSuffixIdx(domain string, table map[string]uint16) (matched string, listIdx uint16, ok bool) {
	cur := domain
	for {
		if idx, exists := table[cur]; exists {
			return cur, idx, true
		}
		dot := strings.IndexByte(cur, '.')
		if dot == -1 || dot+1 >= len(cur) {
			return "", 0, false
		}
		cur = cur[dot+1:]
	}
}
