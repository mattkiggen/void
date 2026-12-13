package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mattkiggen/void/internal/blocklist"
)

func TestStoreLifecycleAndPersistence(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer st.Close()

	// Fresh dataDir should create void.db and not legacy state.json or lists/.
	if _, err := os.Stat(filepath.Join(dir, "void.db")); err != nil {
		t.Fatalf("expected void.db to exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no state.json in fresh dir, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "lists")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no lists/ dir in fresh dir, got %v", err)
	}

	def := st.GetSettings()
	if len(def.Upstreams) != 2 || def.BlockMode != "null" || !def.CacheEnabled {
		t.Fatalf("unexpected default settings: %+v", def)
	}

	// Add blocklist & save parsed domains.
	bl, err := st.AddBlocklist("Test List", "https://example.com/hosts.txt", true)
	if err != nil {
		t.Fatalf("AddBlocklist failed: %v", err)
	}
	parsed := &blocklist.ParsedList{
		Exact:  []string{"ads.example.com"},
		Suffix: []string{"tracker.example.org"},
	}
	if err := st.SaveBlocklistDomains(bl.ID, parsed); err != nil {
		t.Fatalf("SaveBlocklistDomains failed: %v", err)
	}

	// Duplicate blocklist URL should fail (case-insensitive).
	if _, err := st.AddBlocklist("Dup", "HTTPS://EXAMPLE.COM/HOSTS.TXT", true); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}

	// Add wildcard rule (should normalize and enable subdomains).
	rule, err := st.AddRule("*.ads.com", RuleTypeBlock, false, "wildcard test", true)
	if err != nil {
		t.Fatalf("AddRule failed: %v", err)
	}
	if rule.Domain != "ads.com" || !rule.IncludeSubdomains {
		t.Fatalf("unexpected normalized rule: %+v", rule)
	}

	// Duplicate rule should fail.
	if _, err := st.AddRule("ads.com", RuleTypeBlock, false, "", true); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate for rule, got %v", err)
	}

	// Update settings.
	updated, err := st.UpdateSettings(Settings{
		Upstreams:            []string{"9.9.9.9", "2606:4700:4700::1111"},
		BlockMode:            "nxdomain",
		CacheEnabled:         false,
		RefreshIntervalHours: 12,
	})
	if err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	wantUpstreams := []string{"9.9.9.9:53", "[2606:4700:4700::1111]:53"}
	if !slices.Equal(updated.Upstreams, wantUpstreams) {
		t.Fatalf("Upstreams = %v, want %v", updated.Upstreams, wantUpstreams)
	}

	// Close and reload from disk to verify persistence.
	if err := st.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	st2, err := New(dir)
	if err != nil {
		t.Fatalf("reload Store failed: %v", err)
	}
	defer st2.Close()

	if got := st2.GetSettings(); got.BlockMode != "nxdomain" || got.RefreshIntervalHours != 12 || !slices.Equal(got.Upstreams, wantUpstreams) {
		t.Fatalf("reloaded settings mismatch: %+v", got)
	}
	if len(st2.ListBlocklists()) != 1 || len(st2.ListRules()) != 1 {
		t.Fatalf("expected 1 blocklist and 1 rule after reload")
	}
	loadedDomains, err := st2.LoadBlocklistDomains(bl.ID)
	if err != nil {
		t.Fatalf("LoadBlocklistDomains failed: %v", err)
	}
	if loadedDomains.TotalCount() != 2 {
		t.Fatalf("expected 2 cached domains, got %d", loadedDomains.TotalCount())
	}

	// Delete rule & blocklist; verify cascade deletion of blocklist_domains.
	if err := st2.DeleteRule(rule.ID); err != nil {
		t.Fatalf("DeleteRule failed: %v", err)
	}
	if err := st2.DeleteBlocklist(bl.ID); err != nil {
		t.Fatalf("DeleteBlocklist failed: %v", err)
	}
	if len(st2.ListRules()) != 0 || len(st2.ListBlocklists()) != 0 {
		t.Fatalf("expected empty rules/blocklists after delete")
	}
	afterDelete, err := st2.LoadBlocklistDomains(bl.ID)
	if err != nil {
		t.Fatalf("LoadBlocklistDomains after delete failed: %v", err)
	}
	if afterDelete.TotalCount() != 0 {
		t.Fatalf("expected 0 cached domains after cascade delete, got %d", afterDelete.TotalCount())
	}
}

func TestLegacyStateMigration(t *testing.T) {
	dir := t.TempDir()
	listsDir := filepath.Join(dir, "lists")
	if err := os.MkdirAll(listsDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	legacyJSON := `{
  "settings": {
    "upstreams": ["9.9.9.9:53"],
    "block_mode": "nxdomain",
    "cache_enabled": false,
    "refresh_interval_hours": 6
  },
  "blocklists": [
    {
      "id": "bl1",
      "name": "Legacy List",
      "url": "https://example.com/legacy.txt",
      "enabled": true,
      "domain_count": 2,
      "created_at": "2026-01-01T00:00:00Z"
    }
  ],
  "manual_rules": [
    {
      "id": "r1",
      "domain": "allow.example.com",
      "type": "allow",
      "include_subdomains": true,
      "comment": "legacy allow",
      "enabled": true,
      "created_at": "2026-01-01T00:00:00Z"
    }
  ]
}`
	statePath := filepath.Join(dir, "state.json")
	if err := os.WriteFile(statePath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("WriteFile state.json: %v", err)
	}
	listData := "E:ads.legacy.test\nS:tracker.legacy.test\n"
	if err := os.WriteFile(filepath.Join(listsDir, "bl1.list"), []byte(listData), 0o600); err != nil {
		t.Fatalf("WriteFile bl1.list: %v", err)
	}

	st, err := New(dir)
	if err != nil {
		t.Fatalf("New with legacy state failed: %v", err)
	}
	if got := st.GetSettings(); got.BlockMode != "nxdomain" || got.CacheEnabled || got.RefreshIntervalHours != 6 || !slices.Equal(got.Upstreams, []string{"9.9.9.9:53"}) {
		t.Fatalf("migrated settings mismatch: %+v", got)
	}
	bls := st.ListBlocklists()
	if len(bls) != 1 || bls[0].ID != "bl1" || bls[0].Name != "Legacy List" {
		t.Fatalf("migrated blocklists mismatch: %+v", bls)
	}
	rules := st.ListRules()
	if len(rules) != 1 || rules[0].Domain != "allow.example.com" || !rules[0].IncludeSubdomains {
		t.Fatalf("migrated rules mismatch: %+v", rules)
	}
	domains, err := st.LoadBlocklistDomains("bl1")
	if err != nil {
		t.Fatalf("LoadBlocklistDomains: %v", err)
	}
	if !slices.Equal(domains.Exact, []string{"ads.legacy.test"}) || !slices.Equal(domains.Suffix, []string{"tracker.legacy.test"}) {
		t.Fatalf("migrated blocklist domains mismatch: %+v", domains)
	}
	_ = st.Close()

	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy state.json to be renamed, got err=%v", err)
	}
	if _, err := os.Stat(statePath + ".migrated"); err != nil {
		t.Fatalf("expected state.json.migrated to exist: %v", err)
	}

	// Reopen to verify migrated SQLite state persists.
	st2, err := New(dir)
	if err != nil {
		t.Fatalf("reopen migrated store: %v", err)
	}
	defer st2.Close()
	if len(st2.ListBlocklists()) != 1 || len(st2.ListRules()) != 1 {
		t.Fatalf("expected migrated data to persist across reopen")
	}
}

func TestNormalizeUpstream(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"1.1.1.1", "1.1.1.1:53", true},
		{"8.8.8.8:5353", "8.8.8.8:5353", true},
		{"2606:4700:4700::1111", "[2606:4700:4700::1111]:53", true},
		{"[2606:4700:4700::1111]:53", "[2606:4700:4700::1111]:53", true},
		{"", "", false},
		{"not a host!", "", false},
	}
	for _, tc := range cases {
		got, err := NormalizeUpstream(tc.in)
		if (err == nil) != tc.ok || (tc.ok && got != tc.want) {
			t.Errorf("NormalizeUpstream(%q) = (%q, %v), want (%q, ok=%v)", tc.in, got, err, tc.want, tc.ok)
		}
	}
}
