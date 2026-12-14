package blocklist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestDomainNormalize(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"  Ads.Example.COM. ", "ads.example.com", true},
		{"_dmarc.example.com", "_dmarc.example.com", true},
		{"localhost", "", false},
		{"localhost.localdomain", "", false},
		{"127.0.0.1", "", false},
		{"::1", "", false},
		{"example.com/path", "", false},
		{"-bad.example.com", "", false},
		{"", "", false},
	}

	for _, tc := range cases {
		got, ok := DomainNormalize(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("DomainNormalize(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseBlocklistFormats(t *testing.T) {
	raw := `
# Hosts header
! AdGuard comment
; Semicolon comment

127.0.0.1 localhost
::1 ip6-localhost
0.0.0.0 ads.example.com tracker.example.com # inline comment
127.0.0.1 banner.example.org

# Plain domains
telemetry.vendor.io # trailing note
ads.example.com

# Wildcards & AdGuard rules
*.spy.example.net
||doubleclick.net^
||adservice.google.com^$important
||example.com/path.js
@@||allowed.example.com^
example.com##.ad-banner
/regex-rule/
`
	parsed, err := Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	slices.Sort(parsed.Exact)
	slices.Sort(parsed.Suffix)

	wantExact := []string{
		"ads.example.com",
		"banner.example.org",
		"telemetry.vendor.io",
		"tracker.example.com",
	}
	wantSuffix := []string{
		"adservice.google.com",
		"doubleclick.net",
		"spy.example.net",
	}

	if !slices.Equal(parsed.Exact, wantExact) {
		t.Fatalf("Exact = %v, want %v", parsed.Exact, wantExact)
	}
	if !slices.Equal(parsed.Suffix, wantSuffix) {
		t.Fatalf("Suffix = %v, want %v", parsed.Suffix, wantSuffix)
	}
}

func TestFetcher(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != userAgent {
			t.Errorf("unexpected User-Agent: %q", r.Header.Get("User-Agent"))
		}
		_, _ = w.Write([]byte("0.0.0.0 bad.test\n||worse.test^\n"))
	}))
	defer srv.Close()

	f := NewFetcher()
	parsed, err := f.Fetch(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Fetch failed: %v", err)
	}
	if parsed.TotalCount() != 2 {
		t.Fatalf("expected 2 entries, got %d", parsed.TotalCount())
	}

	if err := ValidateURL("ftp://example.com/list.txt"); err == nil {
		t.Fatalf("expected error for ftp URL")
	}
}

func BenchmarkDomainNormalize(b *testing.B) {
	inputs := []string{
		"ads.doubleclick.net",
		"  Sub.Tracker.EXAMPLE.COM. ",
		"127.0.0.1",
		"_dmarc.example.org",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		DomainNormalize(inputs[i%len(inputs)])
	}
}
