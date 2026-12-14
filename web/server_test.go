package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mattkiggen/void/blocker"
	"github.com/mattkiggen/void/dnsserver"
	"github.com/mattkiggen/void/stats"
	"github.com/mattkiggen/void/store"
)

func setupTestWeb(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	blk := blocker.New()
	col, err := stats.NewWithReadDB(st.DB(), st.ReadDB())
	if err != nil {
		t.Fatalf("stats.New: %v", err)
	}
	t.Cleanup(func() { _ = col.Close() })
	dns := dnsserver.New("127.0.0.1:0", st, blk, col)
	srv := New(":0", ":5300", st, blk, col, dns)
	return srv, srv.Handler()
}

func doReq(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestWebUIAndAPIEndpoints(t *testing.T) {
	srv, h := setupTestWeb(t)

	// 1. Root serves index.html.
	rr := doReq(t, h, http.MethodGet, "/", nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte("Void — Network DNS Ad")) {
		t.Fatalf("expected index.html, got code=%d", rr.Code)
	}

	// 2. Status & Stats endpoints.
	rr = doReq(t, h, http.MethodGet, "/api/status", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/status code=%d", rr.Code)
	}
	rr = doReq(t, h, http.MethodGet, "/api/stats", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/stats code=%d", rr.Code)
	}

	// 3. Blocklist add + fetch against mock HTTP list server.
	listSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0.0.0.0 tracker.example.com\n||badsite.org^\n"))
	}))
	defer listSrv.Close()

	rr = doReq(t, h, http.MethodPost, "/api/blocklists", map[string]any{
		"name": "Mock List",
		"url":  listSrv.URL,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/blocklists code=%d body=%s", rr.Code, rr.Body.String())
	}
	var bl store.Blocklist
	_ = json.Unmarshal(rr.Body.Bytes(), &bl)
	if bl.DomainCount != 2 || bl.LastError != "" {
		t.Fatalf("unexpected blocklist after add+fetch: %+v", bl)
	}

	// 4. Test domain endpoint confirms blocklist match.
	rr = doReq(t, h, http.MethodPost, "/api/test", map[string]any{
		"domain":  "sub.badsite.org",
		"resolve": false,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/test code=%d", rr.Code)
	}
	var testRes dnsserver.TestLookupResult
	_ = json.Unmarshal(rr.Body.Bytes(), &testRes)
	if !testRes.Decision.Blocked || testRes.Decision.Reason != "block_list" {
		t.Fatalf("expected block_list decision, got %+v", testRes)
	}

	// 5. Add manual allow rule overriding blocklist.
	rr = doReq(t, h, http.MethodPost, "/api/rules", map[string]any{
		"domain":             "sub.badsite.org",
		"type":               "allow",
		"include_subdomains": false,
		"comment":            "override",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/rules code=%d body=%s", rr.Code, rr.Body.String())
	}
	var rule store.ManualRule
	_ = json.Unmarshal(rr.Body.Bytes(), &rule)

	rr = doReq(t, h, http.MethodPost, "/api/test", map[string]any{
		"domain":  "sub.badsite.org",
		"resolve": false,
	})
	_ = json.Unmarshal(rr.Body.Bytes(), &testRes)
	if testRes.Decision.Blocked || testRes.Decision.Reason != "allow_manual" {
		t.Fatalf("expected allow_manual override, got %+v", testRes)
	}

	// 6. Toggle & delete rule.
	rr = doReq(t, h, http.MethodPut, "/api/rules/"+rule.ID, map[string]any{"enabled": false})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/rules/{id} code=%d", rr.Code)
	}
	rr = doReq(t, h, http.MethodDelete, "/api/rules/"+rule.ID, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE /api/rules/{id} code=%d", rr.Code)
	}

	// 7. Toggle, refresh, and delete blocklist.
	rr = doReq(t, h, http.MethodPut, "/api/blocklists/"+bl.ID, map[string]any{"enabled": false})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/blocklists/{id} code=%d", rr.Code)
	}
	rr = doReq(t, h, http.MethodPost, "/api/blocklists/"+bl.ID+"/refresh", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/blocklists/{id}/refresh code=%d", rr.Code)
	}
	rr = doReq(t, h, http.MethodPost, "/api/blocklists/refresh", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/blocklists/refresh code=%d", rr.Code)
	}
	rr = doReq(t, h, http.MethodDelete, "/api/blocklists/"+bl.ID, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE /api/blocklists/{id} code=%d", rr.Code)
	}

	// 8. Protection pause/resume.
	rr = doReq(t, h, http.MethodPost, "/api/protection", map[string]any{"enabled": false, "duration_minutes": 5})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/protection code=%d", rr.Code)
	}
	if enabled, _ := srv.blocker.ProtectionStatus(); enabled {
		t.Fatalf("expected protection paused")
	}
	rr = doReq(t, h, http.MethodPost, "/api/protection", map[string]any{"enabled": true})
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/protection resume code=%d", rr.Code)
	}

	// 9. Settings validation & update + cache flush + logs.
	rr = doReq(t, h, http.MethodPut, "/api/settings", map[string]any{
		"upstreams":              []string{},
		"block_mode":             "null",
		"cache_enabled":          true,
		"refresh_interval_hours": 24,
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty upstreams, got %d", rr.Code)
	}

	rr = doReq(t, h, http.MethodPut, "/api/settings", map[string]any{
		"upstreams":              []string{"9.9.9.9"},
		"block_mode":             "nxdomain",
		"cache_enabled":          true,
		"refresh_interval_hours": 12,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings code=%d body=%s", rr.Code, rr.Body.String())
	}

	rr = doReq(t, h, http.MethodPost, "/api/cache/flush", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/cache/flush code=%d", rr.Code)
	}

	srv.stats.Record(stats.QueryEntry{
		ClientIP:   "127.0.0.1",
		Domain:     "ads.example.com",
		QType:      "A",
		Status:     stats.StatusBlocked,
		Reason:     "block_list",
		Source:     "Mock List",
		DurationMs: 0.3,
	})

	rr = doReq(t, h, http.MethodGet, "/api/stats", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/stats code=%d", rr.Code)
	}
	var statsPayload struct {
		Summary stats.SummaryResponse `json:"summary"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &statsPayload)
	if statsPayload.Summary.TotalQueries != 1 || statsPayload.Summary.BlockedQueries != 1 {
		t.Fatalf("unexpected stats summary: %+v", statsPayload.Summary)
	}

	rr = doReq(t, h, http.MethodGet, "/api/logs", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/logs code=%d", rr.Code)
	}
	var logsPayload struct {
		Logs []stats.QueryEntry `json:"logs"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &logsPayload)
	if len(logsPayload.Logs) != 1 || logsPayload.Logs[0].Domain != "ads.example.com" {
		t.Fatalf("unexpected GET /api/logs payload: %+v", logsPayload.Logs)
	}

	rr = doReq(t, h, http.MethodDelete, "/api/logs", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE /api/logs code=%d", rr.Code)
	}
	rr = doReq(t, h, http.MethodGet, "/api/logs", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/logs after delete code=%d", rr.Code)
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &logsPayload)
	if len(logsPayload.Logs) != 0 {
		t.Fatalf("expected 0 logs after DELETE /api/logs, got %d", len(logsPayload.Logs))
	}
}

func TestClientNamesEndpoints(t *testing.T) {
	srv, h := setupTestWeb(t)
	for _, ip := range []string{"192.168.1.10", "192.168.1.11"} {
		srv.stats.Record(stats.QueryEntry{ClientIP: ip, Domain: "example.com", Status: stats.StatusAllowed})
	}

	rr := doReq(t, h, http.MethodPut, "/api/clients/192.168.1.10", map[string]any{"name": "Matt's iPhone"})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT code=%d body=%s", rr.Code, rr.Body.String())
	}
	// Zoned IPv6 addresses arrive percent-encoded.
	rr = doReq(t, h, http.MethodPut, "/api/clients/fe80%3A%3A1%25en0", map[string]any{"name": "TV"})
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT zoned IPv6 code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr = doReq(t, h, http.MethodPut, "/api/clients/nope", map[string]any{"name": "x"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid IP code=%d", rr.Code)
	}

	var logs struct {
		Logs        []stats.QueryEntry `json:"logs"`
		ClientNames map[string]string  `json:"client_names"`
	}
	rr = doReq(t, h, http.MethodGet, "/api/logs?search=IPHONE", nil)
	if err := json.Unmarshal(rr.Body.Bytes(), &logs); err != nil {
		t.Fatalf("decode logs: %v", err)
	}
	if len(logs.Logs) != 1 || logs.Logs[0].ClientIP != "192.168.1.10" {
		t.Fatalf("search by name returned %+v", logs.Logs)
	}
	if logs.ClientNames["192.168.1.10"] != "Matt's iPhone" || logs.ClientNames["fe80::1%en0"] != "TV" {
		t.Fatalf("unexpected client_names %+v", logs.ClientNames)
	}

	rr = doReq(t, h, http.MethodGet, "/api/stats", nil)
	if !bytes.Contains(rr.Body.Bytes(), []byte(`"192.168.1.10":"Matt's iPhone"`)) {
		t.Fatalf("stats response is missing client names: %s", rr.Body.String())
	}

	if rr = doReq(t, h, http.MethodDelete, "/api/clients/192.168.1.10", nil); rr.Code != http.StatusOK {
		t.Fatalf("DELETE code=%d", rr.Code)
	}
	if rr = doReq(t, h, http.MethodDelete, "/api/clients/192.168.1.10", nil); rr.Code != http.StatusNotFound {
		t.Fatalf("second DELETE code=%d", rr.Code)
	}
}
