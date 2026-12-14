package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattkiggen/void/blocker"
	"github.com/mattkiggen/void/blocklist"
	"github.com/mattkiggen/void/dnsmsg"
	"github.com/mattkiggen/void/dnsserver"
	"github.com/mattkiggen/void/stats"
	"github.com/mattkiggen/void/store"
)

//go:embed static/*
var staticFS embed.FS

// Server serves the embedded Void Web UI and JSON REST API.
type Server struct {
	addr    string
	dnsAddr string
	store   *store.Store
	blocker *blocker.Blocker
	stats   *stats.Collector
	dns     *dnsserver.Server
	fetcher *blocklist.Fetcher

	refreshMu sync.Mutex
	httpSrv   *http.Server
}

// New creates a new web Server.
func New(addr, dnsAddr string, st *store.Store, blk *blocker.Blocker, col *stats.Collector, dns *dnsserver.Server) *Server {
	s := &Server{
		addr:    addr,
		dnsAddr: dnsAddr,
		store:   st,
		blocker: blk,
		stats:   col,
		dns:     dns,
		fetcher: blocklist.NewFetcher(),
	}
	s.httpSrv = &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// Handler returns the configured HTTP handler (useful for testing with httptest).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/protection", s.handleProtection)
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/logs", s.handleGetLogs)
	mux.HandleFunc("DELETE /api/logs", s.handleClearLogs)

	mux.HandleFunc("GET /api/blocklists", s.handleListBlocklists)
	mux.HandleFunc("POST /api/blocklists", s.handleAddBlocklist)
	mux.HandleFunc("POST /api/blocklists/refresh", s.handleRefreshAllBlocklists)
	mux.HandleFunc("PUT /api/blocklists/{id}", s.handleUpdateBlocklist)
	mux.HandleFunc("DELETE /api/blocklists/{id}", s.handleDeleteBlocklist)
	mux.HandleFunc("POST /api/blocklists/{id}/refresh", s.handleRefreshBlocklist)

	mux.HandleFunc("GET /api/rules", s.handleListRules)
	mux.HandleFunc("POST /api/rules", s.handleAddRule)
	mux.HandleFunc("PUT /api/rules/{id}", s.handleUpdateRule)
	mux.HandleFunc("DELETE /api/rules/{id}", s.handleDeleteRule)

	mux.HandleFunc("GET /api/clients", s.handleListClients)
	mux.HandleFunc("PUT /api/clients/{ip}", s.handleSetClientName)
	mux.HandleFunc("DELETE /api/clients/{ip}", s.handleDeleteClient)

	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handleUpdateSettings)
	mux.HandleFunc("POST /api/cache/flush", s.handleFlushCache)
	mux.HandleFunc("POST /api/test", s.handleTestDomain)

	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		fileServer := http.FileServer(http.FS(sub))
		mux.Handle("GET /", fileServer)
	}

	return mux
}

// Start runs the HTTP server until Shutdown is called or an error occurs.
func (s *Server) Start() error {
	err := s.httpSrv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

// RebuildBlocker reloads enabled blocklist domain caches and manual rules into the blocker.
func (s *Server) RebuildBlocker() error {
	lists := s.store.ListBlocklists()
	listData := make([]blocker.ListData, 0, len(lists))
	for _, bl := range lists {
		if !bl.Enabled {
			continue
		}
		domains, err := s.store.LoadBlocklistDomains(bl.ID)
		if err != nil {
			return err
		}
		listData = append(listData, blocker.ListData{
			List:    bl,
			Domains: domains,
		})
	}
	s.blocker.Rebuild(s.store.ListRules(), listData)
	return nil
}

// RebuildManualRules reloads only manual allow/block rules into the blocker without
// re-reading blocklist domain caches from SQLite.
func (s *Server) RebuildManualRules() {
	s.blocker.RebuildRules(s.store.ListRules())
}

// RefreshAllBlocklists fetches and parses all enabled blocklists concurrently,
// updates store metadata, rebuilds the blocker snapshot once, and flushes the DNS cache.
func (s *Server) RefreshAllBlocklists(ctx context.Context) []store.Blocklist {
	lists := s.store.ListBlocklists()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)

	for _, bl := range lists {
		if !bl.Enabled {
			continue
		}
		id := bl.ID
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			_, _ = s.fetchAndStoreSingle(ctx, id)
		}()
	}
	wg.Wait()

	_ = s.RebuildBlocker()
	s.flushCache()
	return s.store.ListBlocklists()
}

func (s *Server) refreshSingle(ctx context.Context, id string) (store.Blocklist, error) {
	updated, fetchErr := s.fetchAndStoreSingle(ctx, id)
	if fetchErr != nil {
		return updated, fetchErr
	}
	if err := s.RebuildBlocker(); err != nil {
		return updated, err
	}
	s.flushCache()
	return updated, nil
}

func (s *Server) fetchAndStoreSingle(ctx context.Context, id string) (store.Blocklist, error) {
	bl, err := s.store.GetBlocklist(id)
	if err != nil {
		return store.Blocklist{}, err
	}

	parsed, fetchErr := s.fetcher.Fetch(ctx, bl.URL)

	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	if fetchErr != nil {
		updated, err := s.store.UpdateBlocklist(id, func(item *store.Blocklist) error {
			item.LastError = fetchErr.Error()
			return nil
		})
		if err != nil {
			return store.Blocklist{}, err
		}
		return updated, fetchErr
	}

	if err := s.store.SaveBlocklistDomains(id, parsed); err != nil {
		return store.Blocklist{}, err
	}

	now := time.Now().UTC()
	updated, err := s.store.UpdateBlocklist(id, func(item *store.Blocklist) error {
		item.DomainCount = parsed.TotalCount()
		item.LastUpdated = &now
		item.LastError = ""
		return nil
	})
	if err != nil {
		return store.Blocklist{}, err
	}
	return updated, nil
}

func (s *Server) flushCache() {
	if s.dns != nil {
		s.dns.Cache().Flush()
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	enabled, pausedUntil := s.blocker.ProtectionStatus()
	settings := s.store.GetSettings()
	totals := s.stats.QuickTotals()
	writeJSON(w, http.StatusOK, map[string]any{
		"protection_enabled":    enabled,
		"paused_until":          pausedUntil,
		"blocked_domains_count": s.blocker.TotalBlockedDomains(),
		"dns_addr":              s.dnsAddr,
		"block_mode":            settings.BlockMode,
		"cache_enabled":         settings.CacheEnabled,
		"cache_entries":         s.cacheLen(),
		"total_queries":         totals.TotalQueries,
		"blocked_queries":       totals.BlockedQueries,
		"block_percentage":      totals.BlockPercentage,
	})
}

func (s *Server) cacheLen() int {
	if s.dns == nil {
		return 0
	}
	return s.dns.Cache().Len()
}

func (s *Server) handleProtection(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled         bool `json:"enabled"`
		DurationMinutes int  `json:"duration_minutes"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Enabled {
		s.blocker.SetPaused(false, 0)
	} else {
		var dur time.Duration
		if body.DurationMinutes > 0 {
			dur = time.Duration(body.DurationMinutes) * time.Minute
		}
		s.blocker.SetPaused(true, dur)
	}
	s.flushCache()
	enabled, pausedUntil := s.blocker.ProtectionStatus()
	writeJSON(w, http.StatusOK, map[string]any{
		"protection_enabled": enabled,
		"paused_until":       pausedUntil,
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	sum, err := s.stats.Summary()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	enabled, pausedUntil := s.blocker.ProtectionStatus()
	writeJSON(w, http.StatusOK, map[string]any{
		"summary":               sum,
		"client_names":          clientNames(s.store.ListClients()),
		"blocked_domains_count": s.blocker.TotalBlockedDomains(),
		"protection_enabled":    enabled,
		"paused_until":          pausedUntil,
		"cache_entries":         s.cacheLen(),
	})
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 200
	if rawLimit := q.Get("limit"); rawLimit != "" {
		if v, err := strconv.Atoi(rawLimit); err == nil && v > 0 {
			limit = v
		}
	}
	statusFilter := q.Get("status")
	search := q.Get("search")
	clients := s.store.ListClients()
	var searchIPs []string
	if needle := strings.ToLower(strings.TrimSpace(search)); needle != "" {
		for _, c := range clients {
			if strings.Contains(strings.ToLower(c.Name), needle) {
				searchIPs = append(searchIPs, c.IP)
			}
		}
	}
	entries, err := s.stats.QueryLogs(limit, statusFilter, search, searchIPs...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":         entries,
		"client_names": clientNames(clients),
	})
}

func (s *Server) handleClearLogs(w http.ResponseWriter, r *http.Request) {
	if err := s.stats.Clear(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Server) handleListBlocklists(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"blocklists": s.store.ListBlocklists(),
		"presets":    blocklist.Presets,
	})
}

func (s *Server) handleAddBlocklist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		URL     string `json:"url"`
		Enabled *bool  `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}

	bl, err := s.store.AddBlocklist(body.Name, body.URL, enabled)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// Attempt an immediate fetch; still return 201 with last_error populated if offline/unreachable.
	updated, _ := s.refreshSingle(r.Context(), bl.ID)
	if updated.ID != "" {
		bl = updated
	}
	writeJSON(w, http.StatusCreated, bl)
}

func (s *Server) handleUpdateBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Name    *string `json:"name"`
		URL     *string `json:"url"`
		Enabled *bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	urlChanged := false
	updated, err := s.store.UpdateBlocklist(id, func(item *store.Blocklist) error {
		if body.Name != nil {
			name := strings.TrimSpace(*body.Name)
			if name == "" {
				return errors.New("name cannot be empty")
			}
			item.Name = name
		}
		if body.URL != nil {
			u := strings.TrimSpace(*body.URL)
			if err := blocklist.ValidateURL(u); err != nil {
				return err
			}
			if u != item.URL {
				urlChanged = true
				item.URL = u
			}
		}
		if body.Enabled != nil {
			item.Enabled = *body.Enabled
		}
		return nil
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}

	if urlChanged && updated.Enabled {
		if ref, err := s.refreshSingle(r.Context(), id); err == nil || ref.ID != "" {
			updated = ref
		}
	} else {
		if err := s.RebuildBlocker(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.flushCache()
	}

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteBlocklist(id); err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.RebuildBlocker(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.flushCache()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleRefreshBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	updated, fetchErr := s.refreshSingle(r.Context(), id)
	if errors.Is(fetchErr, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "blocklist not found")
		return
	}
	if updated.ID == "" && fetchErr != nil {
		writeError(w, http.StatusBadGateway, fetchErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRefreshAllBlocklists(w http.ResponseWriter, r *http.Request) {
	lists := s.RefreshAllBlocklists(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"blocklists": lists,
	})
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"rules": s.store.ListRules(),
	})
}

func (s *Server) handleAddRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain            string `json:"domain"`
		Type              string `json:"type"`
		IncludeSubdomains bool   `json:"include_subdomains"`
		Comment           string `json:"comment"`
		Enabled           *bool  `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}

	rule, err := s.store.AddRule(body.Domain, body.Type, body.IncludeSubdomains, body.Comment, enabled)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.RebuildManualRules()
	s.flushCache()
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Domain            *string `json:"domain"`
		Type              *string `json:"type"`
		IncludeSubdomains *bool   `json:"include_subdomains"`
		Comment           *string `json:"comment"`
		Enabled           *bool   `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	updated, err := s.store.UpdateRule(id, func(rule *store.ManualRule) error {
		if body.Domain != nil {
			d := strings.TrimSpace(*body.Domain)
			if strings.HasPrefix(d, "*.") {
				d = d[2:]
				rule.IncludeSubdomains = true
			}
			norm, ok := blocklist.DomainNormalize(d)
			if !ok {
				return errors.New("invalid domain")
			}
			rule.Domain = norm
		}
		if body.Type != nil {
			if *body.Type != store.RuleTypeBlock && *body.Type != store.RuleTypeAllow {
				return errors.New("type must be 'block' or 'allow'")
			}
			rule.Type = *body.Type
		}
		if body.IncludeSubdomains != nil {
			rule.IncludeSubdomains = *body.IncludeSubdomains
		}
		if body.Comment != nil {
			rule.Comment = strings.TrimSpace(*body.Comment)
		}
		if body.Enabled != nil {
			rule.Enabled = *body.Enabled
		}
		return nil
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.RebuildManualRules()
	s.flushCache()
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteRule(id); err != nil {
		writeStoreError(w, err)
		return
	}
	s.RebuildManualRules()
	s.flushCache()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// clientNames indexes named clients by IP for the UI to label addresses with.
func clientNames(clients []store.Client) map[string]string {
	names := make(map[string]string, len(clients))
	for _, c := range clients {
		names[c.IP] = c.Name
	}
	return names
}

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"clients": s.store.ListClients(),
	})
}

func (s *Server) handleSetClientName(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	client, err := s.store.SetClientName(r.PathValue("ip"), body.Name)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, client)
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if err := s.store.DeleteClient(ip); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": ip})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.store.GetSettings())
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var next store.Settings
	if err := decodeJSON(r, &next); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.store.UpdateSettings(next)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.flushCache()
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleFlushCache(w http.ResponseWriter, r *http.Request) {
	s.flushCache()
	writeJSON(w, http.StatusOK, map[string]any{"flushed": true})
}

func (s *Server) handleTestDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain  string `json:"domain"`
		QType   string `json:"qtype"`
		Resolve bool   `json:"resolve"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	norm, ok := blocklist.DomainNormalize(body.Domain)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid domain name")
		return
	}
	qt := parseQType(body.QType)
	if s.dns != nil {
		res, err := s.dns.LookupTest(r.Context(), norm, qt, body.Resolve)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	writeJSON(w, http.StatusOK, dnsserver.TestLookupResult{
		Domain:   norm,
		QType:    dnsmsg.TypeName(qt),
		Decision: s.blocker.Check(norm),
	})
}

func parseQType(raw string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "A":
		return dnsmsg.TypeA
	case "AAAA":
		return dnsmsg.TypeAAAA
	case "TXT":
		return dnsmsg.TypeTXT
	case "MX":
		return dnsmsg.TypeMX
	case "CNAME":
		return dnsmsg.TypeCNAME
	case "HTTPS":
		return dnsmsg.TypeHTTPS
	case "NS":
		return dnsmsg.TypeNS
	case "PTR":
		return dnsmsg.TypePTR
	default:
		return dnsmsg.TypeA
	}
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, 1<<20)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON request body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrDuplicate):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}
