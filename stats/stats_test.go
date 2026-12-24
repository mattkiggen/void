package stats

import (
	"database/sql"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openTestDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}
	dsn := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)",
	}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	return db
}

func TestCollectorSQLitePersistenceAndQueries(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "void.db")
	db := openTestDB(t, dbPath)
	c, err := New(db)
	if err != nil {
		_ = db.Close()
		t.Fatalf("New: %v", err)
	}

	now := time.Now().UTC()

	c.Record(QueryEntry{Timestamp: now, ClientIP: "192.168.1.10", Domain: "ads.test", QType: "A", Status: StatusBlocked, Reason: "block_list", Source: "StevenBlack", DurationMs: 0.2})
	c.Record(QueryEntry{Timestamp: now, ClientIP: "192.168.1.10", Domain: "ads.test", QType: "A", Status: StatusBlocked, Reason: "block_list", Source: "StevenBlack", DurationMs: 0.2})
	c.Record(QueryEntry{Timestamp: now, ClientIP: "192.168.1.11", Domain: "golang.org", QType: "A", Status: StatusAllowed, Reason: "default", DurationMs: 12.0})
	c.Record(QueryEntry{Timestamp: now, ClientIP: "192.168.1.11", Domain: "golang.org", QType: "A", Status: StatusCached, Reason: "cache", DurationMs: 0.4})
	c.Record(QueryEntry{Timestamp: now, ClientIP: "192.168.1.12", Domain: "100%_literal.test", QType: "A", Status: StatusAllowed, Reason: "default", Source: "1.1.1.1:53", DurationMs: 5.0})

	sum, err := c.Summary()
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if sum.TotalQueries != 5 || sum.BlockedQueries != 2 || sum.AllowedQueries != 2 || sum.CachedQueries != 1 {
		t.Fatalf("unexpected summary totals: %+v", sum)
	}
	if sum.BlockPercentage != 40 {
		t.Fatalf("expected 40%% block percentage, got %v", sum.BlockPercentage)
	}
	if len(sum.Timeline) != timelineMinutes {
		t.Fatalf("expected %d timeline buckets, got %d", timelineMinutes, len(sum.Timeline))
	}
	lastBucket := sum.Timeline[len(sum.Timeline)-1]
	if lastBucket.Blocked != 2 || lastBucket.Allowed != 3 {
		t.Fatalf("unexpected last timeline bucket: %+v", lastBucket)
	}
	if len(sum.TopBlocked) != 1 || sum.TopBlocked[0].Name != "ads.test" || sum.TopBlocked[0].Count != 2 {
		t.Fatalf("unexpected top blocked: %+v", sum.TopBlocked)
	}
	if len(sum.TopClients) != 3 || sum.TopClients[0].Name != "192.168.1.10" {
		t.Fatalf("unexpected top clients: %+v", sum.TopClients)
	}

	// Filtering & newest-first order.
	blockedLogs, err := c.QueryLogs(50, StatusBlocked, "")
	if err != nil {
		t.Fatalf("QueryLogs blocked: %v", err)
	}
	if len(blockedLogs) != 2 {
		t.Fatalf("expected 2 blocked logs, got %d", len(blockedLogs))
	}
	searchLogs, err := c.QueryLogs(50, "all", "GOLANG")
	if err != nil {
		t.Fatalf("QueryLogs search: %v", err)
	}
	if len(searchLogs) != 2 || searchLogs[0].Status != StatusCached {
		t.Fatalf("unexpected search logs: %+v", searchLogs)
	}

	// Literal search matching with SQL wildcard chars ('%' and '_').
	literalLogs, err := c.QueryLogs(50, "all", "%_literal")
	if err != nil {
		t.Fatalf("QueryLogs literal wildcard search: %v", err)
	}
	if len(literalLogs) != 1 || literalLogs[0].Domain != "100%_literal.test" {
		t.Fatalf("expected exact literal match for %%_literal, got %+v", literalLogs)
	}
	nonMatchingPercent, err := c.QueryLogs(50, "all", "%")
	if err != nil {
		t.Fatalf("QueryLogs percent search: %v", err)
	}
	if len(nonMatchingPercent) != 1 {
		t.Fatalf("expected only 1 log containing literal '%%', got %d", len(nonMatchingPercent))
	}

	// Unlimited retention beyond 5,000 entries.
	const extra = 5050
	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	stmt, err := tx.Prepare(`INSERT INTO query_logs (timestamp_unix_ns, minute_bucket, client_ip, domain, qtype, status, reason, source, duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	tsNano := now.UnixNano()
	minBucket := now.Unix() / 60
	for i := 0; i < extra; i++ {
		if _, err := stmt.Exec(tsNano, minBucket, "127.0.0.1", fmt.Sprintf("d%d.test", i), "A", StatusAllowed, "default", "", 1.0); err != nil {
			t.Fatalf("Exec: %v", err)
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Reopen DB to verify persistence and unlimited retention.
	if err := c.Close(); err != nil {
		t.Fatalf("c.Close: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	db2 := openTestDB(t, dbPath)
	defer db2.Close()
	c2, err := New(db2)
	if err != nil {
		t.Fatalf("reopen New: %v", err)
	}
	defer c2.Close()

	sum2, err := c2.Summary()
	if err != nil {
		t.Fatalf("Summary after reopen: %v", err)
	}
	if sum2.TotalQueries != 5+extra {
		t.Fatalf("expected %d total queries persisted, got %d", 5+extra, sum2.TotalQueries)
	}
	latest, err := c2.QueryLogs(5, "all", "")
	if err != nil {
		t.Fatalf("QueryLogs latest: %v", err)
	}
	if len(latest) != 5 || latest[0].Domain != fmt.Sprintf("d%d.test", extra-1) {
		t.Fatalf("unexpected latest after reopen: %+v", latest)
	}
	// Earlier entry is still retained (no 5,000 cap).
	early, err := c2.QueryLogs(50, "all", "ads.test")
	if err != nil {
		t.Fatalf("QueryLogs early: %v", err)
	}
	if len(early) != 2 {
		t.Fatalf("expected early entries to still be retained, got %d", len(early))
	}

	if err := c2.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	s, err := c2.Summary()
	if err != nil {
		t.Fatalf("Summary after Clear: %v", err)
	}
	logsAfterClear, err := c2.QueryLogs(10, "all", "")
	if err != nil {
		t.Fatalf("QueryLogs after Clear: %v", err)
	}
	if s.TotalQueries != 0 || len(logsAfterClear) != 0 {
		t.Fatalf("expected empty stats after Clear")
	}
}

func TestCollectorQuickTotalsAndConcurrentFlush(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "void.db")
	db := openTestDB(t, dbPath)
	defer db.Close()

	c, err := New(db)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer c.Close()

	const workers = 8
	const perWorker = 50
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				st := StatusAllowed
				if i%4 == 0 {
					st = StatusBlocked
				} else if i%4 == 1 {
					st = StatusCached
				}
				c.Record(QueryEntry{
					ClientIP:   "10.0.0.1",
					Domain:     fmt.Sprintf("host-%d-%d.test", id, i),
					QType:      "A",
					Status:     st,
					Reason:     "test",
					DurationMs: 2.0,
				})
			}
		}(w)
	}
	wg.Wait()

	totals := c.QuickTotals()
	if totals.TotalQueries != workers*perWorker {
		t.Fatalf("QuickTotals TotalQueries = %d, want %d", totals.TotalQueries, workers*perWorker)
	}

	c.Flush()
	sum, err := c.Summary()
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if sum.TotalQueries != workers*perWorker {
		t.Fatalf("Summary TotalQueries = %d, want %d", sum.TotalQueries, workers*perWorker)
	}
}

func TestCollectorPrune(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "void.db")
	db := openTestDB(t, dbPath)
	defer db.Close()

	c, err := New(db)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer c.Close()

	now := time.Now().UTC()
	oldTime := now.Add(-8 * 24 * time.Hour)
	recentTime := now.Add(-6 * 24 * time.Hour)

	// Old entries that should be pruned.
	c.Record(QueryEntry{Timestamp: oldTime, ClientIP: "10.0.0.1", Domain: "old-blocked.test", QType: "A", Status: StatusBlocked, Reason: "block_list", DurationMs: 1.0})
	c.Record(QueryEntry{Timestamp: oldTime, ClientIP: "10.0.0.1", Domain: "old-allowed.test", QType: "A", Status: StatusAllowed, Reason: "default", DurationMs: 3.0})
	c.Record(QueryEntry{Timestamp: oldTime, ClientIP: "10.0.0.1", Domain: "old-cached.test", QType: "A", Status: StatusCached, Reason: "cache", DurationMs: 0.5})
	c.Record(QueryEntry{Timestamp: oldTime, ClientIP: "10.0.0.1", Domain: "old-error.test", QType: "A", Status: StatusError, Reason: "upstream_error", DurationMs: 5.5})

	// Recent entries that should remain.
	c.Record(QueryEntry{Timestamp: recentTime, ClientIP: "10.0.0.2", Domain: "recent-blocked.test", QType: "A", Status: StatusBlocked, Reason: "block_list", DurationMs: 2.0})
	c.Record(QueryEntry{Timestamp: now, ClientIP: "10.0.0.2", Domain: "now-allowed.test", QType: "A", Status: StatusAllowed, Reason: "default", DurationMs: 4.0})

	c.Flush()

	// Warm the summary cache before pruning.
	if _, err := c.Summary(); err != nil {
		t.Fatalf("Summary before prune: %v", err)
	}

	deleted, err := c.Prune(now.Add(-DefaultLogRetention))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if deleted != 4 {
		t.Fatalf("Prune deleted = %d, want 4", deleted)
	}

	// Verify in-memory totals were decremented accurately.
	totals := c.QuickTotals()
	if totals.TotalQueries != 2 || totals.BlockedQueries != 1 || totals.AllowedQueries != 1 || totals.CachedQueries != 0 || totals.ErrorQueries != 0 {
		t.Fatalf("unexpected QuickTotals after Prune: %+v", totals)
	}
	if totals.AvgLatencyMs != 3.0 {
		t.Fatalf("AvgLatencyMs after Prune = %v, want 3.0", totals.AvgLatencyMs)
	}

	// Verify summary cache was invalidated and matches DB.
	sum, err := c.Summary()
	if err != nil {
		t.Fatalf("Summary after prune: %v", err)
	}
	if sum.TotalQueries != 2 || sum.BlockedQueries != 1 || sum.AllowedQueries != 1 {
		t.Fatalf("unexpected Summary after Prune: %+v", sum)
	}

	logs, err := c.QueryLogs(50, "all", "")
	if err != nil {
		t.Fatalf("QueryLogs after prune: %v", err)
	}
	if len(logs) != 2 || logs[0].Domain != "now-allowed.test" || logs[1].Domain != "recent-blocked.test" {
		t.Fatalf("unexpected logs after Prune: %+v", logs)
	}

	// Second prune should be a no-op.
	deleted2, err := c.Prune(now.Add(-DefaultLogRetention))
	if err != nil {
		t.Fatalf("second Prune: %v", err)
	}
	if deleted2 != 0 {
		t.Fatalf("second Prune deleted = %d, want 0", deleted2)
	}
}

func BenchmarkCollectorRecord(b *testing.B) {
	dbPath := filepath.Join(b.TempDir(), "bench.db")
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		b.Fatal(err)
	}
	dsn := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)",
	}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	c, err := New(db)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()

	entry := QueryEntry{
		Timestamp:  time.Now().UTC(),
		ClientIP:   "192.168.1.10",
		Domain:     "example.com",
		QType:      "A",
		Status:     StatusCached,
		Reason:     "cache",
		DurationMs: 0.02,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c.Record(entry)
	}
	b.StopTimer()
}
