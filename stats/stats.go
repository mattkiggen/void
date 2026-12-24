package stats

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	StatusBlocked = "blocked"
	StatusAllowed = "allowed"
	StatusCached  = "cached"
	StatusError   = "error"

	defaultQueryLimit = 200
	maxQueryLimit     = 5000
	timelineMinutes   = 60
	maxTopItems       = 10

	recordQueueSize = 8192
	recordBatchSize = 512
	flushInterval   = 100 * time.Millisecond

	// DefaultLogRetention is how long query logs are kept before automatic pruning.
	DefaultLogRetention = 7 * 24 * time.Hour
	pruneBatchSize      = 5000
)

// QueryEntry records a single resolved or blocked DNS query.
type QueryEntry struct {
	ID         uint64    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	ClientIP   string    `json:"client_ip"`
	Domain     string    `json:"domain"`
	QType      string    `json:"qtype"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason"`
	Source     string    `json:"source,omitempty"`
	DurationMs float64   `json:"duration_ms"`
}

// TimeBucket represents per-minute query counts for the timeline chart.
type TimeBucket struct {
	Minute  int64  `json:"minute"`
	Label   string `json:"label"`
	Blocked int64  `json:"blocked"`
	Allowed int64  `json:"allowed"`
}

// CountItem represents a ranked aggregate count (e.g. top blocked domain or top client).
type CountItem struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// SummaryResponse aggregates dashboard metrics, timeline buckets, and top rankings.
type SummaryResponse struct {
	TotalQueries    int64        `json:"total_queries"`
	BlockedQueries  int64        `json:"blocked_queries"`
	CachedQueries   int64        `json:"cached_queries"`
	AllowedQueries  int64        `json:"allowed_queries"`
	ErrorQueries    int64        `json:"error_queries"`
	BlockPercentage float64      `json:"block_percentage"`
	CacheHitRate    float64      `json:"cache_hit_rate"`
	AvgLatencyMs    float64      `json:"avg_latency_ms"`
	Timeline        []TimeBucket `json:"timeline"`
	TopBlocked      []CountItem  `json:"top_blocked"`
	TopDomains      []CountItem  `json:"top_domains"`
	TopClients      []CountItem  `json:"top_clients"`
}

// Totals holds lightweight aggregate query counters computed without SQL scans.
type Totals struct {
	TotalQueries    int64   `json:"total_queries"`
	BlockedQueries  int64   `json:"blocked_queries"`
	CachedQueries   int64   `json:"cached_queries"`
	AllowedQueries  int64   `json:"allowed_queries"`
	ErrorQueries    int64   `json:"error_queries"`
	BlockPercentage float64 `json:"block_percentage"`
	CacheHitRate    float64 `json:"cache_hit_rate"`
	AvgLatencyMs    float64 `json:"avg_latency_ms"`
}

// Collector stores query logs in SQLite via an async batched writer and maintains
// in-memory counters for fast dashboard queries.
type Collector struct {
	writeDB *sql.DB
	readDB  *sql.DB

	ch        chan QueryEntry
	flushCh   chan chan struct{}
	stopCh    chan struct{}
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
	pending   atomic.Int64
	gen       atomic.Uint64

	memMu          sync.Mutex
	totalQueries   int64
	blockedQueries int64
	cachedQueries  int64
	allowedQueries int64
	errorQueries   int64
	durationSumMs  float64
	minuteBuckets  map[int64][2]int64

	sumMu        sync.Mutex
	cachedSum    SummaryResponse
	cachedValid  bool
	cachedGen    uint64
	cachedMinute int64
}

// New creates a SQLite-backed Collector using db for both reads and writes.
func New(db *sql.DB) (*Collector, error) {
	return NewWithReadDB(db, db)
}

// NewWithReadDB creates a SQLite-backed Collector using separate write and read pools.
func NewWithReadDB(writeDB, readDB *sql.DB) (*Collector, error) {
	if writeDB == nil {
		return nil, errors.New("stats: nil database")
	}
	if readDB == nil {
		readDB = writeDB
	}

	const schema = `
	CREATE TABLE IF NOT EXISTS query_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp_unix_ns INTEGER NOT NULL,
		minute_bucket INTEGER NOT NULL,
		client_ip TEXT NOT NULL,
		domain TEXT NOT NULL,
		qtype TEXT NOT NULL,
		status TEXT NOT NULL,
		reason TEXT NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		duration_ms REAL NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_query_logs_minute_status ON query_logs (minute_bucket, status);
	CREATE INDEX IF NOT EXISTS idx_query_logs_status_id ON query_logs (status, id DESC);
	CREATE INDEX IF NOT EXISTS idx_query_logs_status_domain ON query_logs (status, domain);
	CREATE INDEX IF NOT EXISTS idx_query_logs_domain ON query_logs (domain);
	CREATE INDEX IF NOT EXISTS idx_query_logs_client_ip ON query_logs (client_ip);
	`
	if _, err := writeDB.Exec(schema); err != nil {
		return nil, fmt.Errorf("create query_logs schema: %w", err)
	}

	c := &Collector{
		writeDB:       writeDB,
		readDB:        readDB,
		ch:            make(chan QueryEntry, recordQueueSize),
		flushCh:       make(chan chan struct{}, 16),
		stopCh:        make(chan struct{}),
		minuteBuckets: make(map[int64][2]int64, timelineMinutes+8),
	}

	if err := c.seedFromDB(); err != nil {
		return nil, err
	}

	c.wg.Add(1)
	go c.writerLoop()

	return c, nil
}

func (c *Collector) seedFromDB() error {
	var total, blocked, cached, allowed, errored int64
	var durSum float64
	if err := c.readDB.QueryRow(
		`SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'cached' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'allowed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(duration_ms), 0)
		 FROM query_logs`,
	).Scan(&total, &blocked, &cached, &allowed, &errored, &durSum); err != nil {
		return fmt.Errorf("seed stats totals: %w", err)
	}

	nowMin := time.Now().UTC().Unix() / 60
	startMin := nowMin - int64(timelineMinutes+5)
	rows, err := c.readDB.Query(
		`SELECT
			minute_bucket,
			COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status IN ('allowed', 'cached') THEN 1 ELSE 0 END), 0)
		 FROM query_logs
		 WHERE minute_bucket >= ?
		 GROUP BY minute_bucket`,
		startMin,
	)
	if err != nil {
		return fmt.Errorf("seed stats timeline: %w", err)
	}
	defer rows.Close()

	buckets := make(map[int64][2]int64, timelineMinutes+8)
	for rows.Next() {
		var minute, b, a int64
		if err := rows.Scan(&minute, &b, &a); err != nil {
			return err
		}
		buckets[minute] = [2]int64{b, a}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	c.memMu.Lock()
	c.totalQueries = total
	c.blockedQueries = blocked
	c.cachedQueries = cached
	c.allowedQueries = allowed
	c.errorQueries = errored
	c.durationSumMs = durSum
	c.minuteBuckets = buckets
	c.memMu.Unlock()
	return nil
}

// Record enqueues a query event for asynchronous batched persistence and updates in-memory counters.
func (c *Collector) Record(entry QueryEntry) {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}

	c.memMu.Lock()
	if c.closed.Load() {
		c.memMu.Unlock()
		return
	}
	c.pending.Add(1)
	select {
	case c.ch <- entry:
	default:
		c.pending.Add(-1)
		c.memMu.Unlock()
		return
	}

	c.totalQueries++
	c.durationSumMs += entry.DurationMs
	switch entry.Status {
	case StatusBlocked:
		c.blockedQueries++
	case StatusCached:
		c.cachedQueries++
	case StatusAllowed:
		c.allowedQueries++
	case StatusError:
		c.errorQueries++
	}

	minuteBucket := entry.Timestamp.Unix() / 60
	cur := c.minuteBuckets[minuteBucket]
	if entry.Status == StatusBlocked {
		cur[0]++
	} else if entry.Status == StatusAllowed || entry.Status == StatusCached {
		cur[1]++
	}
	c.minuteBuckets[minuteBucket] = cur
	c.gen.Add(1)
	c.memMu.Unlock()
}

// Flush blocks until all previously recorded query entries have been committed to SQLite.
func (c *Collector) Flush() {
	if c.closed.Load() {
		return
	}
	done := make(chan struct{})
	select {
	case c.flushCh <- done:
		select {
		case <-done:
		case <-c.stopCh:
			c.wg.Wait()
		}
	case <-c.stopCh:
		c.wg.Wait()
	}
}

// Close flushes all pending query logs and stops the background writer goroutine.
func (c *Collector) Close() error {
	c.closeOnce.Do(func() {
		c.memMu.Lock()
		c.closed.Store(true)
		c.memMu.Unlock()
		close(c.stopCh)
		c.wg.Wait()
	})
	return nil
}

func (c *Collector) writerLoop() {
	defer c.wg.Done()

	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	batch := make([]QueryEntry, 0, recordBatchSize)
	drainAndFlush := func() {
		for {
			select {
			case e := <-c.ch:
				batch = append(batch, e)
				if len(batch) >= recordBatchSize {
					c.flushBatch(batch)
					batch = batch[:0]
				}
			default:
				if len(batch) > 0 {
					c.flushBatch(batch)
					batch = batch[:0]
				}
				return
			}
		}
	}

	for {
		select {
		case e := <-c.ch:
			batch = append(batch, e)
			if len(batch) >= recordBatchSize {
				c.flushBatch(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				c.flushBatch(batch)
				batch = batch[:0]
			}
		case done := <-c.flushCh:
			drainAndFlush()
			close(done)
		case <-c.stopCh:
			drainAndFlush()
			return
		}
	}
}

func (c *Collector) flushBatch(batch []QueryEntry) {
	if len(batch) == 0 {
		return
	}
	defer c.pending.Add(-int64(len(batch)))

	tx, err := c.writeDB.Begin()
	if err != nil {
		log.Printf("stats: begin batch tx: %v", err)
		return
	}
	stmt, err := tx.Prepare(
		`INSERT INTO query_logs (
			timestamp_unix_ns, minute_bucket, client_ip, domain, qtype, status, reason, source, duration_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
	)
	if err != nil {
		_ = tx.Rollback()
		log.Printf("stats: prepare batch insert: %v", err)
		return
	}

	for _, entry := range batch {
		ts := entry.Timestamp.UTC()
		if _, err := stmt.Exec(
			ts.UnixNano(),
			ts.Unix()/60,
			entry.ClientIP,
			entry.Domain,
			entry.QType,
			entry.Status,
			entry.Reason,
			entry.Source,
			entry.DurationMs,
		); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			log.Printf("stats: exec batch insert: %v", err)
			return
		}
	}
	if err := stmt.Close(); err != nil {
		_ = tx.Rollback()
		log.Printf("stats: close batch stmt: %v", err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("stats: commit batch tx: %v", err)
	}
}

// QuickTotals returns aggregate query counters from memory with zero SQL queries.
func (c *Collector) QuickTotals() Totals {
	c.memMu.Lock()
	t := Totals{
		TotalQueries:   c.totalQueries,
		BlockedQueries: c.blockedQueries,
		CachedQueries:  c.cachedQueries,
		AllowedQueries: c.allowedQueries,
		ErrorQueries:   c.errorQueries,
	}
	durSum := c.durationSumMs
	c.memMu.Unlock()

	if t.TotalQueries > 0 {
		t.BlockPercentage = float64(t.BlockedQueries) * 100 / float64(t.TotalQueries)
		t.AvgLatencyMs = durSum / float64(t.TotalQueries)
	}
	nonBlocked := t.AllowedQueries + t.CachedQueries
	if nonBlocked > 0 {
		t.CacheHitRate = float64(t.CachedQueries) * 100 / float64(nonBlocked)
	}
	return t
}

// QueryLogs returns up to limit newest-first query log entries matching statusFilter and search.
// Entries from searchIPs also count as search matches, so callers can search by client name.
func (c *Collector) QueryLogs(limit int, statusFilter, search string, searchIPs ...string) ([]QueryEntry, error) {
	if c.pending.Load() > 0 {
		c.Flush()
	}
	if limit <= 0 {
		limit = defaultQueryLimit
	} else if limit > maxQueryLimit {
		limit = maxQueryLimit
	}
	statusFilter = strings.ToLower(strings.TrimSpace(statusFilter))
	search = strings.ToLower(strings.TrimSpace(search))

	var (
		clauses []string
		args    []any
	)
	if statusFilter != "" && statusFilter != "all" {
		clauses = append(clauses, "status = ?")
		args = append(args, statusFilter)
	}
	if search != "" {
		clause := "INSTR(LOWER(domain), ?) > 0 OR INSTR(LOWER(client_ip), ?) > 0 OR INSTR(LOWER(source), ?) > 0"
		args = append(args, search, search, search)
		if len(searchIPs) > 0 {
			clause += " OR client_ip IN (?" + strings.Repeat(", ?", len(searchIPs)-1) + ")"
			for _, ip := range searchIPs {
				args = append(args, ip)
			}
		}
		clauses = append(clauses, "("+clause+")")
	}

	query := "SELECT id, timestamp_unix_ns, client_ip, domain, qtype, status, reason, source, duration_ms FROM query_logs"
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := c.readDB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []QueryEntry{}
	for rows.Next() {
		var (
			id     int64
			tsNano int64
			e      QueryEntry
		)
		if err := rows.Scan(
			&id,
			&tsNano,
			&e.ClientIP,
			&e.Domain,
			&e.QType,
			&e.Status,
			&e.Reason,
			&e.Source,
			&e.DurationMs,
		); err != nil {
			return nil, err
		}
		e.ID = uint64(id)
		e.Timestamp = time.Unix(0, tsNano).UTC()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Summary returns aggregated statistics, 60-minute timeline buckets, and top rankings.
func (c *Collector) Summary() (SummaryResponse, error) {
	now := time.Now()
	nowMinuteUTC := now.UTC().Unix() / 60
	curGen := c.gen.Load()

	c.sumMu.Lock()
	if c.cachedValid && c.cachedGen == curGen && c.cachedMinute == nowMinuteUTC {
		cached := cloneSummary(c.cachedSum)
		c.sumMu.Unlock()
		return cached, nil
	}
	c.sumMu.Unlock()

	if c.pending.Load() > 0 {
		c.Flush()
	}

	topBlocked, err := c.queryTop(
		`SELECT domain AS name, COUNT(*) AS cnt
		 FROM query_logs
		 WHERE status = 'blocked' AND domain != ''
		 GROUP BY domain
		 ORDER BY cnt DESC, name ASC
		 LIMIT ?`,
		maxTopItems,
	)
	if err != nil {
		return SummaryResponse{}, err
	}

	topDomains, err := c.queryTop(
		`SELECT domain AS name, COUNT(*) AS cnt
		 FROM query_logs
		 WHERE domain != ''
		 GROUP BY domain
		 ORDER BY cnt DESC, name ASC
		 LIMIT ?`,
		maxTopItems,
	)
	if err != nil {
		return SummaryResponse{}, err
	}

	topClients, err := c.queryTop(
		`SELECT client_ip AS name, COUNT(*) AS cnt
		 FROM query_logs
		 WHERE client_ip != ''
		 GROUP BY client_ip
		 ORDER BY cnt DESC, name ASC
		 LIMIT ?`,
		maxTopItems,
	)
	if err != nil {
		return SummaryResponse{}, err
	}

	startMin := nowMinuteUTC - int64(timelineMinutes-1)
	pruneBefore := startMin - 5

	c.memMu.Lock()
	sum := SummaryResponse{
		TotalQueries:   c.totalQueries,
		BlockedQueries: c.blockedQueries,
		CachedQueries:  c.cachedQueries,
		AllowedQueries: c.allowedQueries,
		ErrorQueries:   c.errorQueries,
		TopBlocked:     topBlocked,
		TopDomains:     topDomains,
		TopClients:     topClients,
	}
	durSum := c.durationSumMs

	for m := range c.minuteBuckets {
		if m < pruneBefore {
			delete(c.minuteBuckets, m)
		}
	}

	timeline := make([]TimeBucket, 0, timelineMinutes)
	for m := startMin; m <= nowMinuteUTC; m++ {
		t := time.Unix(m*60, 0).In(now.Location())
		counts := c.minuteBuckets[m]
		timeline = append(timeline, TimeBucket{
			Minute:  m,
			Label:   t.Format("15:04"),
			Blocked: counts[0],
			Allowed: counts[1],
		})
	}
	genAfter := c.gen.Load()
	c.memMu.Unlock()

	if sum.TotalQueries > 0 {
		sum.BlockPercentage = float64(sum.BlockedQueries) * 100 / float64(sum.TotalQueries)
		sum.AvgLatencyMs = durSum / float64(sum.TotalQueries)
	}
	nonBlocked := sum.AllowedQueries + sum.CachedQueries
	if nonBlocked > 0 {
		sum.CacheHitRate = float64(sum.CachedQueries) * 100 / float64(nonBlocked)
	}
	sum.Timeline = timeline

	c.sumMu.Lock()
	c.cachedSum = cloneSummary(sum)
	c.cachedValid = true
	c.cachedGen = genAfter
	c.cachedMinute = nowMinuteUTC
	c.sumMu.Unlock()

	return sum, nil
}

func cloneSummary(s SummaryResponse) SummaryResponse {
	out := s
	out.Timeline = append([]TimeBucket(nil), s.Timeline...)
	out.TopBlocked = append([]CountItem(nil), s.TopBlocked...)
	out.TopDomains = append([]CountItem(nil), s.TopDomains...)
	out.TopClients = append([]CountItem(nil), s.TopClients...)
	return out
}

func (c *Collector) queryTop(query string, limit int) ([]CountItem, error) {
	rows, err := c.readDB.Query(query, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := []CountItem{}
	for rows.Next() {
		var item CountItem
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// Prune deletes query logs older than olderThan in bounded batches and updates
// in-memory counters to match. It returns the total number of deleted rows.
func (c *Collector) Prune(olderThan time.Time) (int64, error) {
	cutoffMinute := olderThan.UTC().Unix() / 60

	var (
		totalDeleted   int64
		blockedDeleted int64
		cachedDeleted  int64
		allowedDeleted int64
		errorDeleted   int64
		durSumDeleted  float64
	)

	for {
		rows, err := c.writeDB.Query(
			`DELETE FROM query_logs
			 WHERE id IN (
				SELECT id FROM query_logs
				WHERE minute_bucket < ?
				ORDER BY id ASC
				LIMIT ?
			 )
			 RETURNING status, duration_ms`,
			cutoffMinute,
			pruneBatchSize,
		)
		if err != nil {
			return totalDeleted, err
		}

		var batchCount int64
		for rows.Next() {
			var status string
			var dur float64
			if err := rows.Scan(&status, &dur); err != nil {
				_ = rows.Close()
				return totalDeleted, err
			}
			batchCount++
			durSumDeleted += dur
			switch status {
			case StatusBlocked:
				blockedDeleted++
			case StatusCached:
				cachedDeleted++
			case StatusAllowed:
				allowedDeleted++
			case StatusError:
				errorDeleted++
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return totalDeleted, err
		}
		_ = rows.Close()

		totalDeleted += batchCount
		if batchCount < pruneBatchSize {
			break
		}
	}

	if totalDeleted > 0 {
		c.memMu.Lock()
		c.totalQueries = max(0, c.totalQueries-totalDeleted)
		c.blockedQueries = max(0, c.blockedQueries-blockedDeleted)
		c.cachedQueries = max(0, c.cachedQueries-cachedDeleted)
		c.allowedQueries = max(0, c.allowedQueries-allowedDeleted)
		c.errorQueries = max(0, c.errorQueries-errorDeleted)
		c.durationSumMs = max(0, c.durationSumMs-durSumDeleted)
		c.gen.Add(1)
		c.memMu.Unlock()

		c.sumMu.Lock()
		c.cachedValid = false
		c.sumMu.Unlock()
	}

	return totalDeleted, nil
}

// Clear deletes all stored query logs from SQLite and resets in-memory counters.
func (c *Collector) Clear() error {
	c.Flush()
	if _, err := c.writeDB.Exec("DELETE FROM query_logs"); err != nil {
		return err
	}

	c.memMu.Lock()
	c.totalQueries = 0
	c.blockedQueries = 0
	c.cachedQueries = 0
	c.allowedQueries = 0
	c.errorQueries = 0
	c.durationSumMs = 0
	clear(c.minuteBuckets)
	c.gen.Add(1)
	c.memMu.Unlock()

	c.sumMu.Lock()
	c.cachedValid = false
	c.sumMu.Unlock()

	return nil
}
