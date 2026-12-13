package stats

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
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

// Collector stores query logs and computes summary metrics in SQLite.
type Collector struct {
	db *sql.DB
}

// New creates a SQLite-backed Collector and ensures the query_logs schema exists.
func New(db *sql.DB) (*Collector, error) {
	if db == nil {
		return nil, errors.New("stats: nil database")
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
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("create query_logs schema: %w", err)
	}

	return &Collector{db: db}, nil
}

// Record persists a query event into SQLite.
func (c *Collector) Record(entry QueryEntry) {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	ts := entry.Timestamp.UTC()
	tsNano := ts.UnixNano()
	minuteBucket := ts.Unix() / 60

	if _, err := c.db.Exec(
		`INSERT INTO query_logs (
			timestamp_unix_ns, minute_bucket, client_ip, domain, qtype, status, reason, source, duration_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tsNano,
		minuteBucket,
		entry.ClientIP,
		entry.Domain,
		entry.QType,
		entry.Status,
		entry.Reason,
		entry.Source,
		entry.DurationMs,
	); err != nil {
		log.Printf("stats: record query log: %v", err)
	}
}

// QueryLogs returns up to limit newest-first query log entries matching statusFilter and search.
func (c *Collector) QueryLogs(limit int, statusFilter, search string) ([]QueryEntry, error) {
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
		clauses = append(clauses, "(INSTR(LOWER(domain), ?) > 0 OR INSTR(LOWER(client_ip), ?) > 0 OR INSTR(LOWER(source), ?) > 0)")
		args = append(args, search, search, search)
	}

	query := "SELECT id, timestamp_unix_ns, client_ip, domain, qtype, status, reason, source, duration_ms FROM query_logs"
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := c.db.Query(query, args...)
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

	var sum SummaryResponse
	if err := c.db.QueryRow(
		`SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'cached' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'allowed' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), 0),
			COALESCE(AVG(duration_ms), 0)
		 FROM query_logs`,
	).Scan(
		&sum.TotalQueries,
		&sum.BlockedQueries,
		&sum.CachedQueries,
		&sum.AllowedQueries,
		&sum.ErrorQueries,
		&sum.AvgLatencyMs,
	); err != nil {
		return SummaryResponse{}, err
	}

	if sum.TotalQueries > 0 {
		sum.BlockPercentage = float64(sum.BlockedQueries) * 100 / float64(sum.TotalQueries)
	}
	nonBlocked := sum.AllowedQueries + sum.CachedQueries
	if nonBlocked > 0 {
		sum.CacheHitRate = float64(sum.CachedQueries) * 100 / float64(nonBlocked)
	}

	startMin := nowMinuteUTC - int64(timelineMinutes-1)
	bucketMap := make(map[int64][2]int64, timelineMinutes)
	rows, err := c.db.Query(
		`SELECT
			minute_bucket,
			COALESCE(SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN status IN ('allowed', 'cached') THEN 1 ELSE 0 END), 0)
		 FROM query_logs
		 WHERE minute_bucket >= ? AND minute_bucket <= ?
		 GROUP BY minute_bucket`,
		startMin,
		nowMinuteUTC,
	)
	if err != nil {
		return SummaryResponse{}, err
	}
	for rows.Next() {
		var minute, blocked, allowed int64
		if err := rows.Scan(&minute, &blocked, &allowed); err != nil {
			_ = rows.Close()
			return SummaryResponse{}, err
		}
		bucketMap[minute] = [2]int64{blocked, allowed}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return SummaryResponse{}, err
	}
	_ = rows.Close()

	timeline := make([]TimeBucket, 0, timelineMinutes)
	for m := startMin; m <= nowMinuteUTC; m++ {
		t := time.Unix(m*60, 0).In(now.Location())
		counts := bucketMap[m]
		timeline = append(timeline, TimeBucket{
			Minute:  m,
			Label:   t.Format("15:04"),
			Blocked: counts[0],
			Allowed: counts[1],
		})
	}
	sum.Timeline = timeline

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
	sum.TopBlocked = topBlocked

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
	sum.TopDomains = topDomains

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
	sum.TopClients = topClients

	return sum, nil
}

func (c *Collector) queryTop(query string, limit int) ([]CountItem, error) {
	rows, err := c.db.Query(query, limit)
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

// Clear deletes all stored query logs from SQLite.
func (c *Collector) Clear() error {
	_, err := c.db.Exec("DELETE FROM query_logs")
	return err
}
