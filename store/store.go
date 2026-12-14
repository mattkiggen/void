package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mattkiggen/void/blocklist"
	"github.com/mattkiggen/void/dnsmsg"
	_ "modernc.org/sqlite"
)

const (
	RuleTypeBlock = "block"
	RuleTypeAllow = "allow"

	dbFilename = "void.db"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrDuplicate = errors.New("already exists")
	ErrInvalid   = errors.New("invalid input")
)

// Settings holds persisted DNS and blocking configuration.
type Settings struct {
	Upstreams            []string `json:"upstreams"`
	BlockMode            string   `json:"block_mode"`
	CacheEnabled         bool     `json:"cache_enabled"`
	RefreshIntervalHours int      `json:"refresh_interval_hours"`
}

// Blocklist represents a remote DNS blocklist subscription.
type Blocklist struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	URL         string     `json:"url"`
	Enabled     bool       `json:"enabled"`
	DomainCount int        `json:"domain_count"`
	LastUpdated *time.Time `json:"last_updated,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// ManualRule represents a user-defined exact or wildcard allow/block rule.
type ManualRule struct {
	ID                string    `json:"id"`
	Domain            string    `json:"domain"`
	Type              string    `json:"type"`
	IncludeSubdomains bool      `json:"include_subdomains"`
	Comment           string    `json:"comment,omitempty"`
	Enabled           bool      `json:"enabled"`
	CreatedAt         time.Time `json:"created_at"`
}

// legacyState is used only for one-time migration from legacy state.json.
type legacyState struct {
	Settings    Settings     `json:"settings"`
	Blocklists  []Blocklist  `json:"blocklists"`
	ManualRules []ManualRule `json:"manual_rules"`
}

// Store provides thread-safe persistent CRUD for Void configuration and cached blocklists
// backed by a SQLite database (void.db).
type Store struct {
	dataDir  string
	dbPath   string
	db       *sql.DB
	readDB   *sql.DB
	settings atomic.Pointer[Settings]
}

// DefaultSettings returns default DNS and blocking settings.
func DefaultSettings() Settings {
	return Settings{
		Upstreams:            []string{"1.1.1.1:53", "8.8.8.8:53"},
		BlockMode:            dnsmsg.BlockModeNull,
		CacheEnabled:         true,
		RefreshIntervalHours: 24,
	}
}

// New initializes a Store at dataDir, opening or creating void.db and migrating
// any legacy state.json + lists/*.list data on first run.
func New(dataDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("%w: data directory cannot be empty", ErrInvalid)
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}

	dbPath := filepath.Join(dataDir, dbFilename)
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}

	dsn := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)",
	}).String()

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	if err := initSQLite(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	s := &Store{
		dataDir: dataDir,
		dbPath:  dbPath,
		db:      db,
	}
	def := DefaultSettings()
	s.settings.Store(&def)

	if err := s.initOrMigrate(); err != nil {
		_ = db.Close()
		return nil, err
	}

	if err := s.migrateBlocklistBlobs(); err != nil {
		_ = db.Close()
		return nil, err
	}

	readDSN := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=query_only(ON)&_pragma=foreign_keys(ON)",
	}).String()

	readDB, err := sql.Open("sqlite", readDSN)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open sqlite reader %s: %w", dbPath, err)
	}
	readDB.SetMaxOpenConns(4)
	readDB.SetMaxIdleConns(4)
	readDB.SetConnMaxLifetime(0)
	readDB.SetConnMaxIdleTime(0)
	if err := readDB.Ping(); err != nil {
		_ = readDB.Close()
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite reader %s: %w", dbPath, err)
	}
	s.readDB = readDB

	loaded, err := s.loadSettingsFromDB()
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	s.storeSettings(loaded)
	return s, nil
}

// DB returns the underlying SQLite writer connection pool shared across Void components.
func (s *Store) DB() *sql.DB {
	return s.db
}

// ReadDB returns the concurrent read-only SQLite connection pool.
func (s *Store) ReadDB() *sql.DB {
	if s.readDB != nil {
		return s.readDB
	}
	return s.db
}

// DBPath returns the filesystem path to void.db.
func (s *Store) DBPath() string {
	return s.dbPath
}

// Close closes the underlying SQLite database connections.
func (s *Store) Close() error {
	var errs []error
	if s.readDB != nil {
		if err := s.readDB.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func initSQLite(db *sql.DB) error {
	if err := db.Ping(); err != nil {
		return fmt.Errorf("ping sqlite: %w", err)
	}
	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			return fmt.Errorf("exec %s: %w", p, err)
		}
	}

	const schema = `
	CREATE TABLE IF NOT EXISTS settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		block_mode TEXT NOT NULL,
		cache_enabled INTEGER NOT NULL,
		refresh_interval_hours INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS settings_upstreams (
		position INTEGER PRIMARY KEY,
		address TEXT NOT NULL UNIQUE
	);
	CREATE TABLE IF NOT EXISTS blocklists (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		url TEXT NOT NULL COLLATE NOCASE UNIQUE,
		enabled INTEGER NOT NULL,
		domain_count INTEGER NOT NULL DEFAULT 0,
		last_updated TEXT,
		last_error TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS blocklist_domains (
		blocklist_id TEXT NOT NULL,
		match_type TEXT NOT NULL CHECK (match_type IN ('exact', 'suffix')),
		domain TEXT NOT NULL,
		PRIMARY KEY (blocklist_id, match_type, domain),
		FOREIGN KEY (blocklist_id) REFERENCES blocklists(id) ON DELETE CASCADE
	);
	CREATE TABLE IF NOT EXISTS blocklist_blobs (
		blocklist_id TEXT PRIMARY KEY,
		data BLOB NOT NULL,
		FOREIGN KEY (blocklist_id) REFERENCES blocklists(id) ON DELETE CASCADE
	);
	CREATE TABLE IF NOT EXISTS manual_rules (
		id TEXT PRIMARY KEY,
		domain TEXT NOT NULL,
		type TEXT NOT NULL CHECK (type IN ('block', 'allow')),
		include_subdomains INTEGER NOT NULL,
		comment TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL,
		created_at TEXT NOT NULL,
		UNIQUE (domain, type)
	);
	CREATE TABLE IF NOT EXISTS clients (
		ip TEXT PRIMARY KEY,
		name TEXT NOT NULL
	);
	`
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("create store schema: %w", err)
	}
	return nil
}

func (s *Store) initOrMigrate() error {
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM settings WHERE id = 1").Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	legacyPath := filepath.Join(s.dataDir, "state.json")
	raw, err := os.ReadFile(legacyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			tx, err := s.db.Begin()
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback() }()
			if err := writeSettingsTx(tx, DefaultSettings()); err != nil {
				return err
			}
			return tx.Commit()
		}
		return fmt.Errorf("migrate legacy state.json: %w", err)
	}

	var loaded legacyState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("parse legacy state.json: %w", err)
	}
	loaded.Settings = sanitizeLoadedSettings(loaded.Settings)

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := writeSettingsTx(tx, loaded.Settings); err != nil {
		return err
	}

	now := time.Now().UTC()
	for _, bl := range loaded.Blocklists {
		if bl.CreatedAt.IsZero() {
			bl.CreatedAt = now
		}
		if err := insertBlocklistTx(tx, bl); err != nil {
			return fmt.Errorf("migrate blocklist %s: %w", bl.ID, err)
		}
		parsed, err := readLegacyListFile(filepath.Join(s.dataDir, "lists", bl.ID+".list"))
		if err != nil {
			return fmt.Errorf("migrate legacy list %s: %w", bl.ID, err)
		}
		if err := replaceBlocklistDomainsTx(tx, bl.ID, parsed); err != nil {
			return fmt.Errorf("migrate domains for %s: %w", bl.ID, err)
		}
	}

	for _, r := range loaded.ManualRules {
		if r.CreatedAt.IsZero() {
			r.CreatedAt = now
		}
		if err := insertRuleTx(tx, r); err != nil {
			return fmt.Errorf("migrate rule %s: %w", r.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}

	// Best-effort rename so the legacy file is clearly marked as migrated.
	_ = os.Rename(legacyPath, legacyPath+".migrated")
	return nil
}

func sanitizeLoadedSettings(in Settings) Settings {
	if len(in.Upstreams) == 0 {
		in.Upstreams = DefaultSettings().Upstreams
	}
	if in.BlockMode != dnsmsg.BlockModeNull && in.BlockMode != dnsmsg.BlockModeNXDOMAIN {
		in.BlockMode = dnsmsg.BlockModeNull
	}
	if in.RefreshIntervalHours <= 0 {
		in.RefreshIntervalHours = 24
	}
	return in
}

func readLegacyListFile(path string) (*blocklist.ParsedList, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &blocklist.ParsedList{}, nil
		}
		return nil, err
	}
	defer f.Close()

	parsed := &blocklist.ParsedList{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "E:") {
			parsed.Exact = append(parsed.Exact, line[2:])
		} else if strings.HasPrefix(line, "S:") {
			parsed.Suffix = append(parsed.Suffix, line[2:])
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return parsed, nil
}

func (s *Store) loadSettingsFromDB() (Settings, error) {
	var (
		out          Settings
		cacheEnabled int
	)
	err := s.db.QueryRow(
		"SELECT block_mode, cache_enabled, refresh_interval_hours FROM settings WHERE id = 1",
	).Scan(&out.BlockMode, &cacheEnabled, &out.RefreshIntervalHours)
	if err != nil {
		return Settings{}, err
	}
	out.CacheEnabled = cacheEnabled != 0

	rows, err := s.db.Query("SELECT address FROM settings_upstreams ORDER BY position ASC")
	if err != nil {
		return Settings{}, err
	}
	defer rows.Close()

	upstreams := []string{}
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return Settings{}, err
		}
		upstreams = append(upstreams, addr)
	}
	if err := rows.Err(); err != nil {
		return Settings{}, err
	}
	out.Upstreams = upstreams
	return sanitizeLoadedSettings(out), nil
}

func writeSettingsTx(tx *sql.Tx, next Settings) error {
	if _, err := tx.Exec(
		`INSERT INTO settings (id, block_mode, cache_enabled, refresh_interval_hours)
		 VALUES (1, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   block_mode = excluded.block_mode,
		   cache_enabled = excluded.cache_enabled,
		   refresh_interval_hours = excluded.refresh_interval_hours`,
		next.BlockMode,
		boolToInt(next.CacheEnabled),
		next.RefreshIntervalHours,
	); err != nil {
		return err
	}

	if _, err := tx.Exec("DELETE FROM settings_upstreams"); err != nil {
		return err
	}
	for i, addr := range next.Upstreams {
		if _, err := tx.Exec(
			"INSERT INTO settings_upstreams (position, address) VALUES (?, ?)",
			i, addr,
		); err != nil {
			return err
		}
	}
	return nil
}

// NormalizeUpstream validates and normalizes an upstream DNS server address to host:port.
func NormalizeUpstream(addr string) (string, error) {
	raw := strings.TrimSpace(addr)
	if raw == "" {
		return "", fmt.Errorf("%w: empty upstream address", ErrInvalid)
	}

	// Plain IP without port (IPv4 or IPv6).
	if ip, err := netip.ParseAddr(raw); err == nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}

	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		// Allow hostname without port.
		if !strings.Contains(raw, ":") {
			if _, ok := blocklist.DomainNormalize(raw); ok {
				return net.JoinHostPort(strings.ToLower(raw), "53"), nil
			}
		}
		return "", fmt.Errorf("%w: invalid upstream %q", ErrInvalid, addr)
	}
	if host == "" || port == "" {
		return "", fmt.Errorf("%w: invalid upstream %q", ErrInvalid, addr)
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if _, ok := blocklist.DomainNormalize(host); !ok {
			return "", fmt.Errorf("%w: invalid upstream host %q", ErrInvalid, host)
		}
	}
	return net.JoinHostPort(host, port), nil
}

func (s *Store) storeSettings(next Settings) {
	snap := &Settings{
		Upstreams:            append([]string(nil), next.Upstreams...),
		BlockMode:            next.BlockMode,
		CacheEnabled:         next.CacheEnabled,
		RefreshIntervalHours: next.RefreshIntervalHours,
	}
	s.settings.Store(snap)
}

// SettingsSnapshot returns a read-only pointer to the current immutable settings snapshot.
func (s *Store) SettingsSnapshot() *Settings {
	return s.settings.Load()
}

// GetSettings returns a copy of the current settings.
func (s *Store) GetSettings() Settings {
	snap := s.settings.Load()
	out := *snap
	out.Upstreams = append([]string(nil), snap.Upstreams...)
	return out
}

// UpdateSettings validates and persists updated settings.
func (s *Store) UpdateSettings(next Settings) (Settings, error) {
	if len(next.Upstreams) == 0 {
		return Settings{}, fmt.Errorf("%w: at least one upstream DNS server is required", ErrInvalid)
	}
	normalized := make([]string, 0, len(next.Upstreams))
	seen := make(map[string]struct{}, len(next.Upstreams))
	for _, u := range next.Upstreams {
		n, err := NormalizeUpstream(u)
		if err != nil {
			return Settings{}, err
		}
		if _, exists := seen[n]; !exists {
			seen[n] = struct{}{}
			normalized = append(normalized, n)
		}
	}
	if next.BlockMode != dnsmsg.BlockModeNull && next.BlockMode != dnsmsg.BlockModeNXDOMAIN {
		return Settings{}, fmt.Errorf("%w: block_mode must be 'null' or 'nxdomain'", ErrInvalid)
	}
	if next.RefreshIntervalHours < 1 || next.RefreshIntervalHours > 168 {
		return Settings{}, fmt.Errorf("%w: refresh_interval_hours must be between 1 and 168", ErrInvalid)
	}
	next.Upstreams = normalized

	tx, err := s.db.Begin()
	if err != nil {
		return Settings{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if err := writeSettingsTx(tx, next); err != nil {
		return Settings{}, err
	}
	if err := tx.Commit(); err != nil {
		return Settings{}, err
	}

	s.storeSettings(next)

	out := next
	out.Upstreams = append([]string(nil), next.Upstreams...)
	return out, nil
}

// ListBlocklists returns a copy of all configured blocklists.
func (s *Store) ListBlocklists() []Blocklist {
	rows, err := s.ReadDB().Query(
		`SELECT id, name, url, enabled, domain_count, last_updated, last_error, created_at
		 FROM blocklists
		 ORDER BY rowid ASC`,
	)
	if err != nil {
		log.Printf("store: list blocklists: %v", err)
		return []Blocklist{}
	}
	defer rows.Close()

	out := []Blocklist{}
	for rows.Next() {
		bl, err := scanBlocklist(rows)
		if err != nil {
			log.Printf("store: scan blocklist: %v", err)
			return out
		}
		out = append(out, bl)
	}
	if err := rows.Err(); err != nil {
		log.Printf("store: iterate blocklists: %v", err)
	}
	return out
}

// GetBlocklist returns a blocklist by ID.
func (s *Store) GetBlocklist(id string) (Blocklist, error) {
	row := s.ReadDB().QueryRow(
		`SELECT id, name, url, enabled, domain_count, last_updated, last_error, created_at
		 FROM blocklists
		 WHERE id = ?`,
		id,
	)
	bl, err := scanBlocklist(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Blocklist{}, ErrNotFound
	}
	if err != nil {
		return Blocklist{}, err
	}
	return bl, nil
}

// AddBlocklist adds a new blocklist subscription.
func (s *Store) AddBlocklist(name, rawURL string, enabled bool) (Blocklist, error) {
	name = strings.TrimSpace(name)
	rawURL = strings.TrimSpace(rawURL)
	if name == "" {
		return Blocklist{}, fmt.Errorf("%w: blocklist name is required", ErrInvalid)
	}
	if err := blocklist.ValidateURL(rawURL); err != nil {
		return Blocklist{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return Blocklist{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	err = tx.QueryRow("SELECT 1 FROM blocklists WHERE url = ? COLLATE NOCASE LIMIT 1", rawURL).Scan(&exists)
	if err == nil {
		return Blocklist{}, fmt.Errorf("%w: blocklist URL already configured", ErrDuplicate)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Blocklist{}, err
	}

	bl := Blocklist{
		ID:        newID(),
		Name:      name,
		URL:       rawURL,
		Enabled:   enabled,
		CreatedAt: time.Now().UTC(),
	}
	if err := insertBlocklistTx(tx, bl); err != nil {
		return Blocklist{}, err
	}
	if err := tx.Commit(); err != nil {
		return Blocklist{}, err
	}
	return bl, nil
}

// UpdateBlocklist updates a blocklist via mutate and persists state.
func (s *Store) UpdateBlocklist(id string, mutate func(*Blocklist) error) (Blocklist, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Blocklist{}, err
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRow(
		`SELECT id, name, url, enabled, domain_count, last_updated, last_error, created_at
		 FROM blocklists
		 WHERE id = ?`,
		id,
	)
	bl, err := scanBlocklist(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Blocklist{}, ErrNotFound
	}
	if err != nil {
		return Blocklist{}, err
	}

	if err := mutate(&bl); err != nil {
		return Blocklist{}, err
	}

	var exists int
	err = tx.QueryRow(
		"SELECT 1 FROM blocklists WHERE url = ? COLLATE NOCASE AND id != ? LIMIT 1",
		bl.URL, id,
	).Scan(&exists)
	if err == nil {
		return Blocklist{}, fmt.Errorf("%w: blocklist URL already configured", ErrDuplicate)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Blocklist{}, err
	}

	if _, err := tx.Exec(
		`UPDATE blocklists
		 SET name = ?, url = ?, enabled = ?, domain_count = ?, last_updated = ?, last_error = ?
		 WHERE id = ?`,
		bl.Name,
		bl.URL,
		boolToInt(bl.Enabled),
		bl.DomainCount,
		formatNullTime(bl.LastUpdated),
		bl.LastError,
		id,
	); err != nil {
		return Blocklist{}, err
	}

	if err := tx.Commit(); err != nil {
		return Blocklist{}, err
	}
	return bl, nil
}

// DeleteBlocklist removes a blocklist and its cached domains (via foreign key cascade).
func (s *Store) DeleteBlocklist(id string) error {
	res, err := s.db.Exec("DELETE FROM blocklists WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SaveBlocklistDomains writes parsed domains for blocklist id atomically into SQLite.
func (s *Store) SaveBlocklistDomains(id string, parsed *blocklist.ParsedList) error {
	if parsed == nil {
		parsed = &blocklist.ParsedList{}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	err = tx.QueryRow("SELECT 1 FROM blocklists WHERE id = ? LIMIT 1", id).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}

	if err := replaceBlocklistDomainsTx(tx, id, parsed); err != nil {
		return err
	}
	return tx.Commit()
}

// LoadBlocklistDomains reads the cached parsed domain list for blocklist id from SQLite.
// If no domains are stored yet, it returns an empty ParsedList and nil error.
func (s *Store) LoadBlocklistDomains(id string) (*blocklist.ParsedList, error) {
	var blob []byte
	err := s.ReadDB().QueryRow(
		"SELECT data FROM blocklist_blobs WHERE blocklist_id = ?",
		id,
	).Scan(&blob)
	if err == nil {
		return decodeParsedList(blob)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	return loadBlocklistDomainsLegacy(s.ReadDB(), id)
}

func loadBlocklistDomainsLegacy(q *sql.DB, id string) (*blocklist.ParsedList, error) {
	rows, err := q.Query(
		"SELECT match_type, domain FROM blocklist_domains WHERE blocklist_id = ?",
		id,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	parsed := &blocklist.ParsedList{}
	for rows.Next() {
		var matchType, domain string
		if err := rows.Scan(&matchType, &domain); err != nil {
			return nil, err
		}
		switch matchType {
		case "exact":
			parsed.Exact = append(parsed.Exact, domain)
		case "suffix":
			parsed.Suffix = append(parsed.Suffix, domain)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return parsed, nil
}

// ListRules returns a copy of all manual rules.
func (s *Store) ListRules() []ManualRule {
	rows, err := s.ReadDB().Query(
		`SELECT id, domain, type, include_subdomains, comment, enabled, created_at
		 FROM manual_rules
		 ORDER BY rowid ASC`,
	)
	if err != nil {
		log.Printf("store: list rules: %v", err)
		return []ManualRule{}
	}
	defer rows.Close()

	out := []ManualRule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			log.Printf("store: scan rule: %v", err)
			return out
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		log.Printf("store: iterate rules: %v", err)
	}
	return out
}

// AddRule adds a manual allow or block rule. Wildcard prefixes ("*.domain.com")
// are normalized by stripping "*." and setting includeSubdomains = true.
func (s *Store) AddRule(rawDomain, ruleType string, includeSubdomains bool, comment string, enabled bool) (ManualRule, error) {
	d := strings.TrimSpace(rawDomain)
	if strings.HasPrefix(d, "*.") {
		d = d[2:]
		includeSubdomains = true
	}
	norm, ok := blocklist.DomainNormalize(d)
	if !ok {
		return ManualRule{}, fmt.Errorf("%w: invalid domain %q", ErrInvalid, rawDomain)
	}
	if ruleType != RuleTypeBlock && ruleType != RuleTypeAllow {
		return ManualRule{}, fmt.Errorf("%w: rule type must be 'block' or 'allow'", ErrInvalid)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return ManualRule{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	err = tx.QueryRow(
		"SELECT 1 FROM manual_rules WHERE domain = ? AND type = ? LIMIT 1",
		norm, ruleType,
	).Scan(&exists)
	if err == nil {
		return ManualRule{}, fmt.Errorf("%w: %s rule for %s already exists", ErrDuplicate, ruleType, norm)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ManualRule{}, err
	}

	rule := ManualRule{
		ID:                newID(),
		Domain:            norm,
		Type:              ruleType,
		IncludeSubdomains: includeSubdomains,
		Comment:           strings.TrimSpace(comment),
		Enabled:           enabled,
		CreatedAt:         time.Now().UTC(),
	}
	if err := insertRuleTx(tx, rule); err != nil {
		return ManualRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return ManualRule{}, err
	}
	return rule, nil
}

// UpdateRule mutates an existing manual rule by ID.
func (s *Store) UpdateRule(id string, mutate func(*ManualRule) error) (ManualRule, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return ManualRule{}, err
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRow(
		`SELECT id, domain, type, include_subdomains, comment, enabled, created_at
		 FROM manual_rules
		 WHERE id = ?`,
		id,
	)
	rule, err := scanRule(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ManualRule{}, ErrNotFound
	}
	if err != nil {
		return ManualRule{}, err
	}

	if err := mutate(&rule); err != nil {
		return ManualRule{}, err
	}

	var exists int
	err = tx.QueryRow(
		"SELECT 1 FROM manual_rules WHERE domain = ? AND type = ? AND id != ? LIMIT 1",
		rule.Domain, rule.Type, id,
	).Scan(&exists)
	if err == nil {
		return ManualRule{}, fmt.Errorf("%w: %s rule for %s already exists", ErrDuplicate, rule.Type, rule.Domain)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ManualRule{}, err
	}

	if _, err := tx.Exec(
		`UPDATE manual_rules
		 SET domain = ?, type = ?, include_subdomains = ?, comment = ?, enabled = ?
		 WHERE id = ?`,
		rule.Domain,
		rule.Type,
		boolToInt(rule.IncludeSubdomains),
		rule.Comment,
		boolToInt(rule.Enabled),
		id,
	); err != nil {
		return ManualRule{}, err
	}

	if err := tx.Commit(); err != nil {
		return ManualRule{}, err
	}
	return rule, nil
}

// DeleteRule removes a manual rule by ID.
func (s *Store) DeleteRule(id string) error {
	res, err := s.db.Exec("DELETE FROM manual_rules WHERE id = ?", id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func insertBlocklistTx(tx *sql.Tx, bl Blocklist) error {
	_, err := tx.Exec(
		`INSERT INTO blocklists (id, name, url, enabled, domain_count, last_updated, last_error, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		bl.ID,
		bl.Name,
		bl.URL,
		boolToInt(bl.Enabled),
		bl.DomainCount,
		formatNullTime(bl.LastUpdated),
		bl.LastError,
		bl.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func replaceBlocklistDomainsTx(tx *sql.Tx, id string, parsed *blocklist.ParsedList) error {
	if _, err := tx.Exec("DELETE FROM blocklist_domains WHERE blocklist_id = ?", id); err != nil {
		return err
	}
	if parsed == nil || (len(parsed.Exact) == 0 && len(parsed.Suffix) == 0) {
		_, err := tx.Exec("DELETE FROM blocklist_blobs WHERE blocklist_id = ?", id)
		return err
	}
	blob, err := encodeParsedList(parsed)
	if err != nil {
		return err
	}
	_, err = tx.Exec(
		`INSERT INTO blocklist_blobs (blocklist_id, data) VALUES (?, ?)
		 ON CONFLICT(blocklist_id) DO UPDATE SET data = excluded.data`,
		id, blob,
	)
	return err
}

func (s *Store) migrateBlocklistBlobs() error {
	rows, err := s.db.Query("SELECT DISTINCT blocklist_id FROM blocklist_domains")
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	if len(ids) == 0 {
		return nil
	}

	for _, id := range ids {
		parsed, err := loadBlocklistDomainsLegacy(s.db, id)
		if err != nil {
			return fmt.Errorf("migrate legacy blocklist domains %s: %w", id, err)
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if err := replaceBlocklistDomainsTx(tx, id, parsed); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migrate blocklist blob %s: %w", id, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

const blocklistBlobMagic = "VBL1"

func encodeParsedList(p *blocklist.ParsedList) ([]byte, error) {
	if p == nil {
		p = &blocklist.ParsedList{}
	}
	totalBytes := 12
	for _, d := range p.Exact {
		totalBytes += len(d) + 1
	}
	for _, d := range p.Suffix {
		totalBytes += len(d) + 1
	}

	raw := make([]byte, totalBytes)
	copy(raw[0:4], blocklistBlobMagic)
	binary.BigEndian.PutUint32(raw[4:8], uint32(len(p.Exact)))
	binary.BigEndian.PutUint32(raw[8:12], uint32(len(p.Suffix)))

	pos := 12
	for _, d := range p.Exact {
		copy(raw[pos:], d)
		pos += len(d)
		raw[pos] = '\n'
		pos++
	}
	for _, d := range p.Suffix {
		copy(raw[pos:], d)
		pos += len(d)
		raw[pos] = '\n'
		pos++
	}

	var out bytes.Buffer
	out.Grow(totalBytes / 3)
	gz, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decodeParsedList(data []byte) (*blocklist.ParsedList, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open blocklist blob gzip: %w", err)
	}
	defer gz.Close()

	raw, err := io.ReadAll(gz)
	if err != nil {
		return nil, fmt.Errorf("read blocklist blob: %w", err)
	}
	if len(raw) < 12 || string(raw[0:4]) != blocklistBlobMagic {
		return nil, errors.New("invalid blocklist blob header")
	}

	exactCount := int(binary.BigEndian.Uint32(raw[4:8]))
	suffixCount := int(binary.BigEndian.Uint32(raw[8:12]))
	payload := string(raw[12:])
	if exactCount+suffixCount > len(payload) {
		return nil, errors.New("corrupt blocklist blob counts")
	}

	out := &blocklist.ParsedList{
		Exact:  make([]string, 0, exactCount),
		Suffix: make([]string, 0, suffixCount),
	}

	pos := 0
	for i := 0; i < exactCount; i++ {
		idx := strings.IndexByte(payload[pos:], '\n')
		if idx < 0 {
			return nil, errors.New("truncated blocklist blob exact section")
		}
		out.Exact = append(out.Exact, payload[pos:pos+idx])
		pos += idx + 1
	}
	for i := 0; i < suffixCount; i++ {
		idx := strings.IndexByte(payload[pos:], '\n')
		if idx < 0 {
			return nil, errors.New("truncated blocklist blob suffix section")
		}
		out.Suffix = append(out.Suffix, payload[pos:pos+idx])
		pos += idx + 1
	}
	return out, nil
}

func insertRuleTx(tx *sql.Tx, r ManualRule) error {
	_, err := tx.Exec(
		`INSERT INTO manual_rules (id, domain, type, include_subdomains, comment, enabled, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.ID,
		r.Domain,
		r.Type,
		boolToInt(r.IncludeSubdomains),
		r.Comment,
		boolToInt(r.Enabled),
		r.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanBlocklist(scanner rowScanner) (Blocklist, error) {
	var (
		bl          Blocklist
		enabled     int
		lastUpdated sql.NullString
		createdAt   string
	)
	if err := scanner.Scan(
		&bl.ID,
		&bl.Name,
		&bl.URL,
		&enabled,
		&bl.DomainCount,
		&lastUpdated,
		&bl.LastError,
		&createdAt,
	); err != nil {
		return Blocklist{}, err
	}
	bl.Enabled = enabled != 0
	if lastUpdated.Valid && lastUpdated.String != "" {
		t, err := parseTimestamp(lastUpdated.String)
		if err != nil {
			return Blocklist{}, err
		}
		bl.LastUpdated = &t
	}
	t, err := parseTimestamp(createdAt)
	if err != nil {
		return Blocklist{}, err
	}
	bl.CreatedAt = t
	return bl, nil
}

func scanRule(scanner rowScanner) (ManualRule, error) {
	var (
		r                 ManualRule
		includeSubdomains int
		enabled           int
		createdAt         string
	)
	if err := scanner.Scan(
		&r.ID,
		&r.Domain,
		&r.Type,
		&includeSubdomains,
		&r.Comment,
		&enabled,
		&createdAt,
	); err != nil {
		return ManualRule{}, err
	}
	r.IncludeSubdomains = includeSubdomains != 0
	r.Enabled = enabled != 0
	t, err := parseTimestamp(createdAt)
	if err != nil {
		return ManualRule{}, err
	}
	r.CreatedAt = t
	return r, nil
}

func formatNullTime(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{
		String: t.UTC().Format(time.RFC3339Nano),
		Valid:  true,
	}
}

func parseTimestamp(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
