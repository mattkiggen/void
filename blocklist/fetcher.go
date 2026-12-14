package blocklist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

const (
	defaultFetchTimeout = 30 * time.Second
	maxResponseBytes    = 50 << 20 // 50 MiB
	userAgent           = "Void-DNS/1.0"
)

// Preset describes a recommended public blocklist available for one-click import.
type Preset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

// Presets lists popular curated DNS blocklists.
var Presets = []Preset{
	{
		ID:          "stevenblack",
		Name:        "StevenBlack Unified Hosts",
		URL:         "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
		Description: "Consolidated adware + malware hosts file",
	},
	{
		ID:          "oisd-small",
		Name:        "OISD Small",
		URL:         "https://small.oisd.nl/",
		Description: "Balanced AdGuard-format list with low false positives",
	},
	{
		ID:          "adguard-dns",
		Name:        "AdGuard DNS Filter",
		URL:         "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
		Description: "AdGuard's comprehensive DNS-level filter list",
	},
	{
		ID:          "hagezi-light",
		Name:        "HaGeZi Multi Light",
		URL:         "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
		Description: "Lightweight protection against ads, tracking, and telemetry",
	},
}

// Fetcher downloads and parses remote blocklists over HTTP/HTTPS.
type Fetcher struct {
	client *http.Client
}

// NewFetcher returns a Fetcher configured with a 30s timeout.
func NewFetcher() *Fetcher {
	return &Fetcher{
		client: &http.Client{
			Timeout: defaultFetchTimeout,
		},
	}
}

// ValidateURL ensures the URL uses http or https and has a non-empty host.
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("URL must use http:// or https://")
	}
	if u.Host == "" {
		return errors.New("URL must include a host")
	}
	return nil
}

// Fetch downloads rawURL and parses it into a ParsedList.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string) (*ParsedList, error) {
	if err := ValidateURL(rawURL); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	limited := io.LimitReader(resp.Body, maxResponseBytes)
	return Parse(limited)
}
