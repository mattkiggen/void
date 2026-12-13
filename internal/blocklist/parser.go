package blocklist

import (
	"bufio"
	"io"
	"net/netip"
	"strings"
)

const maxLineBytes = 1024 * 1024

// ParsedList holds deduplicated exact-match and suffix-match domains parsed from a blocklist.
type ParsedList struct {
	Exact  []string
	Suffix []string
}

// TotalCount returns the number of unique domain entries in the parsed list.
func (p *ParsedList) TotalCount() int {
	if p == nil {
		return 0
	}
	return len(p.Exact) + len(p.Suffix)
}

var reservedLocalHosts = map[string]struct{}{
	"localhost":             {},
	"localhost.localdomain": {},
	"broadcasthost":         {},
	"ip6-localhost":         {},
	"ip6-loopback":          {},
	"ip6-allnodes":          {},
	"ip6-allrouters":        {},
	"local":                 {},
}

// DomainNormalize normalizes a domain string and reports whether it is a valid,
// blockable DNS hostname (rejects IPs, empty values, localhosts, and invalid characters).
func DomainNormalize(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.ToLower(s)
	s = strings.Trim(s, ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	if _, ok := reservedLocalHosts[s]; ok {
		return "", false
	}
	// Reject IPv4 and IPv6 addresses.
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	if strings.ContainsAny(s, " \t\r\n/\\:@?&=*#!") {
		return "", false
	}
	// Require at least one dot for standard hostnames? Allow single-label?
	// Standard DNS domains (and local test domains) can have 1+ labels,
	// so validate each label per RFC 1035/952 (allowing '_' for SRV/DMARC records).
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			valid := (c >= 'a' && c <= 'z') ||
				(c >= '0' && c <= '9') ||
				c == '-' ||
				c == '_'
			if !valid {
				return "", false
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
	}
	return s, true
}

// Parse parses a blocklist from r supporting hosts files, plain domain lists,
// wildcard entries (*.domain.com), and AdGuard-style rules (||domain.com^).
func Parse(r io.Reader) (*ParsedList, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxLineBytes)

	exactSet := make(map[string]struct{})
	suffixSet := make(map[string]struct{})

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// Full-line comments.
		if line[0] == '#' || line[0] == '!' || line[0] == ';' || strings.HasPrefix(line, "//") {
			continue
		}
		// Ignore AdGuard exceptions, cosmetic rules, and regex rules.
		if strings.HasPrefix(line, "@@") ||
			strings.Contains(line, "##") ||
			strings.Contains(line, "#@#") ||
			strings.Contains(line, "#?#") ||
			(strings.HasPrefix(line, "/") && strings.HasSuffix(line, "/")) {
			continue
		}

		// AdGuard domain filter: ||example.com^ or ||example.com^$important
		if strings.HasPrefix(line, "||") {
			rule := line[2:]
			// Strip trailing modifiers after '$' if any.
			if idx := strings.IndexByte(rule, '$'); idx != -1 {
				mods := rule[idx+1:]
				// Skip rules with path/exception-like modifiers that aren't DNS-level.
				if strings.Contains(mods, "badfilter") {
					continue
				}
				rule = rule[:idx]
			}
			// Ignore URL path rules like ||example.com/ads.js
			if strings.ContainsAny(rule, "/?*") {
				continue
			}
			rule = strings.TrimSuffix(rule, "^")
			rule = strings.TrimSuffix(rule, "|")
			if d, ok := DomainNormalize(rule); ok {
				suffixSet[d] = struct{}{}
			}
			continue
		}

		// Strip inline comments (# ...).
		if idx := strings.IndexByte(line, '#'); idx != -1 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}

		// Wildcard rule: *.example.com
		if strings.HasPrefix(line, "*.") && !strings.ContainsAny(line, " \t") {
			if d, ok := DomainNormalize(line[2:]); ok {
				suffixSet[d] = struct{}{}
			}
			continue
		}

		// Hosts file format or plain domain(s).
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if _, err := netip.ParseAddr(fields[0]); err == nil {
			// Hosts line: <ip> <host1> [<host2> ...]
			for _, f := range fields[1:] {
				if d, ok := DomainNormalize(f); ok {
					exactSet[d] = struct{}{}
				}
			}
			continue
		}

		// Plain domain line (only accept single-token lines).
		if len(fields) == 1 {
			if d, ok := DomainNormalize(fields[0]); ok {
				exactSet[d] = struct{}{}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	// If a domain is already in suffixSet, remove redundant exact entry.
	for d := range suffixSet {
		delete(exactSet, d)
	}

	out := &ParsedList{
		Exact:  make([]string, 0, len(exactSet)),
		Suffix: make([]string, 0, len(suffixSet)),
	}
	for d := range exactSet {
		out.Exact = append(out.Exact, d)
	}
	for d := range suffixSet {
		out.Suffix = append(out.Suffix, d)
	}
	return out, nil
}
