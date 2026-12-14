package store

import (
	"fmt"
	"log"
	"net/netip"
	"strings"
	"unicode/utf8"
)

const maxClientNameLen = 64

// Client maps a client IP address to a user-assigned display name.
type Client struct {
	IP   string `json:"ip"`
	Name string `json:"name"`
}

// normalizeClientIP returns the same textual form the DNS server records in query logs.
func normalizeClientIP(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	
	if err != nil {
		return "", fmt.Errorf("%w: invalid IP address %q", ErrInvalid, raw)
	}
	
	return addr.Unmap().String(), nil
}

// ListClients returns all named clients ordered by name.
func (s *Store) ListClients() []Client {
	out := []Client{}
	
	rows, err := s.ReadDB().Query("SELECT ip, name FROM clients ORDER BY name COLLATE NOCASE, ip")
	if err != nil {
		log.Printf("store: list clients: %v", err)
		return out
	}
	
	defer rows.Close()

	for rows.Next() {
		var c Client
		
		if err := rows.Scan(&c.IP, &c.Name); err != nil {
			log.Printf("store: scan client: %v", err)
			return out
		}
		
		out = append(out, c)
	}
	
	if err := rows.Err(); err != nil {
		log.Printf("store: iterate clients: %v", err)
	}
	
	return out
}

// SetClientName assigns a display name to an IP, replacing any existing name.
// Several IPs may share a name, e.g. the IPv4 and IPv6 addresses of one device.
func (s *Store) SetClientName(rawIP, rawName string) (Client, error) {
	ip, err := normalizeClientIP(rawIP)
	if err != nil {
		return Client{}, err
	}
	
	name := strings.TrimSpace(rawName)
	if name == "" {
		return Client{}, fmt.Errorf("%w: name is required", ErrInvalid)
	}
	
	if utf8.RuneCountInString(name) > maxClientNameLen {
		return Client{}, fmt.Errorf("%w: name must be at most %d characters", ErrInvalid, maxClientNameLen)
	}
	
	if _, err := s.db.Exec(
		`INSERT INTO clients (ip, name) VALUES (?, ?)
		 ON CONFLICT(ip) DO UPDATE SET name = excluded.name`,
		ip, name,
	); err != nil {
		return Client{}, err
	}
	
	return Client{IP: ip, Name: name}, nil
}

// DeleteClient removes the display name assigned to an IP.
func (s *Store) DeleteClient(rawIP string) error {
	ip, err := normalizeClientIP(rawIP)
	if err != nil {
		return err
	}
	
	res, err := s.db.Exec("DELETE FROM clients WHERE ip = ?", ip)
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
