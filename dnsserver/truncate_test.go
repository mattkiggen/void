package dnsserver

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/mattkiggen/void/blocker"
	"github.com/mattkiggen/void/dnsmsg"
	"github.com/mattkiggen/void/stats"
	"github.com/mattkiggen/void/store"
)

// withEDNS appends an OPT record advertising size, with the DO bit set.
func withEDNS(query []byte, size uint16) []byte {
	out := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(out[10:12], 1)
	opt := make([]byte, 11)
	binary.BigEndian.PutUint16(opt[1:3], 41)
	binary.BigEndian.PutUint16(opt[3:5], size)
	binary.BigEndian.PutUint32(opt[5:9], 0x8000)
	return append(out, opt...)
}

func TestUDPReplyFitsClientLimit(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()
	col, err := stats.NewWithReadDB(st.DB(), st.ReadDB())
	if err != nil {
		t.Fatalf("stats.New: %v", err)
	}
	defer col.Close()

	srv := New("127.0.0.1:0", st, blocker.New(), col)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	// Seed the cache with large answers, as a TCP lookup would.
	seed := func(domain string, size int) []byte {
		query, err := dnsmsg.BuildQuery(0x4242, domain, dnsmsg.TypeTXT, dnsmsg.ClassIN)
		if err != nil {
			t.Fatalf("BuildQuery: %v", err)
		}
		resp := make([]byte, size)
		copy(resp, query)
		binary.BigEndian.PutUint16(resp[2:4], 0x8180)
		srv.Cache().Set(domain, dnsmsg.TypeTXT, dnsmsg.ClassIN, resp, 60)
		return query
	}
	small := seed("small.example.com", 512)
	big := seed("big.example.com", 3000)
	huge := seed("huge.example.com", 12000)

	for _, tc := range []struct {
		name    string
		query   []byte
		wantLen int
		wantTC  bool
	}{
		{"no EDNS, fits", small, 512, false},
		{"no EDNS, too big", big, len(big), true},
		{"EDNS 1232, too big", withEDNS(big, 1232), len(big) + 11, true},
		{"EDNS 4096, fits", withEDNS(big, 4096), 3000, false},
		{"EDNS 65535, over server cap", withEDNS(huge, 65535), len(huge) + 11, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("udp", srv.Addr())
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write(tc.query); err != nil {
				t.Fatalf("write: %v", err)
			}
			buf := make([]byte, 16384)
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			hdr, err := dnsmsg.ParseHeader(buf[:n])
			if err != nil {
				t.Fatalf("ParseHeader: %v", err)
			}
			if n != tc.wantLen || hdr.Truncated() != tc.wantTC || hdr.ID != 0x4242 {
				t.Fatalf("got %d bytes TC=%v ID=%#x, want %d bytes TC=%v ID=0x4242",
					n, hdr.Truncated(), hdr.ID, tc.wantLen, tc.wantTC)
			}
			if tc.wantTC {
				if _, err := dnsmsg.ParseQuery(buf[:n]); err != nil || hdr.QDCount != 1 || hdr.ANCount != 0 {
					t.Fatalf("malformed truncated reply: %+v err=%v", hdr, err)
				}
			}
		})
	}

	// The TCP retry prompted by TC must get the full answer.
	if resp := queryTCP(t, srv.Addr(), 0x4343, "big.example.com", dnsmsg.TypeTXT); len(resp) != 3000 {
		t.Fatalf("TCP retry got %d bytes, want 3000", len(resp))
	}
}
