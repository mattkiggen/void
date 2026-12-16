//go:build unix

package dnsserver

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/mattkiggen/void/blocker"
	"github.com/mattkiggen/void/dnsmsg"
	"github.com/mattkiggen/void/stats"
	"github.com/mattkiggen/void/store"
)

func TestServerSpecificIPAlongsideWildcard(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Simulate a system daemon (e.g. macOS mDNSResponder under Colima/vz)
	// holding wildcard UDP + TCP sockets with SO_REUSEADDR on the same port.
	lc := newListenConfig()
	var (
		wildUDP net.PacketConn
		wildTCP net.Listener
		port    int
	)
	for attempt := 0; attempt < 10; attempt++ {
		u, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("wildcard udp listen: %v", err)
		}
		p := u.LocalAddr().(*net.UDPAddr).Port
		l, err := lc.Listen(ctx, "tcp4", fmt.Sprintf("0.0.0.0:%d", p))
		if err != nil {
			_ = u.Close()
			continue
		}
		wildUDP = u
		wildTCP = l
		port = p
		break
	}
	if wildUDP == nil || wildTCP == nil {
		t.Fatal("failed to allocate matching wildcard UDP and TCP port")
	}
	defer wildUDP.Close()
	defer wildTCP.Close()

	up := startMockUpstream(t)
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()
	if _, err := st.UpdateSettings(store.Settings{
		Upstreams:            []string{up.addr},
		BlockMode:            dnsmsg.BlockModeNull,
		CacheEnabled:         false,
		RefreshIntervalHours: 24,
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	blk := blocker.New()
	col, err := stats.NewWithReadDB(st.DB(), st.ReadDB())
	if err != nil {
		t.Fatalf("stats.New: %v", err)
	}
	defer col.Close()

	specificAddr := fmt.Sprintf("127.0.0.1:%d", port)
	srv := New(specificAddr, st, blk, col)
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start(%s) alongside wildcard :%d failed: %v", specificAddr, port, err)
	}
	defer srv.Close()

	// Queries sent to the specific IP must be handled by Void (UDP and TCP).
	udpResp := queryUDP(t, specificAddr, 0x3131, "coexist-udp.example.com", dnsmsg.TypeA)
	hdr, err := dnsmsg.ParseHeader(udpResp)
	if err != nil {
		t.Fatalf("ParseHeader(udp): %v", err)
	}
	if hdr.ID != 0x3131 || hdr.ANCount != 1 {
		t.Fatalf("unexpected UDP response header: %+v", hdr)
	}

	tcpResp := queryTCP(t, specificAddr, 0x3232, "coexist-tcp.example.com", dnsmsg.TypeA)
	hdr, err = dnsmsg.ParseHeader(tcpResp)
	if err != nil {
		t.Fatalf("ParseHeader(tcp): %v", err)
	}
	if hdr.ID != 0x3232 || hdr.ANCount != 1 {
		t.Fatalf("unexpected TCP response header: %+v", hdr)
	}

	// Binding a second server to the exact same specific IP:port must still fail.
	dup := New(specificAddr, st, blk, col)
	if err := dup.Start(ctx); err == nil {
		_ = dup.Close()
		t.Fatalf("expected duplicate bind to %s to fail", specificAddr)
	}
}
