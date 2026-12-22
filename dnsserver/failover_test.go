package dnsserver

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattkiggen/void/dnsmsg"
)

// startLossyUDPUpstream drops the first datagram it receives and echoes the rest.
func startLossyUDPUpstream(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen lossy upstream: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	hits := new(atomic.Int32)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if hits.Add(1) > 1 {
				_, _ = conn.WriteTo(buf[:n], peer)
			}
		}
	}()
	return conn.LocalAddr().String(), hits
}

// startSilentTCPUpstream completes handshakes (via the listen backlog) but never replies.
func startSilentTCPUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent upstream: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

func failoverQuery(t *testing.T) []byte {
	t.Helper()
	query, err := dnsmsg.BuildQuery(0x1234, "failover.example.com", dnsmsg.TypeA, dnsmsg.ClassIN)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	return query
}

func TestForwardUDPResendsLostPacket(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
	}{{"one upstream", 1}, {"two upstreams", 2}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var upstreams []string
			var first *atomic.Int32
			for i := range tc.count {
				addr, hits := startLossyUDPUpstream(t)
				upstreams = append(upstreams, addr)
				if i == 0 {
					first = hits
				}
			}

			start := time.Now()
			if _, _, err := (&Server{}).forwardUDP(context.Background(), failoverQuery(t), upstreams); err != nil {
				t.Fatalf("forwardUDP: %v", err)
			}
			if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
				t.Fatalf("recovery took too long: %v", elapsed)
			}
			if got := first.Load(); got != 2 {
				t.Fatalf("expected 2 packets at first upstream, got %d", got)
			}
		})
	}
}

func TestForwardTCPHedgesSilentUpstream(t *testing.T) {
	t.Parallel()
	good := startMockUpstream(t)
	start := time.Now()
	_, used, err := (&Server{}).forwardTCP(context.Background(), failoverQuery(t),
		[]string{startSilentTCPUpstream(t), good.addr})
	if err != nil {
		t.Fatalf("forwardTCP: %v", err)
	}
	if used != good.addr {
		t.Fatalf("expected upstream %s, got %s", good.addr, used)
	}
	if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
		t.Fatalf("TCP failover took too long: %v", elapsed)
	}
}

func TestForwardBoundedWhenAllUpstreamsSilent(t *testing.T) {
	t.Parallel()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	tcp := []string{startSilentTCPUpstream(t), startSilentTCPUpstream(t)}
	query := failoverQuery(t)

	for name, forward := range map[string]func() error{
		"udp": func() error {
			_, _, err := (&Server{}).forwardUDP(context.Background(), query, []string{udp.LocalAddr().String()})
			return err
		},
		"tcp": func() error {
			_, _, err := (&Server{}).forwardTCP(context.Background(), query, tcp)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			if err := forward(); err == nil {
				t.Fatal("expected an error from silent upstreams")
			}
			if elapsed := time.Since(start); elapsed >= upstreamTimeout+time.Second {
				t.Fatalf("exceeded overall timeout: %v", elapsed)
			}
		})
	}
}
