package dnsserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattkiggen/void/internal/blocker"
	"github.com/mattkiggen/void/internal/blocklist"
	"github.com/mattkiggen/void/internal/dnsmsg"
	"github.com/mattkiggen/void/internal/stats"
	"github.com/mattkiggen/void/internal/store"
)

type mockUpstream struct {
	addr string
	hits atomic.Int32
	udp  net.PacketConn
	tcp  net.Listener
}

func startMockUpstream(t *testing.T) *mockUpstream {
	t.Helper()
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock udp listen: %v", err)
	}
	tcpLn, err := net.Listen("tcp", udpConn.LocalAddr().String())
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("mock tcp listen: %v", err)
	}

	m := &mockUpstream{
		addr: udpConn.LocalAddr().String(),
		udp:  udpConn,
		tcp:  tcpLn,
	}

	buildReply := func(req []byte) []byte {
		m.hits.Add(1)
		msg, err := dnsmsg.ParseQuery(req)
		if err != nil || len(msg.Questions) == 0 {
			return nil
		}
		resp := make([]byte, len(req)+16)
		copy(resp, req)
		binary.BigEndian.PutUint16(resp[2:4], 0x8180)
		binary.BigEndian.PutUint16(resp[6:8], 1)
		ans := resp[len(req):]
		binary.BigEndian.PutUint16(ans[0:2], 0xC00C)
		binary.BigEndian.PutUint16(ans[2:4], dnsmsg.TypeA)
		binary.BigEndian.PutUint16(ans[4:6], dnsmsg.ClassIN)
		binary.BigEndian.PutUint32(ans[6:10], 120)
		binary.BigEndian.PutUint16(ans[10:12], 4)
		ans[12], ans[13], ans[14], ans[15] = 93, 184, 216, 34
		return resp
	}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, peer, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := buildReply(buf[:n]); len(resp) > 0 {
				_, _ = udpConn.WriteTo(resp, peer)
			}
		}
	}()

	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				resp := buildReply(req)
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = conn.Write(lb[:])
				_, _ = conn.Write(resp)
			}(c)
		}
	}()

	t.Cleanup(func() {
		_ = udpConn.Close()
		_ = tcpLn.Close()
	})
	return m
}

func queryUDP(t *testing.T, addr string, id uint16, domain string, qtype uint16) []byte {
	t.Helper()
	pkt, err := dnsmsg.BuildQuery(id, domain, qtype, dnsmsg.ClassIN)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	return buf[:n]
}

func queryTCP(t *testing.T, addr string, id uint16, domain string, qtype uint16) []byte {
	t.Helper()
	pkt, err := dnsmsg.BuildQuery(id, domain, qtype, dnsmsg.ClassIN)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(pkt)))
	if _, err := conn.Write(lb[:]); err != nil {
		t.Fatalf("write tcp len: %v", err)
	}
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write tcp body: %v", err)
	}
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		t.Fatalf("read tcp len: %v", err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read tcp body: %v", err)
	}
	return resp
}

func TestServerForwardCacheBlockAndPause(t *testing.T) {
	up := startMockUpstream(t)
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()
	_, err = st.UpdateSettings(store.Settings{
		Upstreams:            []string{up.addr},
		BlockMode:            dnsmsg.BlockModeNull,
		CacheEnabled:         true,
		RefreshIntervalHours: 24,
	})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	blk := blocker.New()
	blk.Rebuild(
		[]store.ManualRule{
			{ID: "a1", Domain: "allowed.ads.test", Type: store.RuleTypeAllow, Enabled: true},
		},
		[]blocker.ListData{
			{
				List: store.Blocklist{ID: "l1", Name: "TestList", Enabled: true},
				Domains: &blocklist.ParsedList{
					Suffix: []string{"ads.test"},
				},
			},
		},
	)
	col, err := stats.New(st.DB())
	if err != nil {
		t.Fatalf("stats.New: %v", err)
	}
	srv := New("127.0.0.1:0", st, blk, col)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	addr := srv.Addr()

	// 1. Allowed query forwarded over UDP -> hits upstream once.
	resp1 := queryUDP(t, addr, 0x0001, "example.com", dnsmsg.TypeA)
	if !bytes.Equal(resp1[len(resp1)-4:], []byte{93, 184, 216, 34}) {
		t.Fatalf("expected upstream IP 93.184.216.34, got %v", resp1[len(resp1)-4:])
	}
	if up.hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", up.hits.Load())
	}

	// 2. Second identical query served from cache with updated TX ID.
	resp2 := queryUDP(t, addr, 0x0002, "example.com", dnsmsg.TypeA)
	hdr2, _ := dnsmsg.ParseHeader(resp2)
	if hdr2.ID != 0x0002 || up.hits.Load() != 1 {
		t.Fatalf("expected cache hit with ID 0x0002 and upstream hits still 1, got ID=0x%x hits=%d", hdr2.ID, up.hits.Load())
	}

	// 3. Flush cache forces fresh upstream query (via TCP too).
	srv.Cache().Flush()
	respTCP := queryTCP(t, addr, 0x0003, "example.com", dnsmsg.TypeA)
	if !bytes.Equal(respTCP[len(respTCP)-4:], []byte{93, 184, 216, 34}) || up.hits.Load() != 2 {
		t.Fatalf("expected TCP upstream hit after flush, hits=%d", up.hits.Load())
	}

	// 4. Blocked A query returns 0.0.0.0 (null mode).
	respBlkA := queryUDP(t, addr, 0x0004, "tracker.ads.test", dnsmsg.TypeA)
	if !bytes.Equal(respBlkA[len(respBlkA)-4:], []byte{0, 0, 0, 0}) {
		t.Fatalf("expected 0.0.0.0 for blocked A, got %v", respBlkA[len(respBlkA)-4:])
	}

	// 5. Blocked AAAA query returns :: and TXT returns NODATA.
	respBlkAAAA := queryUDP(t, addr, 0x0005, "tracker.ads.test", dnsmsg.TypeAAAA)
	if !bytes.Equal(respBlkAAAA[len(respBlkAAAA)-16:], make([]byte, 16)) {
		t.Fatalf("expected :: for blocked AAAA")
	}
	respBlkTXT := queryUDP(t, addr, 0x0006, "tracker.ads.test", dnsmsg.TypeTXT)
	hdrTXT, _ := dnsmsg.ParseHeader(respBlkTXT)
	if hdrTXT.ANCount != 0 || hdrTXT.Rcode() != dnsmsg.RcodeSuccess {
		t.Fatalf("expected NODATA for blocked TXT, got %+v", hdrTXT)
	}

	// 6. NXDOMAIN mode.
	_, _ = st.UpdateSettings(store.Settings{
		Upstreams:            []string{up.addr},
		BlockMode:            dnsmsg.BlockModeNXDOMAIN,
		CacheEnabled:         true,
		RefreshIntervalHours: 24,
	})
	respNX := queryUDP(t, addr, 0x0007, "tracker.ads.test", dnsmsg.TypeA)
	hdrNX, _ := dnsmsg.ParseHeader(respNX)
	if hdrNX.Rcode() != dnsmsg.RcodeNameError {
		t.Fatalf("expected NXDOMAIN, got rcode=%d", hdrNX.Rcode())
	}

	// 7. Manual allow overrides blocklist.
	respAllow := queryUDP(t, addr, 0x0008, "allowed.ads.test", dnsmsg.TypeA)
	if !bytes.Equal(respAllow[len(respAllow)-4:], []byte{93, 184, 216, 34}) {
		t.Fatalf("expected allow override to resolve upstream")
	}

	// 8. Pausing protection allows previously blocked domain.
	blk.SetPaused(true, time.Minute)
	respPaused := queryUDP(t, addr, 0x0009, "tracker.ads.test", dnsmsg.TypeA)
	if !bytes.Equal(respPaused[len(respPaused)-4:], []byte{93, 184, 216, 34}) {
		t.Fatalf("expected paused protection to forward blocked domain")
	}

	// 9. Verify all 9 queries were persisted in SQLite stats/logs.
	sum, err := col.Summary()
	if err != nil {
		t.Fatalf("col.Summary: %v", err)
	}
	if sum.TotalQueries != 9 {
		t.Fatalf("expected 9 persisted queries, got %d", sum.TotalQueries)
	}
	logs, err := col.QueryLogs(20, "all", "")
	if err != nil {
		t.Fatalf("col.QueryLogs: %v", err)
	}
	if len(logs) != 9 {
		t.Fatalf("expected 9 query log rows, got %d", len(logs))
	}
}
