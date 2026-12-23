package dnsserver

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/mattkiggen/void/blocker"
	"github.com/mattkiggen/void/dnsmsg"
	"github.com/mattkiggen/void/stats"
	"github.com/mattkiggen/void/store"
)

const (
	udpBufferSize       = 4096
	upstreamTimeout     = 2500 * time.Millisecond
	upstreamHedgeDelay  = 200 * time.Millisecond
	udpResendInterval   = 500 * time.Millisecond
	tcpClientTimeout    = 5 * time.Second
	maxConcurrentConns  = 512
	maxTCPMessageLength = 65535
)

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpBufferSize)
		return &b
	},
}

type flightKey struct {
	domain string
	qtype  uint16
	qclass uint16
	useTCP bool
}

type flightResult struct {
	resp     []byte
	upstream string
	err      error
}

type flightCall struct {
	done chan struct{}
	res  flightResult
}

type flightGroup struct {
	mu sync.Mutex
	m  map[flightKey]*flightCall
}

func (g *flightGroup) Do(key flightKey, fn func() flightResult) (flightResult, bool) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[flightKey]*flightCall)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		<-c.done
		return c.res, true
	}
	c := &flightCall{done: make(chan struct{})}
	g.m[key] = c
	g.mu.Unlock()

	c.res = fn()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()
	close(c.done)
	return c.res, false
}

// TestLookupResult holds the outcome of a diagnostic DNS lookup via LookupTest.
type TestLookupResult struct {
	Domain        string           `json:"domain"`
	QType         string           `json:"qtype"`
	Decision      blocker.Decision `json:"decision"`
	Resolved      bool             `json:"resolved"`
	Status        string           `json:"status,omitempty"`
	Rcode         string           `json:"rcode,omitempty"`
	AnswerCount   uint16           `json:"answer_count,omitempty"`
	UpstreamUsed  string           `json:"upstream_used,omitempty"`
	DurationMs    float64          `json:"duration_ms,omitempty"`
	ResolveError  string           `json:"resolve_error,omitempty"`
}

// Server serves DNS over UDP and TCP, applying blocking rules, caching, and upstream forwarding.
type Server struct {
	addr    string
	store   *store.Store
	blocker *blocker.Blocker
	stats   *stats.Collector
	cache   *Cache
	flights flightGroup
	sem     chan struct{}

	mu      sync.Mutex
	udpConn net.PacketConn
	tcpLn   net.Listener
	bound   string
	wg      sync.WaitGroup
}

// New creates a DNS Server bound to addr.
func New(addr string, st *store.Store, blk *blocker.Blocker, col *stats.Collector) *Server {
	return &Server{
		addr:    addr,
		store:   st,
		blocker: blk,
		stats:   col,
		cache:   NewCache(),
		sem:     make(chan struct{}, maxConcurrentConns),
	}
}

// Cache returns the server's DNS response cache.
func (s *Server) Cache() *Cache {
	return s.cache
}

// Start binds UDP and TCP listeners and serves DNS requests until ctx is canceled or Close is called.
func (s *Server) Start(ctx context.Context) error {
	lc := newListenConfig()
	udpConn, err := lc.ListenPacket(ctx, "udp", s.addr)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", s.addr, err)
	}

	// If port 0 was requested, bind TCP to the same chosen port.
	tcpAddr := s.addr
	if udpAddr, ok := udpConn.LocalAddr().(*net.UDPAddr); ok {
		tcpAddr = net.JoinHostPort(udpAddr.IP.String(), fmt.Sprintf("%d", udpAddr.Port))
	}
	tcpLn, err := lc.Listen(ctx, "tcp", tcpAddr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("listen tcp %s: %w", tcpAddr, err)
	}

	s.mu.Lock()
	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.bound = udpConn.LocalAddr().String()
	s.mu.Unlock()

	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		s.serveUDP(udpConn)
	}()
	go func() {
		defer s.wg.Done()
		s.serveTCP(tcpLn)
	}()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	return nil
}

// Addr returns the bound listener address (available after Start).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bound != "" {
		return s.bound
	}
	return s.addr
}

// Close closes the UDP and TCP listeners and waits for active handlers to finish.
func (s *Server) Close() error {
	s.mu.Lock()
	udp := s.udpConn
	tcp := s.tcpLn
	s.udpConn = nil
	s.tcpLn = nil
	s.mu.Unlock()

	var errs []error
	if udp != nil {
		if err := udp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if tcp != nil {
		if err := tcp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	s.wg.Wait()
	return errors.Join(errs...)
}

// LookupTest evaluates a domain against the blocker and optionally performs a live resolution.
func (s *Server) LookupTest(ctx context.Context, domain string, qtype uint16, resolve bool) (TestLookupResult, error) {
	if qtype == 0 {
		qtype = dnsmsg.TypeA
	}
	dec := s.blocker.Check(domain)
	res := TestLookupResult{
		Domain:   domain,
		QType:    dnsmsg.TypeName(qtype),
		Decision: dec,
	}
	if !resolve {
		return res, nil
	}

	start := time.Now()
	req, err := dnsmsg.BuildQuery(0xA1B2, domain, qtype, dnsmsg.ClassIN)
	if err != nil {
		return res, err
	}
	msg, err := dnsmsg.ParseQuery(req)
	if err != nil || len(msg.Questions) == 0 {
		return res, err
	}

	settings := s.store.SettingsSnapshot()
	q := msg.Questions[0]

	if dec.Blocked {
		resp, err := dnsmsg.BuildBlockedResponse(req, q, settings.BlockMode)
		if err != nil {
			return res, err
		}
		hdr, _ := dnsmsg.ParseHeader(resp)
		res.Resolved = true
		res.Status = stats.StatusBlocked
		res.Rcode = rcodeString(hdr.Rcode())
		res.AnswerCount = hdr.ANCount
		res.DurationMs = float64(time.Since(start).Microseconds()) / 1000.0
		return res, nil
	}

	if settings.CacheEnabled {
		if cached, ok := s.cache.Get(q.Name, q.Type, q.Class, msg.Header.ID); ok {
			hdr, _ := dnsmsg.ParseHeader(cached)
			res.Resolved = true
			res.Status = stats.StatusCached
			res.Rcode = rcodeString(hdr.Rcode())
			res.AnswerCount = hdr.ANCount
			res.DurationMs = float64(time.Since(start).Microseconds()) / 1000.0
			return res, nil
		}
	}

	resp, upstream, err := s.forwardUDP(ctx, req, settings.Upstreams)
	res.DurationMs = float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		res.Resolved = false
		res.Status = stats.StatusError
		res.ResolveError = err.Error()
		return res, nil
	}

	hdr, _ := dnsmsg.ParseHeader(resp)
	res.Resolved = true
	res.Status = stats.StatusAllowed
	res.Rcode = rcodeString(hdr.Rcode())
	res.AnswerCount = hdr.ANCount
	res.UpstreamUsed = upstream
	return res, nil
}

func (s *Server) serveUDP(conn net.PacketConn) {
	for {
		bp := udpBufPool.Get().(*[]byte)
		buf := *bp
		n, peerAddr, err := conn.ReadFrom(buf)
		if err != nil {
			udpBufPool.Put(bp)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		pkt := buf[:n]

		select {
		case s.sem <- struct{}{}:
			s.wg.Add(1)
			go func(bufPtr *[]byte, query []byte, peer net.Addr) {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				defer udpBufPool.Put(bufPtr)
				resp := s.handleQuery(query, extractClientIP(peer), false)
				if len(resp) > 0 {
					// Cached or shared replies may be larger than this client accepts.
					resp = dnsmsg.FitUDP(query, resp, udpBufferSize)
					_, _ = conn.WriteTo(resp, peer)
				}
			}(bp, pkt, peerAddr)
		default:
			// Shed load if bounded concurrency limit is saturated.
			if sf, err := dnsmsg.BuildServFail(pkt); err == nil {
				_, _ = conn.WriteTo(sf, peerAddr)
			}
			udpBufPool.Put(bp)
		}
	}
}

func (s *Server) serveTCP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		select {
		case s.sem <- struct{}{}:
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				defer c.Close()
				s.handleTCPConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (s *Server) handleTCPConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(tcpClientTimeout))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen < 12 || msgLen > maxTCPMessageLength {
		return
	}
	query := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}

	resp := s.handleQuery(query, extractClientIP(conn.RemoteAddr()), true)
	if len(resp) == 0 {
		return
	}

	var outLen [2]byte
	binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
	_ = conn.SetWriteDeadline(time.Now().Add(tcpClientTimeout))
	if _, err := conn.Write(outLen[:]); err != nil {
		return
	}
	_, _ = conn.Write(resp)
}

func (s *Server) handleQuery(pkt []byte, clientIP string, useTCP bool) []byte {
	start := time.Now()
	msg, err := dnsmsg.ParseQuery(pkt)
	if err != nil || len(msg.Questions) == 0 {
		resp, _ := dnsmsg.BuildServFail(pkt)
		return resp
	}

	q := msg.Questions[0]
	settings := s.store.SettingsSnapshot()
	dec := s.blocker.Check(q.Name)

	if dec.Blocked {
		resp, err := dnsmsg.BuildBlockedResponse(pkt, q, settings.BlockMode)
		if err != nil {
			resp, _ = dnsmsg.BuildServFail(pkt)
		}
		s.stats.Record(stats.QueryEntry{
			Timestamp:  time.Now().UTC(),
			ClientIP:   clientIP,
			Domain:     q.Name,
			QType:      dnsmsg.TypeName(q.Type),
			Status:     stats.StatusBlocked,
			Reason:     dec.Reason,
			Source:     dec.Source,
			DurationMs: elapsedMs(start),
		})
		return resp
	}

	if settings.CacheEnabled {
		if cached, ok := s.cache.Get(q.Name, q.Type, q.Class, msg.Header.ID); ok {
			s.stats.Record(stats.QueryEntry{
				Timestamp:  time.Now().UTC(),
				ClientIP:   clientIP,
				Domain:     q.Name,
				QType:      dnsmsg.TypeName(q.Type),
				Status:     stats.StatusCached,
				Reason:     "cache",
				DurationMs: elapsedMs(start),
			})
			return cached
		}
	}

	var (
		resp     []byte
		upstream string
		fwdErr   error
	)

	forwardOnce := func() ([]byte, string, error) {
		if useTCP {
			return s.forwardTCP(context.Background(), pkt, settings.Upstreams)
		}
		return s.forwardUDP(context.Background(), pkt, settings.Upstreams)
	}

	if settings.CacheEnabled {
		key := flightKey{
			domain: q.Name,
			qtype:  q.Type,
			qclass: q.Class,
			useTCP: useTCP,
		}
		res, shared := s.flights.Do(key, func() flightResult {
			r, up, err := forwardOnce()
			if err == nil {
				if rcode, truncated, minTTL, ok := dnsmsg.ExtractCacheInfo(r); ok &&
					!truncated &&
					(rcode == dnsmsg.RcodeSuccess || rcode == dnsmsg.RcodeNameError) &&
					minTTL > 0 {
					s.cache.Set(q.Name, q.Type, q.Class, r, minTTL)
				}
			}
			return flightResult{resp: r, upstream: up, err: err}
		})
		resp, upstream, fwdErr = res.resp, res.upstream, res.err
		if fwdErr == nil && shared {
			resp = dnsmsg.SetTransactionID(resp, msg.Header.ID)
		}
	} else {
		resp, upstream, fwdErr = forwardOnce()
	}

	if fwdErr != nil {
		sf, _ := dnsmsg.BuildServFail(pkt)
		s.stats.Record(stats.QueryEntry{
			Timestamp:  time.Now().UTC(),
			ClientIP:   clientIP,
			Domain:     q.Name,
			QType:      dnsmsg.TypeName(q.Type),
			Status:     stats.StatusError,
			Reason:     "upstream_error",
			Source:     fwdErr.Error(),
			DurationMs: elapsedMs(start),
		})
		return sf
	}

	reason := dec.Reason
	if reason == "" {
		reason = "default"
	}
	s.stats.Record(stats.QueryEntry{
		Timestamp:  time.Now().UTC(),
		ClientIP:   clientIP,
		Domain:     q.Name,
		QType:      dnsmsg.TypeName(q.Type),
		Status:     stats.StatusAllowed,
		Reason:     reason,
		Source:     upstream,
		DurationMs: elapsedMs(start),
	})
	return resp
}

func (s *Server) forwardUDP(ctx context.Context, query []byte, upstreams []string) ([]byte, string, error) {
	return forwardHedged(ctx, query, upstreams, querySingleUDP)
}

func (s *Server) forwardTCP(ctx context.Context, query []byte, upstreams []string) ([]byte, string, error) {
	return forwardHedged(ctx, query, upstreams, querySingleTCP)
}

// forwardHedged queries upstreams in order, starting the next one whenever the
// previous fails or upstreamHedgeDelay passes, and returns the first response.
// The whole attempt is bounded by upstreamTimeout.
func forwardHedged(
	ctx context.Context,
	query []byte,
	upstreams []string,
	querySingle func(ctx context.Context, query []byte, upstream string) ([]byte, error),
) ([]byte, string, error) {
	if len(upstreams) == 0 {
		return nil, "", errors.New("no upstream DNS servers configured")
	}

	hctx, cancel := context.WithTimeout(ctx, upstreamTimeout)

	if len(upstreams) == 1 {
		defer cancel()
		resp, err := querySingle(hctx, query, upstreams[0])
		if err != nil {
			return nil, "", err
		}
		return resp, upstreams[0], nil
	}

	type result struct {
		resp     []byte
		upstream string
		err      error
	}
	ch := make(chan result, len(upstreams))
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()

	launch := func(idx int) {
		up := upstreams[idx]
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := querySingle(hctx, query, up)
			ch <- result{resp: resp, upstream: up, err: err}
		}()
	}

	nextIdx := 0
	completed := 0
	var lastErr error

	launch(nextIdx)
	nextIdx++

	timer := time.NewTimer(upstreamHedgeDelay)
	defer timer.Stop()

	for completed < len(upstreams) {
		var timerC <-chan time.Time
		if nextIdx < len(upstreams) {
			timerC = timer.C
		}
		select {
		case res := <-ch:
			completed++
			if res.err == nil {
				return res.resp, res.upstream, nil
			}
			lastErr = res.err
			if nextIdx < len(upstreams) {
				launch(nextIdx)
				nextIdx++
				if nextIdx < len(upstreams) {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(upstreamHedgeDelay)
				}
			}
		case <-timerC:
			if nextIdx < len(upstreams) {
				launch(nextIdx)
				nextIdx++
				if nextIdx < len(upstreams) {
					timer.Reset(upstreamHedgeDelay)
				}
			}
		case <-hctx.Done():
			if lastErr == nil {
				lastErr = hctx.Err()
			}
			return nil, "", lastErr
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all upstream servers failed")
	}
	return nil, "", lastErr
}

// dialUpstream connects to upstream with the deadline of ctx applied. The
// connection is closed early if ctx is canceled; call the returned func when done.
func dialUpstream(ctx context.Context, network, upstream string) (net.Conn, time.Time, func(), error) {
	deadline := time.Now().Add(upstreamTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.DialContext(ctx, network, upstream)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	return conn, deadline, func() {
		stop()
		_ = conn.Close()
	}, nil
}

// querySingleUDP sends query to upstream, resending it every udpResendInterval
// until a response arrives or the deadline passes, so a lost packet does not
// fail the lookup.
func querySingleUDP(ctx context.Context, query []byte, upstream string) ([]byte, error) {
	conn, deadline, done, err := dialUpstream(ctx, "udp", upstream)
	if err != nil {
		return nil, err
	}
	defer done()

	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp

	for {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}

		// Resends share one socket, so a late reply to an earlier send still counts.
		readUntil := time.Now().Add(udpResendInterval)
		if readUntil.After(deadline) {
			readUntil = deadline
		}
		_ = conn.SetReadDeadline(readUntil)

		n, err := conn.Read(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() && time.Now().Before(deadline) {
				continue
			}
			return nil, err
		}
		if n < 12 {
			return nil, dnsmsg.ErrPacketTooShort
		}
		resp := make([]byte, n)
		copy(resp, buf[:n])
		return resp, nil
	}
}

func querySingleTCP(ctx context.Context, query []byte, upstream string) ([]byte, error) {
	conn, _, done, err := dialUpstream(ctx, "tcp", upstream)
	if err != nil {
		return nil, err
	}
	defer done()

	var frame [2]byte
	binary.BigEndian.PutUint16(frame[:], uint16(len(query)))
	if _, err := conn.Write(frame[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}

	if _, err := io.ReadFull(conn, frame[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(frame[:]))
	if respLen < 12 {
		return nil, dnsmsg.ErrTruncated
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func extractClientIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func elapsedMs(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}

func rcodeString(rcode uint8) string {
	switch rcode {
	case dnsmsg.RcodeSuccess:
		return "NOERROR"
	case dnsmsg.RcodeFormatError:
		return "FORMERR"
	case dnsmsg.RcodeServerFailure:
		return "SERVFAIL"
	case dnsmsg.RcodeNameError:
		return "NXDOMAIN"
	default:
		return fmt.Sprintf("RCODE%d", rcode)
	}
}
