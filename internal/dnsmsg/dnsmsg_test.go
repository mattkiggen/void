package dnsmsg

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestBuildAndParseQuery(t *testing.T) {
	pkt, err := BuildQuery(0x1234, "Ads.Example.COM.", TypeA, ClassIN)
	if err != nil {
		t.Fatalf("BuildQuery failed: %v", err)
	}

	msg, err := ParseQuery(pkt)
	if err != nil {
		t.Fatalf("ParseQuery failed: %v", err)
	}
	if msg.Header.ID != 0x1234 {
		t.Fatalf("expected ID 0x1234, got 0x%x", msg.Header.ID)
	}
	if !msg.Header.RecursionDesired() {
		t.Fatalf("expected RD=1")
	}
	if len(msg.Questions) != 1 {
		t.Fatalf("expected 1 question, got %d", len(msg.Questions))
	}
	q := msg.Questions[0]
	if q.Name != "ads.example.com" {
		t.Fatalf("expected normalized name ads.example.com, got %q", q.Name)
	}
	if q.Type != TypeA || q.Class != ClassIN {
		t.Fatalf("unexpected qtype/qclass: %d/%d", q.Type, q.Class)
	}
}

func TestParseQueryCompressedAndMalformed(t *testing.T) {
	// Packet with 2 questions where the 2nd question uses a compression pointer to the 1st.
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], 0xCAFE)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100)
	binary.BigEndian.PutUint16(pkt[4:6], 2) // QDCOUNT=2

	// Q1: sub.example.com A IN
	pkt = append(pkt, 3)
	pkt = append(pkt, "sub"...)
	pkt = append(pkt, 7)
	pkt = append(pkt, "example"...)
	pkt = append(pkt, 3)
	pkt = append(pkt, "com"...)
	pkt = append(pkt, 0)
	pkt = append(pkt, 0, 1, 0, 1)

	// Q2: pointer to offset 12+4 ("example.com") AAAA IN
	pkt = append(pkt, 0xC0, 16)
	pkt = append(pkt, 0, 28, 0, 1)

	msg, err := ParseQuery(pkt)
	if err != nil {
		t.Fatalf("ParseQuery failed on compressed query: %v", err)
	}
	if len(msg.Questions) != 2 {
		t.Fatalf("expected 2 questions, got %d", len(msg.Questions))
	}
	if msg.Questions[0].Name != "sub.example.com" {
		t.Fatalf("unexpected Q1 name: %q", msg.Questions[0].Name)
	}
	if msg.Questions[1].Name != "example.com" || msg.Questions[1].Type != TypeAAAA {
		t.Fatalf("unexpected Q2: %+v", msg.Questions[1])
	}

	// Compression pointer loop must fail safely without hanging.
	loop := make([]byte, 18)
	binary.BigEndian.PutUint16(loop[4:6], 1)
	loop[12] = 0xC0
	loop[13] = 12
	if _, err := ParseQuery(loop); err == nil {
		t.Fatalf("expected error for pointer loop")
	}

	// Short packet must return ErrPacketTooShort.
	if _, err := ParseQuery([]byte{1, 2, 3}); err != ErrPacketTooShort {
		t.Fatalf("expected ErrPacketTooShort, got %v", err)
	}
}

func TestBuildBlockedResponseNullAndNXDOMAIN(t *testing.T) {
	// A query -> null mode returns 0.0.0.0
	reqA, _ := BuildQuery(0x4242, "tracker.test", TypeA, ClassIN)
	msgA, _ := ParseQuery(reqA)
	respA, err := BuildBlockedResponse(reqA, msgA.Questions[0], BlockModeNull)
	if err != nil {
		t.Fatalf("BuildBlockedResponse A failed: %v", err)
	}
	hdrA, _ := ParseHeader(respA)
	if !hdrA.IsResponse() || hdrA.Rcode() != RcodeSuccess || hdrA.ANCount != 1 {
		t.Fatalf("unexpected header for blocked A: %+v", hdrA)
	}
	if !bytes.Equal(respA[len(respA)-4:], []byte{0, 0, 0, 0}) {
		t.Fatalf("expected 0.0.0.0 RDATA, got %v", respA[len(respA)-4:])
	}

	// AAAA query -> null mode returns :: (16 zero bytes)
	reqAAAA, _ := BuildQuery(0x4243, "tracker.test", TypeAAAA, ClassIN)
	msgAAAA, _ := ParseQuery(reqAAAA)
	respAAAA, err := BuildBlockedResponse(reqAAAA, msgAAAA.Questions[0], BlockModeNull)
	if err != nil {
		t.Fatalf("BuildBlockedResponse AAAA failed: %v", err)
	}
	hdrAAAA, _ := ParseHeader(respAAAA)
	if hdrAAAA.ANCount != 1 || hdrAAAA.Rcode() != RcodeSuccess {
		t.Fatalf("unexpected header for blocked AAAA: %+v", hdrAAAA)
	}
	if !bytes.Equal(respAAAA[len(respAAAA)-16:], make([]byte, 16)) {
		t.Fatalf("expected 16 zero bytes for AAAA")
	}

	// HTTPS query -> null mode returns NODATA (RCODE=0, ANCOUNT=0)
	reqHTTPS, _ := BuildQuery(0x4244, "tracker.test", TypeHTTPS, ClassIN)
	msgHTTPS, _ := ParseQuery(reqHTTPS)
	respHTTPS, err := BuildBlockedResponse(reqHTTPS, msgHTTPS.Questions[0], BlockModeNull)
	if err != nil {
		t.Fatalf("BuildBlockedResponse HTTPS failed: %v", err)
	}
	hdrHTTPS, _ := ParseHeader(respHTTPS)
	if hdrHTTPS.ANCount != 0 || hdrHTTPS.Rcode() != RcodeSuccess {
		t.Fatalf("expected NODATA for HTTPS, got %+v", hdrHTTPS)
	}

	// NXDOMAIN mode -> RCODE=3, ANCOUNT=0
	respNX, err := BuildBlockedResponse(reqA, msgA.Questions[0], BlockModeNXDOMAIN)
	if err != nil {
		t.Fatalf("BuildBlockedResponse NXDOMAIN failed: %v", err)
	}
	hdrNX, _ := ParseHeader(respNX)
	if hdrNX.Rcode() != RcodeNameError || hdrNX.ANCount != 0 {
		t.Fatalf("expected NXDOMAIN, got %+v", hdrNX)
	}
}

func TestExtractCacheInfoAndSetTransactionID(t *testing.T) {
	req, _ := BuildQuery(0x1111, "example.com", TypeA, ClassIN)
	// Build a response with 2 answers: TTL=120 and TTL=45.
	resp := make([]byte, len(req))
	copy(resp, req)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[6:8], 2)

	addAnswer := func(ttl uint32) {
		rr := make([]byte, 16)
		binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
		binary.BigEndian.PutUint16(rr[2:4], TypeA)
		binary.BigEndian.PutUint16(rr[4:6], ClassIN)
		binary.BigEndian.PutUint32(rr[6:10], ttl)
		binary.BigEndian.PutUint16(rr[10:12], 4)
		rr[12], rr[13], rr[14], rr[15] = 93, 184, 216, 34
		resp = append(resp, rr...)
	}
	addAnswer(120)
	addAnswer(45)

	rcode, truncated, minTTL, ok := ExtractCacheInfo(resp)
	if !ok || rcode != RcodeSuccess || truncated || minTTL != 45 {
		t.Fatalf("unexpected cache info: ok=%v rcode=%d trunc=%v minTTL=%d", ok, rcode, truncated, minTTL)
	}

	rewritten := SetTransactionID(resp, 0x9999)
	if binary.BigEndian.Uint16(rewritten[0:2]) != 0x9999 {
		t.Fatalf("SetTransactionID did not update ID")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x1111 {
		t.Fatalf("SetTransactionID mutated original slice")
	}
}
