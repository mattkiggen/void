package dnsmsg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// DNS response codes (RFC 1035).
const (
	RcodeSuccess       uint8 = 0
	RcodeFormatError   uint8 = 1
	RcodeServerFailure uint8 = 2
	RcodeNameError     uint8 = 3
)

// Common DNS record types.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeSVCB  uint16 = 64
	TypeHTTPS uint16 = 65
	TypeANY   uint16 = 255
)

// Common DNS classes.
const (
	ClassIN uint16 = 1
)

// Blocking modes.
const (
	BlockModeNull     = "null"
	BlockModeNXDOMAIN = "nxdomain"
)

const (
	headerSize      = 12
	maxPointerJumps = 64
	maxNameBytes    = 255
	blockedTTL      = 60
)

var (
	ErrPacketTooShort = errors.New("dns packet shorter than 12 bytes")
	ErrMalformedName  = errors.New("malformed dns domain name")
	ErrTruncated      = errors.New("truncated dns packet")
)

// Header represents the 12-byte RFC 1035 DNS message header.
type Header struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// IsResponse reports whether the QR bit is set.
func (h Header) IsResponse() bool { return h.Flags&0x8000 != 0 }

// Opcode returns the 4-bit opcode from the header flags.
func (h Header) Opcode() uint8 { return uint8((h.Flags >> 11) & 0x0F) }

// Truncated reports whether the TC bit is set.
func (h Header) Truncated() bool { return h.Flags&0x0200 != 0 }

// RecursionDesired reports whether the RD bit is set.
func (h Header) RecursionDesired() bool { return h.Flags&0x0100 != 0 }

// Rcode returns the 4-bit response code from the header flags.
func (h Header) Rcode() uint8 { return uint8(h.Flags & 0x000F) }

// Question represents a single DNS question entry.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
	Raw   []byte
}

// Message represents a parsed DNS query packet.
type Message struct {
	Header    Header
	Questions []Question
}

// TypeName returns a human-readable mnemonic for a DNS QTYPE.
func TypeName(qtype uint16) string {
	switch qtype {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeSVCB:
		return "SVCB"
	case TypeHTTPS:
		return "HTTPS"
	case TypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

// ParseHeader parses the 12-byte DNS header from pkt.
func ParseHeader(pkt []byte) (Header, error) {
	if len(pkt) < headerSize {
		return Header{}, ErrPacketTooShort
	}
	return Header{
		ID:      binary.BigEndian.Uint16(pkt[0:2]),
		Flags:   binary.BigEndian.Uint16(pkt[2:4]),
		QDCount: binary.BigEndian.Uint16(pkt[4:6]),
		ANCount: binary.BigEndian.Uint16(pkt[6:8]),
		NSCount: binary.BigEndian.Uint16(pkt[8:10]),
		ARCount: binary.BigEndian.Uint16(pkt[10:12]),
	}, nil
}

// ParseQuery parses a DNS wire packet's header and all questions.
func ParseQuery(pkt []byte) (*Message, error) {
	hdr, err := ParseHeader(pkt)
	if err != nil {
		return nil, err
	}

	offset := headerSize
	questions := make([]Question, 0, min(int(hdr.QDCount), 4))
	for i := 0; i < int(hdr.QDCount); i++ {
		qStart := offset
		name, nextOff, err := readName(pkt, offset)
		if err != nil {
			return nil, err
		}
		if nextOff+4 > len(pkt) {
			return nil, ErrTruncated
		}
		qtype := binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
		qclass := binary.BigEndian.Uint16(pkt[nextOff+2 : nextOff+4])
		qEnd := nextOff + 4

		questions = append(questions, Question{
			Name:  name,
			Type:  qtype,
			Class: qclass,
			Raw:   pkt[qStart:qEnd],
		})
		offset = qEnd
	}

	return &Message{
		Header:    hdr,
		Questions: questions,
	}, nil
}

// BuildQuery builds a minimal standard recursive DNS query wire packet.
func BuildQuery(id uint16, domain string, qtype, qclass uint16) ([]byte, error) {
	encodedName, err := encodeName(domain)
	if err != nil {
		return nil, err
	}

	pkt := make([]byte, headerSize+len(encodedName)+4)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	copy(pkt[headerSize:], encodedName)
	qTail := headerSize + len(encodedName)
	binary.BigEndian.PutUint16(pkt[qTail:qTail+2], qtype)
	binary.BigEndian.PutUint16(pkt[qTail+2:qTail+4], qclass)
	return pkt, nil
}

// BuildBlockedResponse constructs a blocked DNS response for req and question q.
// Mode "nxdomain" returns NXDOMAIN (RCODE=3). Mode "null" (default) returns
// 0.0.0.0 for IN A, :: for IN AAAA, and NODATA (RCODE=0, ANCOUNT=0) for others.
func BuildBlockedResponse(req []byte, q Question, mode string) ([]byte, error) {
	hdr, err := ParseHeader(req)
	if err != nil {
		return nil, err
	}

	qSection := q.Raw
	if len(qSection) == 0 {
		encoded, err := encodeName(q.Name)
		if err != nil {
			return nil, err
		}
		qSection = make([]byte, len(encoded)+4)
		copy(qSection, encoded)
		binary.BigEndian.PutUint16(qSection[len(encoded):], q.Type)
		binary.BigEndian.PutUint16(qSection[len(encoded)+2:], q.Class)
	}

	// Preserve RD and OPCODE; set QR=1, RA=1.
	flags := uint16(0x8080) | (hdr.Flags & 0x7800) | (hdr.Flags & 0x0100)

	if mode == BlockModeNXDOMAIN {
		flags |= uint16(RcodeNameError)
		resp := make([]byte, headerSize+len(qSection))
		binary.BigEndian.PutUint16(resp[0:2], hdr.ID)
		binary.BigEndian.PutUint16(resp[2:4], flags)
		binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT=1
		copy(resp[headerSize:], qSection)
		return resp, nil
	}

	// Null mode (0.0.0.0 / :: / NODATA).
	var answerLen int
	var rdLen uint16
	if q.Class == ClassIN && q.Type == TypeA {
		rdLen = 4
		answerLen = 12 + int(rdLen)
	} else if q.Class == ClassIN && q.Type == TypeAAAA {
		rdLen = 16
		answerLen = 12 + int(rdLen)
	}

	resp := make([]byte, headerSize+len(qSection)+answerLen)
	binary.BigEndian.PutUint16(resp[0:2], hdr.ID)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1) // QDCOUNT=1
	copy(resp[headerSize:], qSection)

	if answerLen > 0 {
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
		ans := resp[headerSize+len(qSection):]
		// Compression pointer to question QNAME at offset 12 (0xC00C).
		binary.BigEndian.PutUint16(ans[0:2], 0xC00C)
		binary.BigEndian.PutUint16(ans[2:4], q.Type)
		binary.BigEndian.PutUint16(ans[4:6], ClassIN)
		binary.BigEndian.PutUint32(ans[6:10], blockedTTL)
		binary.BigEndian.PutUint16(ans[10:12], rdLen)
		// Remaining rdLen bytes are already zeroed (0.0.0.0 or ::).
	}

	return resp, nil
}

// BuildServFail constructs a minimal SERVFAIL response for req.
func BuildServFail(req []byte) ([]byte, error) {
	msg, err := ParseQuery(req)
	if err != nil {
		hdr, herr := ParseHeader(req)
		if herr != nil {
			return nil, herr
		}
		flags := uint16(0x8080) | (hdr.Flags & 0x7800) | (hdr.Flags & 0x0100) | uint16(RcodeServerFailure)
		resp := make([]byte, headerSize)
		binary.BigEndian.PutUint16(resp[0:2], hdr.ID)
		binary.BigEndian.PutUint16(resp[2:4], flags)
		return resp, nil
	}

	flags := uint16(0x8080) | (msg.Header.Flags & 0x7800) | (msg.Header.Flags & 0x0100) | uint16(RcodeServerFailure)
	var qSection []byte
	var qdCount uint16
	if len(msg.Questions) > 0 {
		qSection = msg.Questions[0].Raw
		qdCount = 1
	}

	resp := make([]byte, headerSize+len(qSection))
	binary.BigEndian.PutUint16(resp[0:2], msg.Header.ID)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], qdCount)
	copy(resp[headerSize:], qSection)
	return resp, nil
}

// ExtractCacheInfo parses a DNS response packet to determine its RCODE,
// truncation flag, and minimum TTL across answer and authority RRs.
func ExtractCacheInfo(resp []byte) (rcode uint8, truncated bool, minTTL uint32, ok bool) {
	hdr, err := ParseHeader(resp)
	if err != nil {
		return 0, false, 0, false
	}

	offset := headerSize
	for i := 0; i < int(hdr.QDCount); i++ {
		nextOff, err := skipName(resp, offset)
		if err != nil || nextOff+4 > len(resp) {
			return 0, false, 0, false
		}
		offset = nextOff + 4
	}

	rrCount := int(hdr.ANCount) + int(hdr.NSCount)
	hasTTL := false
	for i := 0; i < rrCount; i++ {
		nextOff, err := skipName(resp, offset)
		if err != nil || nextOff+10 > len(resp) {
			return 0, false, 0, false
		}
		ttl := binary.BigEndian.Uint32(resp[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(resp[nextOff+8 : nextOff+10]))
		if nextOff+10+rdLen > len(resp) {
			return 0, false, 0, false
		}
		if !hasTTL || ttl < minTTL {
			minTTL = ttl
			hasTTL = true
		}
		offset = nextOff + 10 + rdLen
	}

	return hdr.Rcode(), hdr.Truncated(), minTTL, true
}

// SetTransactionID returns a copy of pkt with its 2-byte Transaction ID set to id.
func SetTransactionID(pkt []byte, id uint16) []byte {
	out := make([]byte, len(pkt))
	copy(out, pkt)
	if len(out) >= 2 {
		binary.BigEndian.PutUint16(out[0:2], id)
	}
	return out
}

func readName(pkt []byte, start int) (string, int, error) {
	if start < 0 || start >= len(pkt) {
		return "", 0, ErrTruncated
	}

	var buf [maxNameBytes]byte
	pos := 0
	totalLen := 0
	offset := start
	nextOffset := 0
	jumped := false
	jumps := 0

	for {
		if offset >= len(pkt) {
			return "", 0, ErrTruncated
		}
		length := int(pkt[offset])
		if length == 0 {
			if !jumped {
				nextOffset = offset + 1
			}
			break
		}

		// Compression pointer: top two bits 11 (0xC0).
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(pkt) {
				return "", 0, ErrTruncated
			}
			ptr := int(binary.BigEndian.Uint16(pkt[offset:offset+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return "", 0, ErrMalformedName
			}
			if !jumped {
				nextOffset = offset + 2
				jumped = true
			}
			jumps++
			if jumps > maxPointerJumps {
				return "", 0, ErrMalformedName
			}
			offset = ptr
			continue
		}

		// Reserved label types (01 or 10) are invalid here.
		if length&0xC0 != 0 {
			return "", 0, ErrMalformedName
		}

		offset++
		if offset+length > len(pkt) {
			return "", 0, ErrTruncated
		}
		totalLen += length + 1
		if totalLen > maxNameBytes {
			return "", 0, ErrMalformedName
		}

		if pos > 0 {
			buf[pos] = '.'
			pos++
		}
		for i := 0; i < length; i++ {
			c := pkt[offset+i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[pos] = c
			pos++
		}
		offset += length
	}

	if pos == 0 {
		return "", nextOffset, nil
	}
	return string(buf[:pos]), nextOffset, nil
}

func skipName(pkt []byte, start int) (int, error) {
	offset := start
	seen := 0
	for {
		if offset >= len(pkt) {
			return 0, ErrTruncated
		}
		length := int(pkt[offset])
		if length == 0 {
			return offset + 1, nil
		}
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(pkt) {
				return 0, ErrTruncated
			}
			return offset + 2, nil
		}
		if length&0xC0 != 0 {
			return 0, ErrMalformedName
		}
		offset += 1 + length
		seen += 1 + length
		if seen > maxNameBytes || offset > len(pkt) {
			return 0, ErrMalformedName
		}
	}
}

func encodeName(domain string) ([]byte, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(domain)), ".")
	if domain == "" {
		return []byte{0}, nil
	}

	parts := strings.Split(domain, ".")
	buf := make([]byte, 0, len(domain)+2)
	for _, p := range parts {
		if len(p) == 0 || len(p) > 63 {
			return nil, ErrMalformedName
		}
		buf = append(buf, byte(len(p)))
		buf = append(buf, p...)
	}
	buf = append(buf, 0)
	if len(buf) > maxNameBytes {
		return nil, ErrMalformedName
	}
	return buf, nil
}
