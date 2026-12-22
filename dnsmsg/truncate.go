package dnsmsg

import "encoding/binary"

const (
	typeOPT       uint16 = 41
	minUDPPayload        = 512
	flagTC        uint16 = 0x0200
	ednsDOBit     uint32 = 0x8000
	optRecordSize        = 11
)

// FitUDP returns resp unchanged if it fits the UDP payload size the client
// accepts: the EDNS size advertised in req, or 512 bytes without EDNS, and never
// more than maxSize. Otherwise it returns an answerless reply with the TC bit
// set, which tells the client to retry over TCP.
func FitUDP(req, resp []byte, maxSize int) []byte {
	if len(resp) <= minUDPPayload {
		return resp
	}
	size, optTTL, hasOPT := findOPT(req)
	limit := min(max(size, minUDPPayload), maxSize)
	if len(resp) <= limit {
		return resp
	}

	out := make([]byte, headerSize, minUDPPayload)
	copy(out, resp[:4]) // ID and flags, including the RCODE
	binary.BigEndian.PutUint16(out[2:4], binary.BigEndian.Uint16(resp[2:4])|flagTC)

	if msg, err := ParseQuery(req); err == nil && len(msg.Questions) > 0 {
		binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT=1
		out = append(out, msg.Questions[0].Raw...)
	}
	if hasOPT {
		// A reply to an EDNS query must carry its own OPT record (RFC 6891).
		binary.BigEndian.PutUint16(out[10:12], 1) // ARCOUNT=1
		var opt [optRecordSize]byte               // root name and empty RDATA stay zero
		binary.BigEndian.PutUint16(opt[1:3], typeOPT)
		binary.BigEndian.PutUint16(opt[3:5], uint16(maxSize))
		binary.BigEndian.PutUint32(opt[5:9], optTTL&ednsDOBit)
		out = append(out, opt[:]...)
	}
	return out
}

// findOPT returns the UDP payload size and TTL field (extended flags) of the
// EDNS OPT record in req, if it has one.
func findOPT(req []byte) (size int, ttl uint32, ok bool) {
	hdr, err := ParseHeader(req)
	if err != nil {
		return 0, 0, false
	}
	offset := headerSize
	for range int(hdr.QDCount) {
		next, err := skipName(req, offset)
		if err != nil || next+4 > len(req) {
			return 0, 0, false
		}
		offset = next + 4
	}

	for range int(hdr.ANCount) + int(hdr.NSCount) + int(hdr.ARCount) {
		next, err := skipName(req, offset)
		if err != nil || next+10 > len(req) {
			return 0, 0, false
		}
		if binary.BigEndian.Uint16(req[next:next+2]) == typeOPT {
			return int(binary.BigEndian.Uint16(req[next+2 : next+4])),
				binary.BigEndian.Uint32(req[next+4 : next+8]), true
		}
		offset = next + 10 + int(binary.BigEndian.Uint16(req[next+8:next+10]))
	}
	return 0, 0, false
}
