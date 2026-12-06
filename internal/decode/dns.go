package decode

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// DNSMsg is a parsed DNS message (questions and answers only).
type DNSMsg struct {
	ID        uint16
	Flags     uint16
	Response  bool
	Opcode    uint8
	RCode     uint8
	Questions []DNSQuestion
	Answers   []DNSRR
	NSCount   uint16
	ARCount   uint16
}

// DNSQuestion is one entry of the question section.
type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// DNSRR is a parsed resource record.
type DNSRR struct {
	Name string
	Type uint16
	TTL  uint32
	Data string
	Addr netip.Addr // set for A/AAAA
}

var errDNS = errors.New("malformed DNS message")

// DNSTypeName names a DNS RR type.
func DNSTypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 13:
		return "HINFO"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 35:
		return "NAPTR"
	case 41:
		return "OPT"
	case 43:
		return "DS"
	case 46:
		return "RRSIG"
	case 47:
		return "NSEC"
	case 48:
		return "DNSKEY"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	case 257:
		return "CAA"
	}
	return fmt.Sprintf("TYPE%d", t)
}

// DNSRCodeName names a DNS response code.
func DNSRCodeName(r uint8) string {
	switch r {
	case 0:
		return "No error"
	case 1:
		return "Format error"
	case 2:
		return "Server failure"
	case 3:
		return "No such name"
	case 4:
		return "Not implemented"
	case 5:
		return "Refused"
	}
	return fmt.Sprintf("RCODE %d", r)
}

// ParseDNS parses a DNS message from b (without the TCP length prefix).
func ParseDNS(b []byte) (*DNSMsg, error) {
	if len(b) < 12 {
		return nil, errDNS
	}
	m := &DNSMsg{ID: be16(b), Flags: be16(b[2:])}
	m.Response = m.Flags&0x8000 != 0
	m.Opcode = uint8(m.Flags>>11) & 0x0f
	m.RCode = uint8(m.Flags & 0x0f)
	qd, an := int(be16(b[4:])), int(be16(b[6:]))
	m.NSCount, m.ARCount = be16(b[8:]), be16(b[10:])
	if qd > 16 || an > 256 || m.Opcode > 6 {
		return nil, errDNS
	}
	off := 12
	for i := 0; i < qd; i++ {
		name, n, err := readName(b, off)
		if err != nil || n+4 > len(b) {
			return nil, errDNS
		}
		m.Questions = append(m.Questions, DNSQuestion{Name: name, Type: be16(b[n:]), Class: be16(b[n+2:])})
		off = n + 4
	}
	for i := 0; i < an && i < 48; i++ {
		name, n, err := readName(b, off)
		if err != nil || n+10 > len(b) {
			break
		}
		rr := DNSRR{Name: name, Type: be16(b[n:]), TTL: be32(b[n+4:])}
		rdlen := int(be16(b[n+8:]))
		rd := n + 10
		if rd+rdlen > len(b) {
			break
		}
		data := b[rd : rd+rdlen]
		switch rr.Type {
		case 1:
			if rdlen == 4 {
				rr.Addr = netip.AddrFrom4([4]byte(data))
				rr.Data = rr.Addr.String()
			}
		case 28:
			if rdlen == 16 {
				rr.Addr = netip.AddrFrom16([16]byte(data))
				rr.Data = rr.Addr.String()
			}
		case 2, 5, 12:
			rr.Data, _, _ = readName(b, rd)
		case 15:
			if rdlen > 2 {
				t, _, _ := readName(b, rd+2)
				rr.Data = fmt.Sprintf("%d %s", be16(data), t)
			}
		case 16:
			var parts []string
			for j := 0; j < len(data); {
				l := int(data[j])
				if j+1+l > len(data) {
					break
				}
				parts = append(parts, string(data[j+1:j+1+l]))
				j += 1 + l
			}
			rr.Data = strings.Join(parts, "")
		case 33:
			if rdlen > 6 {
				t, _, _ := readName(b, rd+6)
				rr.Data = fmt.Sprintf("%d %d %d %s", be16(data), be16(data[2:]), be16(data[4:]), t)
			}
		default:
			rr.Data = fmt.Sprintf("%d bytes", rdlen)
		}
		m.Answers = append(m.Answers, rr)
		off = rd + rdlen
	}
	return m, nil
}

// readName decodes a possibly compressed domain name at off and returns the
// name and the offset just past it in the original message.
func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	jumps := 0
	for {
		if off >= len(b) {
			return "", 0, errDNS
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			name := sb.String()
			if name == "" {
				name = "<Root>"
			}
			return name, end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) {
				return "", 0, errDNS
			}
			if end < 0 {
				end = off + 2
			}
			jumps++
			if jumps > 64 {
				return "", 0, errDNS
			}
			off = int(be16(b[off:]) & 0x3fff)
		case l&0xc0 != 0:
			return "", 0, errDNS
		default:
			if off+1+l > len(b) || sb.Len() > 255 {
				return "", 0, errDNS
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			for _, c := range b[off+1 : off+1+l] {
				if c > 32 && c < 127 {
					sb.WriteByte(c)
				} else {
					fmt.Fprintf(&sb, "\\%03d", c)
				}
			}
			off += 1 + l
		}
	}
}

// DNSInfo renders a one-line summary of a DNS message.
func DNSInfo(m *DNSMsg) string {
	var sb strings.Builder
	kind := "Standard query"
	switch m.Opcode {
	case 4:
		kind = "Notify"
	case 5:
		kind = "Dynamic update"
	}
	if m.Response {
		fmt.Fprintf(&sb, "%s response 0x%04x", kind, m.ID)
		if m.RCode != 0 {
			sb.WriteString(" " + DNSRCodeName(m.RCode))
		}
	} else {
		fmt.Fprintf(&sb, "%s 0x%04x", kind, m.ID)
	}
	for _, q := range m.Questions {
		fmt.Fprintf(&sb, " %s %s", DNSTypeName(q.Type), q.Name)
	}
	for i, a := range m.Answers {
		if i == 4 {
			fmt.Fprintf(&sb, " … (+%d)", len(m.Answers)-4)
			break
		}
		d := a.Data
		if len(d) > 60 {
			d = d[:60] + "…"
		}
		fmt.Fprintf(&sb, " %s %s", DNSTypeName(a.Type), d)
	}
	return sb.String()
}
