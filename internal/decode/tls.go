package decode

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// TLSInfo summarises the TLS records found at the start of a TCP payload.
type TLSInfo struct {
	Records      []string // description of each record, e.g. "Client Hello"
	RecordVer    uint16
	ClientHello  bool
	ServerHello  bool
	SNI          string
	ALPN         []string
	Version      uint16 // negotiated (ServerHello) or highest offered (ClientHello)
	CipherSuite  uint16 // selected by server
	JA3          string // MD5 fingerprint of the ClientHello
	JA3String    string
	AlertLevel   uint8
	AlertDesc    uint8
	HasAlert     bool
	Incomplete   bool // a handshake record continues in a later segment
	NeedBytes    int  // total bytes needed to complete the first record
	Ciphers      int  // number of offered cipher suites
	ExtensionIDs []uint16
}

// TLSVersionName names a TLS protocol version.
func TLSVersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04x", v)
}

func isGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// LooksLikeTLS reports whether b starts with a plausible TLS record header.
func LooksLikeTLS(b []byte) bool {
	return len(b) >= 5 && b[0] >= 20 && b[0] <= 23 && b[1] == 3 && b[2] <= 4
}

// ParseTLS parses consecutive TLS records in b.
func ParseTLS(b []byte) *TLSInfo {
	if !LooksLikeTLS(b) {
		return nil
	}
	t := &TLSInfo{RecordVer: be16(b[1:])}
	off := 0
	for off+5 <= len(b) && len(t.Records) < 8 {
		ct := b[off]
		if ct < 20 || ct > 23 || b[off+1] != 3 {
			break
		}
		rlen := int(be16(b[off+3:]))
		body := b[off+5:]
		if rlen < len(body) {
			body = body[:rlen]
		}
		if off == 0 && rlen > len(body) {
			t.Incomplete = true
			t.NeedBytes = 5 + rlen
		}
		switch ct {
		case 20:
			t.Records = append(t.Records, "Change Cipher Spec")
		case 21:
			t.HasAlert = true
			if len(body) >= 2 {
				t.AlertLevel, t.AlertDesc = body[0], body[1]
			}
			if t.AlertLevel == 2 {
				t.Records = append(t.Records, fmt.Sprintf("Alert (Fatal, %d)", t.AlertDesc))
			} else {
				t.Records = append(t.Records, "Alert")
			}
		case 23:
			t.Records = append(t.Records, "Application Data")
		case 22:
			t.parseHandshakes(body)
		}
		off += 5 + rlen
	}
	return t
}

func handshakeName(h uint8) string {
	switch h {
	case 0:
		return "Hello Request"
	case 1:
		return "Client Hello"
	case 2:
		return "Server Hello"
	case 4:
		return "New Session Ticket"
	case 8:
		return "Encrypted Extensions"
	case 11:
		return "Certificate"
	case 12:
		return "Server Key Exchange"
	case 13:
		return "Certificate Request"
	case 14:
		return "Server Hello Done"
	case 15:
		return "Certificate Verify"
	case 16:
		return "Client Key Exchange"
	case 20:
		return "Finished"
	}
	return "Encrypted Handshake Message"
}

func (t *TLSInfo) parseHandshakes(b []byte) {
	for len(b) >= 4 {
		ht := b[0]
		hlen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		body := b[4:]
		if hlen < len(body) {
			body = body[:hlen]
		}
		name := handshakeName(ht)
		// Encrypted handshake records (TLS 1.3 after ServerHello, or Finished) look random.
		if hlen > 1<<20 {
			t.Records = append(t.Records, "Encrypted Handshake Message")
			return
		}
		t.Records = append(t.Records, name)
		switch ht {
		case 1:
			t.ClientHello = true
			t.parseClientHello(body)
		case 2:
			t.ServerHello = true
			t.parseServerHello(body)
		}
		if 4+hlen > len(b) {
			return
		}
		b = b[4+hlen:]
	}
}

func (t *TLSInfo) parseClientHello(b []byte) {
	if len(b) < 35 {
		return
	}
	ver := be16(b)
	t.Version = ver
	off := 34
	sid := int(b[off])
	off += 1 + sid
	if off+2 > len(b) {
		return
	}
	csLen := int(be16(b[off:]))
	off += 2
	if off+csLen > len(b) {
		return
	}
	var ciphers []string
	for i := 0; i+1 < csLen; i += 2 {
		c := be16(b[off+i:])
		if !isGrease(c) {
			ciphers = append(ciphers, strconv.Itoa(int(c)))
		}
	}
	t.Ciphers = len(ciphers)
	off += csLen
	if off >= len(b) {
		return
	}
	off += 1 + int(b[off])
	var exts, groups, points []string
	if off+2 <= len(b) {
		extEnd := off + 2 + int(be16(b[off:]))
		off += 2
		if extEnd > len(b) {
			extEnd = len(b)
		}
		for off+4 <= extEnd {
			et, el := be16(b[off:]), int(be16(b[off+2:]))
			d := b[off+4:]
			if el < len(d) {
				d = d[:el]
			}
			if !isGrease(et) {
				exts = append(exts, strconv.Itoa(int(et)))
				t.ExtensionIDs = append(t.ExtensionIDs, et)
			}
			switch et {
			case 0: // server_name
				if len(d) >= 5 && d[2] == 0 {
					n := int(be16(d[3:]))
					if 5+n <= len(d) {
						t.SNI = string(d[5 : 5+n])
					}
				}
			case 16: // ALPN
				for i := 2; i < len(d); {
					l := int(d[i])
					if i+1+l > len(d) {
						break
					}
					t.ALPN = append(t.ALPN, string(d[i+1:i+1+l]))
					i += 1 + l
				}
			case 43: // supported_versions
				if len(d) >= 1 {
					for i := 1; i+1 < len(d); i += 2 {
						v := be16(d[i:])
						if !isGrease(v) && v > t.Version && v <= 0x0304 {
							t.Version = v
						}
					}
				}
			case 10: // supported_groups
				for i := 2; i+1 < len(d); i += 2 {
					if g := be16(d[i:]); !isGrease(g) {
						groups = append(groups, strconv.Itoa(int(g)))
					}
				}
			case 11: // ec_point_formats
				for i := 1; i < len(d); i++ {
					points = append(points, strconv.Itoa(int(d[i])))
				}
			}
			off += 4 + el
		}
	}
	t.JA3String = fmt.Sprintf("%d,%s,%s,%s,%s", ver, strings.Join(ciphers, "-"), strings.Join(exts, "-"), strings.Join(groups, "-"), strings.Join(points, "-"))
	sum := md5.Sum([]byte(t.JA3String))
	t.JA3 = hex.EncodeToString(sum[:])
}

func (t *TLSInfo) parseServerHello(b []byte) {
	if len(b) < 38 {
		return
	}
	t.Version = be16(b)
	off := 34
	off += 1 + int(b[off])
	if off+3 > len(b) {
		return
	}
	t.CipherSuite = be16(b[off:])
	off += 3
	if off+2 > len(b) {
		return
	}
	extEnd := off + 2 + int(be16(b[off:]))
	off += 2
	if extEnd > len(b) {
		extEnd = len(b)
	}
	for off+4 <= extEnd {
		et, el := be16(b[off:]), int(be16(b[off+2:]))
		if et == 43 && el == 2 && off+6 <= len(b) {
			t.Version = be16(b[off+4:])
		}
		if et == 16 && el > 3 && off+4+el <= len(b) {
			d := b[off+4 : off+4+el]
			l := int(d[2])
			if 3+l <= len(d) {
				t.ALPN = []string{string(d[3 : 3+l])}
			}
		}
		off += 4 + el
	}
}

// Summary renders the info column for a TLS packet.
func (t *TLSInfo) Summary() string {
	if len(t.Records) == 0 {
		return "TLS record fragment"
	}
	s := strings.Join(dedupe(t.Records), ", ")
	if t.SNI != "" {
		s += " (SNI=" + t.SNI + ")"
	}
	if t.ServerHello && t.Version != 0 {
		s += " [" + TLSVersionName(t.Version) + "]"
	}
	return s
}

func dedupe(in []string) []string {
	out := in[:0:0]
	for i, s := range in {
		if i > 0 && in[i-1] == s {
			continue
		}
		out = append(out, s)
	}
	return out
}
