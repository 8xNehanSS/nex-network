// Package craft builds well-formed frames (Ethernet/IPv4/TCP/UDP/ICMP/ARP and
// common application payloads). It powers the traffic simulator and tests.
package craft

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// Host is an endpoint on the simulated network.
type Host struct {
	MAC [6]byte
	IP  netip.Addr
}

// Broadcast MAC.
var Broadcast = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// TCP flags.
const (
	FIN uint8 = 0x01
	SYN uint8 = 0x02
	RST uint8 = 0x04
	PSH uint8 = 0x08
	ACK uint8 = 0x10
	URG uint8 = 0x20
)

func put16(b []byte, v uint16) { binary.BigEndian.PutUint16(b, v) }
func put32(b []byte, v uint32) { binary.BigEndian.PutUint32(b, v) }

func checksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, b := range parts {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// Ethernet wraps payload in an Ethernet II header.
func Ethernet(src, dst [6]byte, etherType uint16, payload []byte) []byte {
	b := make([]byte, 14+len(payload))
	copy(b[0:6], dst[:])
	copy(b[6:12], src[:])
	put16(b[12:], etherType)
	copy(b[14:], payload)
	return b
}

// IPv4 builds an IPv4 packet with a valid header checksum.
func IPv4(src, dst netip.Addr, proto, ttl uint8, id uint16, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	b[0] = 0x45
	put16(b[2:], uint16(len(b)))
	put16(b[4:], id)
	put16(b[6:], 0x4000) // don't fragment
	b[8] = ttl
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	put16(b[10:], checksum(b[:20]))
	copy(b[20:], payload)
	return b
}

func pseudo(src, dst netip.Addr, proto uint8, l int) []byte {
	p := make([]byte, 12)
	s, d := src.As4(), dst.As4()
	copy(p[0:4], s[:])
	copy(p[4:8], d[:])
	p[9] = proto
	put16(p[10:], uint16(l))
	return p
}

// TCP builds a TCP segment (no options unless SYN, where MSS/WS/SACK are added).
func TCP(src, dst netip.Addr, sport, dport uint16, seq, ack uint32, flags uint8, win uint16, payload []byte) []byte {
	var opts []byte
	if flags&SYN != 0 {
		opts = []byte{2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2}
	}
	hl := 20 + len(opts)
	b := make([]byte, hl+len(payload))
	put16(b[0:], sport)
	put16(b[2:], dport)
	put32(b[4:], seq)
	put32(b[8:], ack)
	b[12] = byte(hl/4) << 4
	b[13] = flags
	put16(b[14:], win)
	copy(b[20:], opts)
	copy(b[hl:], payload)
	put16(b[16:], checksum(pseudo(src, dst, 6, len(b)), b))
	return b
}

// UDP builds a UDP datagram.
func UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	put16(b[0:], sport)
	put16(b[2:], dport)
	put16(b[4:], uint16(len(b)))
	copy(b[8:], payload)
	c := checksum(pseudo(src, dst, 17, len(b)), b)
	if c == 0 {
		c = 0xffff
	}
	put16(b[6:], c)
	return b
}

// ICMP builds an ICMPv4 message with id/seq fields (echo layout).
func ICMP(typ, code uint8, id, seq uint16, data []byte) []byte {
	b := make([]byte, 8+len(data))
	b[0], b[1] = typ, code
	put16(b[4:], id)
	put16(b[6:], seq)
	copy(b[8:], data)
	put16(b[2:], checksum(b))
	return b
}

// ARP builds an Ethernet/IPv4 ARP payload.
func ARP(op uint16, sha [6]byte, spa netip.Addr, tha [6]byte, tpa netip.Addr) []byte {
	b := make([]byte, 28)
	put16(b[0:], 1)
	put16(b[2:], 0x0800)
	b[4], b[5] = 6, 4
	put16(b[6:], op)
	copy(b[8:14], sha[:])
	s := spa.As4()
	copy(b[14:18], s[:])
	copy(b[18:24], tha[:])
	t := tpa.As4()
	copy(b[24:28], t[:])
	return b
}

// TCPFrame builds Ethernet+IPv4+TCP.
func TCPFrame(src, dst Host, sport, dport uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	seg := TCP(src.IP, dst.IP, sport, dport, seq, ack, flags, 64240, payload)
	return Ethernet(src.MAC, dst.MAC, 0x0800, IPv4(src.IP, dst.IP, 6, 64, uint16(seq), seg))
}

// UDPFrame builds Ethernet+IPv4+UDP.
func UDPFrame(src, dst Host, sport, dport uint16, payload []byte) []byte {
	return Ethernet(src.MAC, dst.MAC, 0x0800, IPv4(src.IP, dst.IP, 17, 64, sport^dport, UDP(src.IP, dst.IP, sport, dport, payload)))
}

// ICMPFrame builds Ethernet+IPv4+ICMP.
func ICMPFrame(src, dst Host, typ uint8, id, seq uint16, data []byte) []byte {
	return Ethernet(src.MAC, dst.MAC, 0x0800, IPv4(src.IP, dst.IP, 1, 64, seq, ICMP(typ, 0, id, seq, data)))
}

// ARPFrame builds an ARP request (op 1, broadcast) or reply (op 2, unicast to target).
func ARPFrame(op uint16, sender Host, target Host) []byte {
	dst := Broadcast
	tha := [6]byte{}
	if op == 2 {
		dst = target.MAC
		tha = target.MAC
	}
	return Ethernet(sender.MAC, dst, 0x0806, ARP(op, sender.MAC, sender.IP, tha, target.IP))
}

// TCPConv tracks sequence numbers for a scripted TCP conversation.
type TCPConv struct {
	C, S         Host
	CPort, SPort uint16
	cseq, sseq   uint32
}

// NewTCPConv starts a conversation with the given initial sequence numbers.
func NewTCPConv(c, s Host, cport, sport uint16, isnC, isnS uint32) *TCPConv {
	return &TCPConv{C: c, S: s, CPort: cport, SPort: sport, cseq: isnC, sseq: isnS}
}

// SYN returns the client's SYN.
func (t *TCPConv) SYN() []byte {
	f := TCPFrame(t.C, t.S, t.CPort, t.SPort, t.cseq, 0, SYN, nil)
	return f
}

// SYNACK returns the server's SYN-ACK.
func (t *TCPConv) SYNACK() []byte {
	return TCPFrame(t.S, t.C, t.SPort, t.CPort, t.sseq, t.cseq+1, SYN|ACK, nil)
}

// Handshake returns the three-way handshake.
func (t *TCPConv) Handshake() [][]byte {
	out := [][]byte{t.SYN(), t.SYNACK()}
	t.cseq++
	t.sseq++
	out = append(out, TCPFrame(t.C, t.S, t.CPort, t.SPort, t.cseq, t.sseq, ACK, nil))
	return out
}

// Client sends data from client to server.
func (t *TCPConv) Client(payload []byte) []byte {
	f := TCPFrame(t.C, t.S, t.CPort, t.SPort, t.cseq, t.sseq, PSH|ACK, payload)
	t.cseq += uint32(len(payload))
	return f
}

// Server sends data from server to client.
func (t *TCPConv) Server(payload []byte) []byte {
	f := TCPFrame(t.S, t.C, t.SPort, t.CPort, t.sseq, t.cseq, PSH|ACK, payload)
	t.sseq += uint32(len(payload))
	return f
}

// ClientAck / ServerAck send a pure ACK.
func (t *TCPConv) ClientAck() []byte {
	return TCPFrame(t.C, t.S, t.CPort, t.SPort, t.cseq, t.sseq, ACK, nil)
}

func (t *TCPConv) ServerAck() []byte {
	return TCPFrame(t.S, t.C, t.SPort, t.CPort, t.sseq, t.cseq, ACK, nil)
}

// Close returns a graceful FIN exchange initiated by the client.
func (t *TCPConv) Close() [][]byte {
	out := [][]byte{TCPFrame(t.C, t.S, t.CPort, t.SPort, t.cseq, t.sseq, FIN|ACK, nil)}
	t.cseq++
	out = append(out, TCPFrame(t.S, t.C, t.SPort, t.CPort, t.sseq, t.cseq, FIN|ACK, nil))
	t.sseq++
	out = append(out, TCPFrame(t.C, t.S, t.CPort, t.SPort, t.cseq, t.sseq, ACK, nil))
	return out
}

// ResetFromServer returns an RST/ACK from the server (closed port).
func (t *TCPConv) ResetFromServer() []byte {
	return TCPFrame(t.S, t.C, t.SPort, t.CPort, 0, t.cseq+1, RST|ACK, nil)
}

// ---- Application payloads ----

func encodeName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" {
			continue
		}
		if len(l) > 63 {
			l = l[:63]
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// RR is a DNS answer for DNSResponse.
type RR struct {
	Type uint16
	TTL  uint32
	Addr netip.Addr // A / AAAA
	Name string     // CNAME target
	Text string     // TXT
}

// DNSQuery builds a recursive DNS query.
func DNSQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 12)
	put16(b[0:], id)
	put16(b[2:], 0x0100)
	put16(b[4:], 1)
	b = append(b, encodeName(name)...)
	return append(b, byte(qtype>>8), byte(qtype), 0, 1)
}

// DNSResponse builds a response to a single-question query.
func DNSResponse(id uint16, name string, qtype uint16, rcode uint8, answers []RR) []byte {
	b := make([]byte, 12)
	put16(b[0:], id)
	put16(b[2:], 0x8180|uint16(rcode))
	put16(b[4:], 1)
	put16(b[6:], uint16(len(answers)))
	b = append(b, encodeName(name)...)
	b = append(b, byte(qtype>>8), byte(qtype), 0, 1)
	for _, a := range answers {
		b = append(b, 0xc0, 12) // pointer to question name
		var rd []byte
		switch a.Type {
		case 1:
			x := a.Addr.As4()
			rd = x[:]
		case 28:
			x := a.Addr.As16()
			rd = x[:]
		case 5:
			rd = encodeName(a.Name)
		case 16:
			rd = append([]byte{byte(len(a.Text))}, a.Text...)
		}
		h := make([]byte, 10)
		put16(h[0:], a.Type)
		put16(h[2:], 1)
		put32(h[4:], a.TTL)
		put16(h[8:], uint16(len(rd)))
		b = append(b, h...)
		b = append(b, rd...)
	}
	return b
}

func tlsRecord(ct uint8, ver uint16, body []byte) []byte {
	b := []byte{ct, byte(ver >> 8), byte(ver), byte(len(body) >> 8), byte(len(body))}
	return append(b, body...)
}

func handshake(ht uint8, body []byte) []byte {
	b := []byte{ht, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(b, body...)
}

func ext(t uint16, d []byte) []byte {
	b := []byte{byte(t >> 8), byte(t), byte(len(d) >> 8), byte(len(d))}
	return append(b, d...)
}

// ClientHello builds a TLS ClientHello record with SNI and ALPN.
func ClientHello(sni string, alpn []string, maxVersion uint16) []byte {
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	body = append(body, byte(len(ciphers)*2>>8), byte(len(ciphers)*2))
	for _, c := range ciphers {
		body = append(body, byte(c>>8), byte(c))
	}
	body = append(body, 1, 0) // compression: null
	var exts []byte
	if sni != "" {
		n := []byte{0, 0, 0, byte(len(sni) >> 8), byte(len(sni))}
		n = append(n, sni...)
		put16(n[0:], uint16(len(sni)+3))
		exts = append(exts, ext(0, n)...)
	}
	exts = append(exts, ext(10, []byte{0, 6, 0, 0x1d, 0, 0x17, 0, 0x18})...)
	exts = append(exts, ext(11, []byte{1, 0})...)
	if len(alpn) > 0 {
		var a []byte
		for _, p := range alpn {
			a = append(a, byte(len(p)))
			a = append(a, p...)
		}
		exts = append(exts, ext(16, append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))...)
	}
	if maxVersion >= 0x0304 {
		exts = append(exts, ext(43, []byte{4, 0x03, 0x04, 0x03, 0x03})...)
	}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	return tlsRecord(22, 0x0301, handshake(1, body))
}

// ServerHello builds a TLS ServerHello (+ ChangeCipherSpec for TLS 1.3).
func ServerHello(version uint16, cipher uint16) []byte {
	legacy := version
	if version >= 0x0304 {
		legacy = 0x0303
	}
	body := []byte{byte(legacy >> 8), byte(legacy)}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, byte(cipher>>8), byte(cipher), 0)
	var exts []byte
	if version >= 0x0304 {
		exts = append(exts, ext(43, []byte{0x03, 0x04})...)
	}
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	rec := tlsRecord(22, 0x0303, handshake(2, body))
	if version >= 0x0304 {
		rec = append(rec, tlsRecord(20, 0x0303, []byte{1})...)
	}
	return rec
}

// AppData builds a TLS application-data record with n bytes of filler.
func AppData(n int, seed byte) []byte {
	if n > 16384 {
		n = 16384
	}
	d := make([]byte, n)
	x := uint32(seed) | 0x9e3779b9
	for i := range d {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		d[i] = byte(x)
	}
	return tlsRecord(23, 0x0303, d)
}

// HTTPRequest builds an HTTP/1.1 request head.
func HTTPRequest(method, host, path string, headers ...string) []byte {
	s := method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: */*\r\n"
	for _, h := range headers {
		s += h + "\r\n"
	}
	return []byte(s + "\r\n")
}

// HTTPResponse builds an HTTP/1.1 response with a body of bodyLen bytes.
func HTTPResponse(code int, reason string, bodyLen int) []byte {
	s := "HTTP/1.1 " + itoa(code) + " " + reason + "\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: " + itoa(bodyLen) + "\r\n\r\n"
	b := []byte(s)
	for i := 0; i < bodyLen; i++ {
		b = append(b, "<html>lorem ipsum</html>"[i%24])
	}
	return b
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	if neg {
		d = append([]byte{'-'}, d...)
	}
	return string(d)
}

// NTP builds a 48-byte NTPv4 packet in client (3) or server (4) mode.
func NTP(mode uint8) []byte {
	b := make([]byte, 48)
	b[0] = 4<<3 | mode
	return b
}

// SSDP builds an M-SEARCH request.
func SSDP() []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n\r\n")
}

// DHCPDiscover builds a DHCP discover/request message.
func DHCPDiscover(xid uint32, mac [6]byte, hostname string, msgType uint8) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	put32(b[4:], xid)
	copy(b[28:34], mac[:])
	put32(b[236:], 0x63825363)
	b = append(b, 53, 1, msgType)
	b = append(b, 12, byte(len(hostname)))
	b = append(b, hostname...)
	return append(b, 255)
}

// QUICInitial builds a QUIC long-header Initial packet of roughly n bytes.
func QUICInitial(n int) []byte {
	if n < 32 {
		n = 32
	}
	b := make([]byte, n)
	b[0] = 0xc3
	put32(b[1:], 1)
	b[5] = 8
	return b
}

// QUICShort builds a QUIC short-header packet of n bytes.
func QUICShort(n int) []byte {
	if n < 8 {
		n = 8
	}
	b := make([]byte, n)
	b[0] = 0x43
	for i := 1; i < n; i++ {
		b[i] = byte(i * 31)
	}
	return b
}
