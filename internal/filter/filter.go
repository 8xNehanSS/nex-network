// Package filter implements the packet display-filter language.
//
// Examples:
//
//	tcp and port 443
//	dns or (udp and not port 53)
//	host 192.168.1.10 && !arp
//	ip.addr == 10.0.0.0/8 and frame.len > 1000
//	src 192.168.1.23 dport 22 syn
//	github.com                     (free text: info, addresses, host names)
//	"Client Hello"
package filter

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	"nexnetwork/internal/decode"
)

// Subject is what a filter is evaluated against.
type Subject struct {
	P    *decode.Packet
	Host string // host name associated with the packet's flow
}

type node func(s *Subject) bool

// Filter is a compiled display filter. A nil Filter matches everything.
type Filter struct {
	fn  node
	Src string
}

// Match evaluates the filter.
func (f *Filter) Match(p *decode.Packet, host string) bool {
	if f == nil || f.fn == nil {
		return true
	}
	return f.fn(&Subject{P: p, Host: host})
}

// Compile parses a filter expression. An empty expression yields a nil Filter.
func Compile(expr string) (*Filter, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	toks, err := tokenize(expr)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	fn, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.i < len(p.toks) {
		return nil, fmt.Errorf("unexpected %q", p.toks[p.i].s)
	}
	return &Filter{fn: fn, Src: expr}, nil
}

type tokKind int

const (
	tWord tokKind = iota
	tString
	tOp
	tLParen
	tRParen
)

type token struct {
	kind tokKind
	s    string
}

func tokenize(s string) ([]token, error) {
	var out []token
	r := []rune(s)
	for i := 0; i < len(r); {
		c := r[i]
		switch {
		case unicode.IsSpace(c):
			i++
		case c == '(':
			out = append(out, token{tLParen, "("})
			i++
		case c == ')':
			out = append(out, token{tRParen, ")"})
			i++
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(r) && r[j] != c {
				j++
			}
			if j >= len(r) {
				return nil, fmt.Errorf("unterminated string")
			}
			out = append(out, token{tString, string(r[i+1 : j])})
			i = j + 1
		case strings.ContainsRune("=!<>&|", c):
			j := i + 1
			if j < len(r) && strings.ContainsRune("=&|", r[j]) {
				j++
			}
			op := string(r[i:j])
			switch op {
			case "=", "==", "!=", "<", ">", "<=", ">=", "!", "&&", "||":
			default:
				return nil, fmt.Errorf("unknown operator %q", op)
			}
			if op == "=" {
				op = "=="
			}
			out = append(out, token{tOp, op})
			i = j
		default:
			j := i
			for j < len(r) && !unicode.IsSpace(r[j]) && !strings.ContainsRune("()\"'=!<>&|", r[j]) {
				j++
			}
			out = append(out, token{tWord, string(r[i:j])})
			i = j
		}
	}
	return out, nil
}

type parser struct {
	toks []token
	i    int
}

func (p *parser) peek() (token, bool) {
	if p.i >= len(p.toks) {
		return token{}, false
	}
	return p.toks[p.i], true
}

func (p *parser) next() (token, bool) {
	t, ok := p.peek()
	if ok {
		p.i++
	}
	return t, ok
}

func isWord(t token, ws ...string) bool {
	if t.kind != tWord && t.kind != tOp {
		return false
	}
	for _, w := range ws {
		if strings.EqualFold(t.s, w) {
			return true
		}
	}
	return false
}

func (p *parser) parseOr() (node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || !isWord(t, "or", "||") {
			return left, nil
		}
		p.i++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(s *Subject) bool { return l(s) || r(s) }
	}
}

func (p *parser) parseAnd() (node, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind == tRParen || isWord(t, "or", "||") {
			return left, nil
		}
		if isWord(t, "and", "&&") {
			p.i++
		}
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(s *Subject) bool { return l(s) && r(s) }
	}
}

func (p *parser) parseNot() (node, error) {
	t, ok := p.peek()
	if ok && isWord(t, "not", "!") {
		p.i++
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return func(s *Subject) bool { return !inner(s) }, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (node, error) {
	t, ok := p.next()
	if !ok {
		return nil, fmt.Errorf("expression ends unexpectedly")
	}
	switch t.kind {
	case tLParen:
		e, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if c, ok := p.next(); !ok || c.kind != tRParen {
			return nil, fmt.Errorf("missing ')'")
		}
		return e, nil
	case tString:
		return textMatch(t.s), nil
	case tWord:
		return p.parseTerm(t.s)
	}
	return nil, fmt.Errorf("unexpected %q", t.s)
}

// value consumes the next token if it looks like an operand (not a keyword/operator).
func (p *parser) value() (string, bool) {
	t, ok := p.peek()
	if !ok || (t.kind != tWord && t.kind != tString) || isWord(t, "and", "or", "not") {
		return "", false
	}
	p.i++
	return t.s, true
}

// comparison reads an optional operator followed by an operand.
func (p *parser) comparison(field string) (string, string, error) {
	op := "=="
	if t, ok := p.peek(); ok && t.kind == tOp && t.s != "!" && t.s != "&&" && t.s != "||" {
		op = t.s
		p.i++
	}
	v, ok := p.value()
	if !ok {
		return "", "", fmt.Errorf("%s needs a value", field)
	}
	return op, v, nil
}

func (p *parser) parseTerm(w string) (node, error) {
	lw := strings.ToLower(w)
	switch lw {
	case "host", "addr", "ip.addr", "ipv6.addr", "ip", "ipv6":
		if lw == "ip" || lw == "ipv6" {
			if t, ok := p.peek(); !ok || t.kind != tOp && !looksAddr(t.s) {
				return protoMatch(lw), nil
			}
		}
		op, v, err := p.comparison(lw)
		if err != nil {
			return nil, err
		}
		return negate(op, addrMatch(v, true, true))
	case "src", "dst", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst":
		isSrc := strings.HasSuffix(lw, "src")
		if t, ok := p.peek(); ok && isWord(t, "port") {
			p.i++
			op, v, err := p.comparison("port")
			if err != nil {
				return nil, err
			}
			return portMatch(op, v, isSrc, !isSrc)
		}
		if t, ok := p.peek(); ok && isWord(t, "host") {
			p.i++
		}
		op, v, err := p.comparison(lw)
		if err != nil {
			return nil, err
		}
		return negate(op, addrMatch(v, isSrc, !isSrc))
	case "port", "tcp.port", "udp.port":
		op, v, err := p.comparison(lw)
		if err != nil {
			return nil, err
		}
		m, err := portMatch(op, v, true, true)
		return withTransport(lw, m), err
	case "sport", "tcp.srcport", "udp.srcport":
		op, v, err := p.comparison(lw)
		if err != nil {
			return nil, err
		}
		m, err := portMatch(op, v, true, false)
		return withTransport(lw, m), err
	case "dport", "tcp.dstport", "udp.dstport":
		op, v, err := p.comparison(lw)
		if err != nil {
			return nil, err
		}
		m, err := portMatch(op, v, false, true)
		return withTransport(lw, m), err
	case "len", "length", "frame.len":
		return p.numField(lw, func(pk *decode.Packet) int { return pk.WireLen })
	case "ttl", "ip.ttl":
		return p.numField(lw, func(pk *decode.Packet) int { return int(pk.TTL) })
	case "ip.proto":
		return p.numField(lw, func(pk *decode.Packet) int { return int(pk.IPProto) })
	case "vlan":
		return p.numField(lw, func(pk *decode.Packet) int { return int(pk.VLAN) })
	case "syn", "fin", "rst", "psh", "ack", "urg":
		bit := map[string]uint8{"syn": decode.SYN, "fin": decode.FIN, "rst": decode.RST, "psh": decode.PSH, "ack": decode.ACK, "urg": decode.URG}[lw]
		return func(s *Subject) bool { return s.P.IsTCP() && s.P.TCPFlags&bit != 0 }, nil
	case "domain", "name", "dns.qry.name", "tls.sni", "http.host":
		op, v, err := p.comparison(lw)
		if err != nil {
			return nil, err
		}
		return negate(op, fieldNameMatch(lw, strings.ToLower(v)))
	case "malformed":
		return func(s *Subject) bool { return s.P.Malformed }, nil
	case "cred", "credentials":
		return func(s *Subject) bool { return s.P.Cred != nil }, nil
	case "contains":
		v, ok := p.value()
		if !ok {
			return nil, fmt.Errorf("contains needs a value")
		}
		return textMatch(v), nil
	}
	if isProto(lw) {
		return protoMatch(lw), nil
	}
	return textMatch(w), nil
}

func withTransport(field string, m node) node {
	if m == nil {
		return nil
	}
	switch {
	case strings.HasPrefix(field, "tcp."):
		return func(s *Subject) bool { return s.P.IsTCP() && m(s) }
	case strings.HasPrefix(field, "udp."):
		return func(s *Subject) bool { return s.P.IsUDP() && m(s) }
	}
	return m
}

func (p *parser) numField(name string, get func(*decode.Packet) int) (node, error) {
	op, v, err := p.comparison(name)
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %q is not a number", name, v)
	}
	cmp, err := compare(op)
	if err != nil {
		return nil, err
	}
	return func(s *Subject) bool { return cmp(get(s.P), n) }, nil
}

func compare(op string) (func(a, b int) bool, error) {
	switch op {
	case "==":
		return func(a, b int) bool { return a == b }, nil
	case "!=":
		return func(a, b int) bool { return a != b }, nil
	case ">":
		return func(a, b int) bool { return a > b }, nil
	case "<":
		return func(a, b int) bool { return a < b }, nil
	case ">=":
		return func(a, b int) bool { return a >= b }, nil
	case "<=":
		return func(a, b int) bool { return a <= b }, nil
	}
	return nil, fmt.Errorf("operator %s not supported here", op)
}

func negate(op string, n node) (node, error) {
	switch op {
	case "==":
		return n, nil
	case "!=":
		return func(s *Subject) bool { return !n(s) }, nil
	}
	return nil, fmt.Errorf("operator %s not supported for addresses or names", op)
}

func looksAddr(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(s)
	return err == nil
}

func addrMatch(v string, src, dst bool) node {
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.Unmap()
		return func(s *Subject) bool {
			return src && s.P.Src.Unmap() == a || dst && s.P.Dst.Unmap() == a || arpMatch(s.P, func(x netip.Addr) bool { return x == a }, src, dst)
		}
	}
	if pf, err := netip.ParsePrefix(v); err == nil {
		pf = pf.Masked()
		return func(s *Subject) bool {
			return src && s.P.Src.IsValid() && pf.Contains(s.P.Src.Unmap()) || dst && s.P.Dst.IsValid() && pf.Contains(s.P.Dst.Unmap()) ||
				arpMatch(s.P, pf.Contains, src, dst)
		}
	}
	return nameMatch(strings.ToLower(v))
}

func arpMatch(p *decode.Packet, f func(netip.Addr) bool, src, dst bool) bool {
	if p.ARP == nil {
		return false
	}
	return src && f(p.ARP.SenderIP) || dst && f(p.ARP.TargetIP)
}

func nameMatch(v string) node {
	return func(s *Subject) bool {
		if strings.Contains(strings.ToLower(s.Host), v) {
			return true
		}
		if s.P.DNS != nil {
			for _, q := range s.P.DNS.Questions {
				if strings.Contains(strings.ToLower(q.Name), v) {
					return true
				}
			}
		}
		if s.P.TLS != nil && strings.Contains(strings.ToLower(s.P.TLS.SNI), v) {
			return true
		}
		return s.P.HTTP != nil && strings.Contains(strings.ToLower(s.P.HTTP.Host), v)
	}
}

// fieldNameMatch restricts protocol-specific name fields to their protocol;
// "domain"/"name" match any name associated with the packet or its flow.
func fieldNameMatch(field, v string) node {
	switch field {
	case "tls.sni":
		return func(s *Subject) bool { return s.P.TLS != nil && strings.Contains(strings.ToLower(s.P.TLS.SNI), v) }
	case "http.host":
		return func(s *Subject) bool { return s.P.HTTP != nil && strings.Contains(strings.ToLower(s.P.HTTP.Host), v) }
	case "dns.qry.name":
		return func(s *Subject) bool {
			if s.P.DNS == nil {
				return false
			}
			for _, q := range s.P.DNS.Questions {
				if strings.Contains(strings.ToLower(q.Name), v) {
					return true
				}
			}
			return false
		}
	}
	return nameMatch(v)
}

func portMatch(op, v string, src, dst bool) (node, error) {
	lo, hi := 0, 0
	if a, b, ok := strings.Cut(v, "-"); ok {
		x, e1 := strconv.Atoi(a)
		y, e2 := strconv.Atoi(b)
		if e1 != nil || e2 != nil || x > y {
			return nil, fmt.Errorf("bad port range %q", v)
		}
		lo, hi = x, y
	} else {
		x, err := strconv.Atoi(v)
		if err != nil || x < 0 || x > 65535 {
			if s := serviceByName(v); s >= 0 {
				x = s
			} else {
				return nil, fmt.Errorf("bad port %q", v)
			}
		}
		lo, hi = x, x
	}
	cmp, err := compare(op)
	if err != nil {
		return nil, err
	}
	in := func(port uint16) bool {
		if op == "==" || op == "!=" {
			r := int(port) >= lo && int(port) <= hi
			if op == "!=" {
				return !r
			}
			return r
		}
		return cmp(int(port), lo)
	}
	return func(s *Subject) bool {
		if !s.P.IsTCP() && !s.P.IsUDP() {
			return false
		}
		if op == "!=" {
			return (!src || in(s.P.SrcPort)) && (!dst || in(s.P.DstPort))
		}
		return src && in(s.P.SrcPort) || dst && in(s.P.DstPort)
	}, nil
}

var portAliases = map[string]int{"https": 443, "http": 80, "domain": 53, "ssh": 22, "smb": 445, "rdp": 3389, "ntp": 123}

// serviceByName resolves a service name to its lowest well-known port.
func serviceByName(name string) int {
	name = strings.ToLower(name)
	if p, ok := portAliases[name]; ok {
		return p
	}
	best := -1
	for _, m := range []map[uint16]string{decode.TCPServices, decode.UDPServices} {
		for port, n := range m {
			if strings.ToLower(n) == name && (best < 0 || int(port) < best) {
				best = int(port)
			}
		}
	}
	return best
}

var aliases = map[string]string{"ssl": "tls", "https": "tls", "ipv4": "ip", "ip6": "ipv6", "icmp6": "icmpv6", "bootp": "dhcp", "smb2": "smb", "nbns": "nbns"}

var transports = map[string]bool{"tcp": true, "udp": true, "icmp": true, "icmpv6": true, "arp": true, "igmp": true, "gre": true, "esp": true, "ah": true, "sctp": true, "ospf": true, "stp": true, "lldp": true, "llc": true, "eapol": true, "vrrp": true, "pim": true}

func isProto(w string) bool {
	if a, ok := aliases[w]; ok {
		w = a
	}
	if transports[w] || w == "ip" || w == "ipv6" {
		return true
	}
	for _, m := range []map[uint16]string{decode.TCPServices, decode.UDPServices} {
		for _, n := range m {
			if strings.ToLower(n) == w {
				return true
			}
		}
	}
	switch w {
	case "dns", "http", "tls", "ssh", "quic", "smb", "rdp", "bittorrent", "mdns", "llmnr", "stun", "wireguard", "dhcp", "dhcpv6", "syslog":
		return true
	}
	return false
}

func protoMatch(w string) node {
	if a, ok := aliases[w]; ok {
		w = a
	}
	switch w {
	case "ip":
		return func(s *Subject) bool { return s.P.IPVersion == 4 }
	case "ipv6":
		return func(s *Subject) bool { return s.P.IPVersion == 6 }
	case "dns":
		return func(s *Subject) bool { return s.P.DNS != nil || strings.EqualFold(s.P.App, "dns") }
	case "smb":
		return func(s *Subject) bool { return strings.HasPrefix(strings.ToLower(s.P.App), "smb") }
	case "icmp":
		return func(s *Subject) bool { return s.P.Transport == "ICMP" }
	}
	return func(s *Subject) bool {
		return strings.EqualFold(s.P.App, w) || strings.EqualFold(s.P.Transport, w)
	}
}

func textMatch(v string) node {
	lv := strings.ToLower(v)
	return func(s *Subject) bool {
		p := s.P
		return strings.Contains(strings.ToLower(p.Info), lv) ||
			strings.Contains(strings.ToLower(p.Proto()), lv) ||
			strings.Contains(p.SrcString(), lv) || strings.Contains(p.DstString(), lv) ||
			strings.Contains(strings.ToLower(s.Host), lv)
	}
}
