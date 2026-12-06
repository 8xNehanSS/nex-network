package decode

import (
	"fmt"
	"net/netip"
	"strings"
)

// Field is one line of a layer in the detail tree.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Layer is one protocol layer with the byte range it covers in the frame.
type Layer struct {
	Name    string  `json:"name"`
	Summary string  `json:"summary"`
	Fields  []Field `json:"fields"`
	Start   int     `json:"start"`
	End     int     `json:"end"`
}

type tree struct{ layers []Layer }

func (t *tree) add(name, summary string, start, end int) *Layer {
	t.layers = append(t.layers, Layer{Name: name, Summary: summary, Start: start, End: end})
	return &t.layers[len(t.layers)-1]
}

func (l *Layer) f(name string, format string, args ...any) {
	l.Fields = append(l.Fields, Field{Name: name, Value: fmt.Sprintf(format, args...)})
}

// Dissect produces a human-readable layer tree for a decoded packet.
func Dissect(p *Packet) []Layer {
	t := &tree{}
	b := p.Data
	fr := t.add("Frame", fmt.Sprintf("%d bytes on wire, %d bytes captured", p.WireLen, len(b)), 0, len(b))
	fr.f("Arrival time", "%s", p.TS.Format("2006-01-02 15:04:05.000000 MST"))
	fr.f("Frame number", "%d", p.Seq)
	fr.f("Frame length", "%d bytes", p.WireLen)
	fr.f("Capture length", "%d bytes", len(b))
	fr.f("Link type", "%s", p.LinkType)
	fr.f("Protocols", "%s", strings.Join(protoStack(p), ":"))

	if p.HasEth && len(b) >= 14 {
		end := 14
		if p.VLAN != 0 {
			end = 18
		}
		e := t.add("Ethernet II", fmt.Sprintf("Src: %s, Dst: %s", macStr(p.SrcMAC), macStr(p.DstMAC)), 0, end)
		e.f("Destination", "%s", macStr(p.DstMAC))
		e.f("Source", "%s", macStr(p.SrcMAC))
		if p.VLAN != 0 {
			e.f("802.1Q VLAN", "%d", p.VLAN)
		}
		e.f("Type", "0x%04x", p.EtherType)
	}
	if p.ARP != nil && p.L3Off >= 0 {
		a := p.ARP
		op := map[uint16]string{1: "request", 2: "reply"}[a.Op]
		l := t.add("Address Resolution Protocol", fmt.Sprintf("(%s)", op), p.L3Off, min(p.L3Off+28, len(b)))
		l.f("Opcode", "%s (%d)", op, a.Op)
		l.f("Sender MAC", "%s", macStr(a.SenderMAC))
		l.f("Sender IP", "%s", a.SenderIP)
		l.f("Target MAC", "%s", macStr(a.TargetMAC))
		l.f("Target IP", "%s", a.TargetIP)
	}
	if p.IPVersion == 4 && p.L3Off >= 0 {
		h := b[p.L3Off:]
		ihl := int(h[0]&0x0f) * 4
		l := t.add("Internet Protocol Version 4", fmt.Sprintf("Src: %s, Dst: %s", p.Src, p.Dst), p.L3Off, p.L3Off+ihl)
		l.f("Header length", "%d bytes", ihl)
		l.f("DSCP / ECN", "0x%02x / %d", h[1]>>2, h[1]&3)
		l.f("Total length", "%d", be16(h[2:]))
		l.f("Identification", "0x%04x (%d)", p.IPID, p.IPID)
		fl := be16(h[6:])
		var flags []string
		if fl&0x4000 != 0 {
			flags = append(flags, "Don't fragment")
		}
		if fl&0x2000 != 0 {
			flags = append(flags, "More fragments")
		}
		l.f("Flags", "0x%x %s", fl>>13, strings.Join(flags, ", "))
		l.f("Fragment offset", "%d", int(fl&0x1fff)*8)
		l.f("Time to live", "%d", p.TTL)
		l.f("Protocol", "%s (%d)", ipProtoName(p.IPProto), p.IPProto)
		l.f("Header checksum", "0x%04x", be16(h[10:]))
		l.f("Source address", "%s", p.Src)
		l.f("Destination address", "%s", p.Dst)
	}
	if p.IPVersion == 6 && p.L3Off >= 0 {
		h := b[p.L3Off:]
		l := t.add("Internet Protocol Version 6", fmt.Sprintf("Src: %s, Dst: %s", p.Src, p.Dst), p.L3Off, p.L3Off+40)
		l.f("Traffic class", "0x%02x", (be16(h)>>4)&0xff)
		l.f("Flow label", "0x%05x", be32(h)&0xfffff)
		l.f("Payload length", "%d", be16(h[4:]))
		l.f("Next header", "%s (%d)", ipProtoName(h[6]), h[6])
		l.f("Hop limit", "%d", p.TTL)
		l.f("Source address", "%s", p.Src)
		l.f("Destination address", "%s", p.Dst)
	}
	if p.L4Off >= 0 && p.L4Off < len(b) {
		h := b[p.L4Off:]
		switch p.Transport {
		case "TCP":
			if len(h) >= 20 {
				doff := int(h[12]>>4) * 4
				l := t.add("Transmission Control Protocol", fmt.Sprintf("Src Port: %d, Dst Port: %d, Len: %d", p.SrcPort, p.DstPort, max(p.PayLen, 0)), p.L4Off, min(p.L4Off+doff, len(b)))
				l.f("Source port", "%d", p.SrcPort)
				l.f("Destination port", "%d", p.DstPort)
				l.f("Sequence number (raw)", "%d", p.TCPSeq)
				l.f("Acknowledgment number (raw)", "%d", p.TCPAck)
				l.f("Header length", "%d bytes", doff)
				l.f("Flags", "0x%03x [%s]", p.TCPFlags, FlagString(p.TCPFlags))
				l.f("Window", "%d", p.TCPWin)
				l.f("Checksum", "0x%04x", be16(h[16:]))
				l.f("Urgent pointer", "%d", be16(h[18:]))
				if doff > 20 && doff <= len(h) {
					l.f("Options", "%s", tcpOptions(h[20:doff]))
				}
			}
		case "UDP":
			if len(h) >= 8 {
				l := t.add("User Datagram Protocol", fmt.Sprintf("Src Port: %d, Dst Port: %d", p.SrcPort, p.DstPort), p.L4Off, p.L4Off+8)
				l.f("Source port", "%d", p.SrcPort)
				l.f("Destination port", "%d", p.DstPort)
				l.f("Length", "%d", be16(h[4:]))
				l.f("Checksum", "0x%04x", be16(h[6:]))
			}
		case "ICMP", "ICMPv6":
			name := "Internet Control Message Protocol"
			tn := ICMPTypeName(p.ICMPType, p.ICMPCode)
			if p.Transport == "ICMPv6" {
				name += " v6"
				tn = ICMPv6TypeName(p.ICMPType)
			}
			l := t.add(name, tn, p.L4Off, min(p.L4Off+8, len(b)))
			l.f("Type", "%d (%s)", p.ICMPType, tn)
			l.f("Code", "%d", p.ICMPCode)
			if len(h) >= 4 {
				l.f("Checksum", "0x%04x", be16(h[2:]))
			}
			if len(h) >= 8 && (p.ICMPType == 0 || p.ICMPType == 8 || p.ICMPType == 128 || p.ICMPType == 129) {
				l.f("Identifier", "0x%04x", be16(h[4:]))
				l.f("Sequence", "%d", be16(h[6:]))
			}
			if p.PayLen > 0 {
				l.f("Data", "%d bytes", p.PayLen)
			}
		}
	}
	dissectApp(t, p)
	return t.layers
}

func protoStack(p *Packet) []string {
	var s []string
	if p.HasEth {
		s = append(s, "eth")
	}
	switch {
	case p.ARP != nil:
		s = append(s, "arp")
	case p.IPVersion == 4:
		s = append(s, "ip")
	case p.IPVersion == 6:
		s = append(s, "ipv6")
	}
	if p.Transport != "" && p.ARP == nil {
		s = append(s, strings.ToLower(p.Transport))
	}
	if p.App != "" {
		s = append(s, strings.ToLower(p.App))
	}
	return s
}

func tcpOptions(b []byte) string {
	var out []string
	for i := 0; i < len(b); {
		k := b[i]
		if k == 0 {
			break
		}
		if k == 1 {
			out = append(out, "NOP")
			i++
			continue
		}
		if i+1 >= len(b) {
			break
		}
		l := int(b[i+1])
		if l < 2 || i+l > len(b) {
			break
		}
		v := b[i+2 : i+l]
		switch k {
		case 2:
			if len(v) == 2 {
				out = append(out, fmt.Sprintf("MSS=%d", be16(v)))
			}
		case 3:
			if len(v) == 1 {
				out = append(out, fmt.Sprintf("WS=%d", 1<<v[0]))
			}
		case 4:
			out = append(out, "SACK_PERM")
		case 5:
			out = append(out, "SACK")
		case 8:
			if len(v) == 8 {
				out = append(out, fmt.Sprintf("TSval=%d TSecr=%d", be32(v), be32(v[4:])))
			}
		default:
			out = append(out, fmt.Sprintf("opt%d", k))
		}
		i += l
	}
	return strings.Join(out, ", ")
}

func dissectApp(t *tree, p *Packet) {
	pay := p.Payload()
	if len(pay) == 0 || p.PayOff < 0 {
		return
	}
	start, end := p.PayOff, p.PayOff+len(pay)
	switch {
	case p.DNS != nil:
		m := p.DNS
		name := "Domain Name System"
		if p.App != "DNS" {
			name += " (" + p.App + ")"
		}
		kind := "query"
		if m.Response {
			kind = "response"
		}
		l := t.add(name, kind, start, end)
		l.f("Transaction ID", "0x%04x", m.ID)
		l.f("Flags", "0x%04x (%s)", m.Flags, kind)
		if m.Response {
			l.f("Reply code", "%s (%d)", DNSRCodeName(m.RCode), m.RCode)
		}
		l.f("Questions / Answers", "%d / %d", len(m.Questions), len(m.Answers))
		for _, q := range m.Questions {
			l.f("Query", "%s: type %s, class %d", q.Name, DNSTypeName(q.Type), q.Class)
		}
		for _, a := range m.Answers {
			l.f("Answer", "%s: type %s, TTL %d, %s", a.Name, DNSTypeName(a.Type), a.TTL, a.Data)
		}
	case p.TLS != nil:
		tl := p.TLS
		l := t.add("Transport Layer Security", tl.Summary(), start, end)
		l.f("Record version", "%s", TLSVersionName(tl.RecordVer))
		for _, r := range tl.Records {
			l.f("Record", "%s", r)
		}
		if tl.SNI != "" {
			l.f("Server Name (SNI)", "%s", tl.SNI)
		}
		if len(tl.ALPN) > 0 {
			l.f("ALPN", "%s", strings.Join(tl.ALPN, ", "))
		}
		if tl.ClientHello {
			l.f("Highest version offered", "%s", TLSVersionName(tl.Version))
			l.f("Cipher suites offered", "%d", tl.Ciphers)
			if tl.JA3 != "" {
				l.f("JA3 fingerprint", "%s", tl.JA3)
			}
		}
		if tl.ServerHello {
			l.f("Negotiated version", "%s", TLSVersionName(tl.Version))
			l.f("Cipher suite", "0x%04x", tl.CipherSuite)
		}
		if tl.Incomplete {
			l.f("Reassembly", "record continues in next segment (%d bytes total)", tl.NeedBytes)
		}
	case p.HTTP != nil:
		h := p.HTTP
		l := t.add("Hypertext Transfer Protocol", h.Summary(), start, end)
		if h.Request {
			l.f("Request", "%s %s %s", h.Method, h.Path, h.Version)
		} else {
			l.f("Response", "%s %d %s", h.Version, h.Status, h.Reason)
		}
		for _, hdr := range h.Headers {
			k, v, _ := strings.Cut(hdr, ":")
			l.f(k, "%s", strings.TrimSpace(v))
		}
		if h.BasicUser != "" {
			l.f("⚠ Credentials", "HTTP Basic authentication for user %q sent in cleartext", h.BasicUser)
		}
	case p.App != "":
		l := t.add(p.App, p.Info, start, end)
		if p.Banner != "" {
			l.f("Banner", "%s", p.Banner)
		}
		if p.Cred != nil {
			l.f("⚠ Cleartext authentication", "%s %s", p.Cred.Proto, credDesc(p.Cred))
		}
		l.f("Payload", "%d bytes", len(pay))
		l.f("Preview", "%s", printable(pay, 96))
	default:
		l := t.add("Data", fmt.Sprintf("%d bytes", len(pay)), start, end)
		l.f("Preview", "%s", printable(pay, 96))
	}
}

func credDesc(c *Credential) string {
	switch {
	case c.User != "" && c.Secret:
		return fmt.Sprintf("login for %q with password", c.User)
	case c.User != "":
		return fmt.Sprintf("user name %q", c.User)
	case c.Secret:
		return "password"
	}
	return "session"
}

func printable(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	out := make([]byte, len(b))
	for i, c := range b {
		if c < 32 || c > 126 {
			c = '.'
		}
		out[i] = c
	}
	return string(out)
}

// AddrOrEmpty renders an address or an empty string.
func AddrOrEmpty(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}
