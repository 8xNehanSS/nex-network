package decode

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
)

// TCPServices maps well-known TCP ports to service names.
var TCPServices = map[uint16]string{
	20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos",
	110: "POP3", 111: "RPC", 119: "NNTP", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 179: "BGP",
	389: "LDAP", 443: "TLS", 445: "SMB", 465: "SMTPS", 513: "Rlogin", 514: "RSH", 587: "SMTP",
	636: "LDAPS", 853: "DoT", 873: "rsync", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1433: "MSSQL",
	1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS", 3128: "HTTP-Proxy", 3306: "MySQL",
	3389: "RDP", 5060: "SIP", 5222: "XMPP", 5228: "GCM", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM",
	5986: "WinRM", 6379: "Redis", 6443: "TLS", 8000: "HTTP", 8008: "HTTP", 8080: "HTTP", 8443: "TLS",
	8883: "MQTT", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

// UDPServices maps well-known UDP ports to service names.
var UDPServices = map[uint16]string{
	53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 123: "NTP", 137: "NBNS", 138: "NetBIOS-DGM",
	161: "SNMP", 162: "SNMP", 443: "QUIC", 500: "IKE", 514: "Syslog", 520: "RIP", 546: "DHCPv6",
	547: "DHCPv6", 1194: "OpenVPN", 1900: "SSDP", 3478: "STUN", 3544: "Teredo", 3702: "WS-Discovery",
	4500: "IPsec", 5353: "mDNS", 5355: "LLMNR", 17500: "Dropbox-LAN", 19302: "STUN", 51820: "WireGuard",
	57621: "Spotify",
}

// ServiceForPorts picks the service name for a port pair, preferring the lower port.
func ServiceForPorts(m map[uint16]string, a, b uint16) string {
	lo, hi := a, b
	if hi < lo {
		lo, hi = hi, lo
	}
	if s, ok := m[lo]; ok {
		return s
	}
	return m[hi]
}

func hasPort(p *Packet, ports ...uint16) bool {
	for _, x := range ports {
		if p.SrcPort == x || p.DstPort == x {
			return true
		}
	}
	return false
}

func identifyApp(p *Packet) {
	pay := p.Payload()
	if p.Transport == "TCP" {
		if len(pay) == 0 {
			return
		}
		if sniffTCP(p, pay) {
			return
		}
		if s := ServiceForPorts(TCPServices, p.SrcPort, p.DstPort); s != "" {
			p.App = s
		}
		return
	}
	if sniffUDP(p, pay) {
		return
	}
	if s := ServiceForPorts(UDPServices, p.SrcPort, p.DstPort); s != "" {
		p.App = s
		p.Info = fmt.Sprintf("%s  %d → %d Len=%d", s, p.SrcPort, p.DstPort, p.PayLen)
	}
}

func sniffTCP(p *Packet, pay []byte) bool {
	switch {
	case LooksLikeTLS(pay):
		if t := ParseTLS(pay); t != nil && (len(t.Records) > 0 || t.Incomplete) {
			p.App, p.TLS, p.Info = "TLS", t, t.Summary()
			return true
		}
	case LooksLikeHTTP(pay):
		if h := ParseHTTP(pay); h != nil {
			p.App, p.HTTP, p.Info = "HTTP", h, h.Summary()
			if h.BasicUser != "" {
				p.Cred = &Credential{Proto: "HTTP", User: h.BasicUser, Secret: true}
			}
			return true
		}
	case bytes.HasPrefix(pay, []byte("SSH-")):
		p.App = "SSH"
		p.Banner = FirstLineStr(pay, 120)
		p.Info = "Protocol banner: " + p.Banner
		return true
	case len(pay) >= 8 && (bytes.Equal(pay[4:8], []byte("\xffSMB")) || bytes.Equal(pay[4:8], []byte("\xfeSMB"))):
		p.App = "SMB"
		if pay[4] == 0xfe {
			p.App = "SMB2"
		}
		p.Info = p.App + " message"
		return true
	case len(pay) >= 20 && pay[0] == 19 && bytes.HasPrefix(pay[1:], []byte("BitTorrent protocol")):
		p.App, p.Info = "BitTorrent", "BitTorrent handshake"
		return true
	}
	if hasPort(p, 53) && len(pay) > 14 {
		if m, err := ParseDNS(pay[2:]); err == nil {
			p.App, p.DNS, p.Info = "DNS", m, DNSInfo(m)
			return true
		}
	}
	if hasPort(p, 3389) && len(pay) >= 4 && pay[0] == 3 && pay[1] == 0 {
		p.App, p.Info = "RDP", fmt.Sprintf("TPKT, length %d", be16(pay[2:]))
		return true
	}
	if hasPort(p, 21, 110, 143, 25, 587, 23) {
		return sniffCleartext(p, pay)
	}
	return false
}

// sniffCleartext labels line-based plaintext protocols and extracts credentials.
func sniffCleartext(p *Packet, pay []byte) bool {
	line := FirstLineStr(pay, 200)
	upper := strings.ToUpper(line)
	server := p.SrcPort < p.DstPort // packets from the well-known port are responses
	switch {
	case hasPort(p, 21):
		p.App = "FTP"
		if server {
			p.Info = "Response: " + line
			return true
		}
		switch {
		case strings.HasPrefix(upper, "USER "):
			p.Cred = &Credential{Proto: "FTP", User: strings.TrimSpace(line[5:])}
		case strings.HasPrefix(upper, "PASS "):
			p.Cred = &Credential{Proto: "FTP", Secret: true}
			line = "PASS ********"
		}
		p.Info = "Request: " + line
	case hasPort(p, 110):
		p.App = "POP3"
		if !server {
			switch {
			case strings.HasPrefix(upper, "USER "):
				p.Cred = &Credential{Proto: "POP3", User: strings.TrimSpace(line[5:])}
			case strings.HasPrefix(upper, "PASS "):
				p.Cred = &Credential{Proto: "POP3", Secret: true}
				line = "PASS ********"
			}
		}
		p.Info = dirLabel(server) + line
	case hasPort(p, 143):
		p.App = "IMAP"
		if f := strings.Fields(line); !server && len(f) >= 4 && strings.EqualFold(f[1], "LOGIN") {
			p.Cred = &Credential{Proto: "IMAP", User: strings.Trim(f[2], `"`), Secret: true}
			line = f[0] + " LOGIN " + f[2] + " ********"
		}
		p.Info = dirLabel(server) + line
	case hasPort(p, 25, 587):
		p.App = "SMTP"
		if !server && strings.HasPrefix(upper, "AUTH PLAIN ") {
			user := "(unknown)"
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line[11:])); err == nil {
				if parts := bytes.Split(raw, []byte{0}); len(parts) >= 2 {
					user = string(parts[1])
				}
			}
			p.Cred = &Credential{Proto: "SMTP", User: user, Secret: true}
			line = "AUTH PLAIN ********"
		}
		p.Info = dirLabel(server) + line
	case hasPort(p, 23):
		p.App = "Telnet"
		p.Info = fmt.Sprintf("Telnet data (%d bytes)", len(pay))
		if !server {
			p.Cred = &Credential{Proto: "Telnet"}
		}
	default:
		return false
	}
	return true
}

func dirLabel(server bool) string {
	if server {
		return "Response: "
	}
	return "Request: "
}

func sniffUDP(p *Packet, pay []byte) bool {
	switch {
	case hasPort(p, 53, 5353, 5355, 137) && len(pay) >= 12:
		m, err := ParseDNS(pay)
		if err != nil {
			return false
		}
		p.App = "DNS"
		switch {
		case hasPort(p, 5353):
			p.App = "mDNS"
		case hasPort(p, 5355):
			p.App = "LLMNR"
		case hasPort(p, 137):
			p.App = "NBNS"
		}
		p.DNS, p.Info = m, DNSInfo(m)
		return true
	case hasPort(p, 67, 68) && len(pay) >= 240 && be32(pay[236:]) == 0x63825363:
		p.App, p.Info = "DHCP", dhcpInfo(pay)
		return true
	case hasPort(p, 547, 546) && len(pay) >= 4:
		p.App, p.Info = "DHCPv6", fmt.Sprintf("DHCPv6 message type %d", pay[0])
		return true
	case hasPort(p, 123) && len(pay) >= 48:
		modes := []string{"reserved", "symmetric active", "symmetric passive", "client", "server", "broadcast", "control", "private"}
		p.App = "NTP"
		p.Info = fmt.Sprintf("NTP Version %d, %s", (pay[0]>>3)&7, modes[pay[0]&7])
		return true
	case hasPort(p, 1900) && len(pay) > 8:
		p.App, p.Info = "SSDP", FirstLineStr(pay, 120)
		return true
	case len(pay) >= 20 && be32(pay[4:]) == 0x2112A442 && pay[0] < 2:
		p.App = "STUN"
		p.Info = fmt.Sprintf("STUN message type 0x%04x", be16(pay))
		return true
	case hasPort(p, 443, 80) && len(pay) >= 5:
		p.App = "QUIC"
		if pay[0]&0x80 != 0 {
			types := []string{"Initial", "0-RTT", "Handshake", "Retry"}
			v := be32(pay[1:])
			if v == 0 {
				p.Info = "QUIC Version Negotiation"
			} else {
				p.Info = fmt.Sprintf("QUIC %s, version 0x%08x", types[(pay[0]>>4)&3], v)
			}
		} else {
			p.Info = "QUIC Protected Payload (short header)"
		}
		return true
	case hasPort(p, 161, 162) && len(pay) > 7 && pay[0] == 0x30:
		p.App = "SNMP"
		p.Info = "SNMP"
		if c := snmpCommunity(pay); c != "" {
			p.Info = "SNMP community=" + c
			p.Cred = &Credential{Proto: "SNMP", User: c, Secret: true}
		}
		return true
	case hasPort(p, 51820) && len(pay) >= 4 && pay[0] >= 1 && pay[0] <= 4 && pay[1] == 0 && pay[2] == 0 && pay[3] == 0:
		names := []string{"", "Handshake Initiation", "Handshake Response", "Cookie Reply", "Transport Data"}
		p.App, p.Info = "WireGuard", "WireGuard "+names[pay[0]]
		return true
	case hasPort(p, 69) && len(pay) >= 4:
		ops := map[uint16]string{1: "Read Request", 2: "Write Request", 3: "Data", 4: "Acknowledgement", 5: "Error"}
		if op, ok := ops[be16(pay)]; ok {
			p.App = "TFTP"
			p.Info = "TFTP " + op
			if be16(pay) <= 2 {
				if i := bytes.IndexByte(pay[2:], 0); i > 0 {
					p.Info += ", File: " + string(pay[2:2+i])
				}
			}
			return true
		}
	case hasPort(p, 514) && len(pay) > 2 && pay[0] == '<':
		p.App, p.Info = "Syslog", FirstLineStr(pay, 120)
		return true
	}
	return false
}

func snmpCommunity(b []byte) string {
	// SEQUENCE { INTEGER version, OCTET STRING community, ... }
	i := 1
	if i >= len(b) {
		return ""
	}
	if b[i]&0x80 != 0 {
		i += int(b[i] & 0x7f)
	}
	i++
	if i+3 > len(b) || b[i] != 0x02 {
		return ""
	}
	i += 2 + int(b[i+1])
	if i+2 > len(b) || b[i] != 0x04 {
		return ""
	}
	l := int(b[i+1])
	if i+2+l > len(b) || l > 64 {
		return ""
	}
	return string(b[i+2 : i+2+l])
}

func dhcpInfo(b []byte) string {
	names := []string{"", "Discover", "Offer", "Request", "Decline", "ACK", "NAK", "Release", "Inform"}
	msg, host, req := "", "", ""
	for i := 240; i < len(b); {
		opt := b[i]
		if opt == 255 {
			break
		}
		if opt == 0 {
			i++
			continue
		}
		if i+1 >= len(b) {
			break
		}
		l := int(b[i+1])
		if i+2+l > len(b) {
			break
		}
		v := b[i+2 : i+2+l]
		switch opt {
		case 53:
			if l == 1 && int(v[0]) < len(names) {
				msg = names[v[0]]
			}
		case 12:
			host = string(v)
		case 50:
			if l == 4 {
				req = netip.AddrFrom4([4]byte(v)).String()
			}
		}
		i += 2 + l
	}
	s := fmt.Sprintf("DHCP %s - Transaction ID 0x%08x", msg, be32(b[4:]))
	if host != "" {
		s += " (" + host + ")"
	}
	if req != "" {
		s += " requested " + req
	}
	return s
}

// FirstLineStr returns the first line of b as a string, truncated to max bytes.
func FirstLineStr(b []byte, max int) string {
	for i, c := range b {
		if c == '\r' || c == '\n' {
			b = b[:i]
			break
		}
	}
	if len(b) > max {
		b = b[:max]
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
