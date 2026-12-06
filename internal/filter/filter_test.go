package filter

import (
	"net/netip"
	"testing"
	"time"

	"nexnetwork/internal/craft"
	"nexnetwork/internal/decode"
)

var (
	cli = craft.Host{MAC: [6]byte{2, 0, 0, 0, 0, 1}, IP: netip.MustParseAddr("192.168.1.23")}
	srv = craft.Host{MAC: [6]byte{2, 0, 0, 0, 0, 2}, IP: netip.MustParseAddr("140.82.112.3")}
	dns = craft.Host{MAC: [6]byte{2, 0, 0, 0, 0, 3}, IP: netip.MustParseAddr("192.168.1.1")}
)

func pkt(frame []byte) *decode.Packet {
	return decode.Decode(frame, decode.LinkEthernet, time.Now(), len(frame))
}

func TestFilters(t *testing.T) {
	conv := craft.NewTCPConv(cli, srv, 51000, 443, 1000, 9000)
	hs := conv.Handshake()
	syn := pkt(hs[0])
	hello := pkt(conv.Client(craft.ClientHello("github.com", []string{"h2"}, 0x0304)))
	query := pkt(craft.UDPFrame(cli, dns, 53000, 53, craft.DNSQuery(7, "example.org", 1)))
	arp := pkt(craft.ARPFrame(1, cli, dns))

	cases := []struct {
		expr string
		p    *decode.Packet
		host string
		want bool
	}{
		{"tcp", syn, "", true},
		{"udp", syn, "", false},
		{"tcp and port 443", syn, "", true},
		{"tcp && dport 443 && syn", syn, "", true},
		{"tcp.port == 443", hello, "", true},
		{"udp.port == 443", hello, "", false},
		{"port 80-1000", hello, "", true},
		{"port != 443", hello, "", false},
		{"tls", hello, "", true},
		{"https", hello, "", true},
		{"tls.sni == github", hello, "", true},
		{"tls.sni == github", syn, "github.com", false}, // SNI field only exists in the ClientHello
		{"domain github", syn, "github.com", true},      // domain also matches the flow's host name
		{"dns.qry.name == example", query, "", true},
		{"dns.qry.name == example", hello, "example.org", false},
		{"\"Client Hello\"", hello, "", true},
		{"github.com", syn, "github.com", true},
		{"dns", query, "", true},
		{"dns and not tcp", query, "", true},
		{"domain example", query, "", true},
		{"ip.addr == 192.168.1.0/24", query, "", true},
		{"ip.src == 192.168.1.1", query, "", false},
		{"src 192.168.1.23 and dst port 53", query, "", true},
		{"host 192.168.1.1", arp, "", true},
		{"arp", arp, "", true},
		{"ip", arp, "", false},
		{"ip", query, "", true},
		{"frame.len > 60", query, "", true},
		{"len < 10", query, "", false},
		{"(dns or tls) and !arp", hello, "", true},
		{"not (dns or tls)", hello, "", false},
		{"port ssh", syn, "", false},
		{"port https", syn, "", true},
		{"port tls", syn, "", true}, // lowest port named TLS is 443
	}
	for _, c := range cases {
		f, err := Compile(c.expr)
		if err != nil {
			t.Errorf("%q: compile error: %v", c.expr, err)
			continue
		}
		if got := f.Match(c.p, c.host); got != c.want {
			t.Errorf("%q on %q = %v, want %v", c.expr, c.p.Info, got, c.want)
		}
	}
}

func TestFilterErrors(t *testing.T) {
	for _, expr := range []string{"(tcp", "port", "port abc", "len > x", "tcp and", "\"open", "ip.addr > 1.2.3.4", "a === b"} {
		if _, err := Compile(expr); err == nil {
			t.Errorf("%q: expected an error", expr)
		}
	}
	if f, err := Compile("   "); err != nil || f != nil || !f.Match(nil, "") {
		t.Errorf("empty filter should be nil and match everything")
	}
}
