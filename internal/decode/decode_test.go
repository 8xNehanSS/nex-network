package decode_test

import (
	"math/rand"
	"net/netip"
	"strings"
	"testing"
	"time"

	"nexnetwork/internal/craft"
	"nexnetwork/internal/decode"
)

var (
	a = craft.Host{MAC: [6]byte{2, 0, 0, 0, 0, 1}, IP: netip.MustParseAddr("10.0.0.5")}
	b = craft.Host{MAC: [6]byte{2, 0, 0, 0, 0, 2}, IP: netip.MustParseAddr("93.184.216.34")}
)

func dec(f []byte) *decode.Packet { return decode.Decode(f, decode.LinkEthernet, time.Now(), len(f)) }

func TestNeverPanicsOnGarbage(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	frames := [][]byte{
		craft.TCPFrame(a, b, 1, 2, 3, 4, craft.SYN, nil),
		craft.UDPFrame(a, b, 5353, 5353, craft.DNSQuery(1, "x.local", 1)),
		craft.TCPFrame(a, b, 50000, 443, 1, 1, craft.ACK|craft.PSH, craft.ClientHello("example.com", []string{"h2"}, 0x0304)),
	}
	for i := 0; i < 20000; i++ {
		base := frames[i%len(frames)]
		f := append([]byte(nil), base...)
		// Truncate and/or corrupt random bytes.
		f = f[:rng.Intn(len(f)+1)]
		for j := 0; j < 1+rng.Intn(6) && len(f) > 0; j++ {
			f[rng.Intn(len(f))] = byte(rng.Intn(256))
		}
		for _, lt := range []decode.LinkType{decode.LinkEthernet, decode.LinkRaw, decode.LinkLinuxSLL, decode.LinkNull} {
			p := decode.Decode(f, lt, time.Now(), len(f))
			decode.Dissect(p)
		}
	}
}

func TestDNSCompressionLoop(t *testing.T) {
	msg := craft.DNSQuery(9, "a.example", 1)
	// Point the question name at itself.
	loop := append(msg[:12:12], 0xc0, 12, 0, 1, 0, 1)
	if _, err := decode.ParseDNS(loop); err == nil {
		t.Fatal("expected error for self-referencing compression pointer")
	}
	resp := craft.DNSResponse(9, "www.example.org", 1, 0, []craft.RR{
		{Type: 5, TTL: 60, Name: "edge.example.net"}, {Type: 1, TTL: 60, Addr: netip.MustParseAddr("192.0.2.7")},
	})
	m, err := decode.ParseDNS(resp)
	if err != nil || !m.Response || len(m.Answers) != 2 || m.Answers[1].Addr.String() != "192.0.2.7" || m.Answers[0].Data != "edge.example.net" {
		t.Fatalf("parse response: %v %+v", err, m)
	}
	if info := decode.DNSInfo(m); !strings.Contains(info, "A 192.0.2.7") || !strings.Contains(info, "response 0x0009") {
		t.Errorf("info = %q", info)
	}
}

func TestTLSClientAndServerHello(t *testing.T) {
	p := dec(craft.TCPFrame(a, b, 50000, 443, 1, 1, craft.ACK|craft.PSH, craft.ClientHello("api.example.com", []string{"h2", "http/1.1"}, 0x0304)))
	if p.App != "TLS" || p.TLS == nil || !p.TLS.ClientHello {
		t.Fatalf("not a ClientHello: %s %q", p.App, p.Info)
	}
	if p.TLS.SNI != "api.example.com" || len(p.TLS.ALPN) != 2 || p.TLS.Version != 0x0304 || len(p.TLS.JA3) != 32 {
		t.Errorf("ClientHello fields: %+v", p.TLS)
	}
	if !strings.Contains(p.Info, "SNI=api.example.com") {
		t.Errorf("info = %q", p.Info)
	}
	s := dec(craft.TCPFrame(b, a, 443, 50000, 1, 1, craft.ACK|craft.PSH, craft.ServerHello(0x0301, 0xc02f)))
	if s.TLS == nil || !s.TLS.ServerHello || s.TLS.Version != 0x0301 || s.TLS.CipherSuite != 0xc02f {
		t.Errorf("ServerHello: %+v", s.TLS)
	}
	s13 := dec(craft.TCPFrame(b, a, 443, 50000, 1, 1, craft.ACK|craft.PSH, craft.ServerHello(0x0304, 0x1301)))
	if s13.TLS.Version != 0x0304 || !strings.Contains(s13.Info, "Change Cipher Spec") {
		t.Errorf("TLS 1.3 ServerHello: %+v / %q", s13.TLS, s13.Info)
	}
	// A ClientHello cut short reports how many bytes it needs.
	full := craft.ClientHello("x.example", nil, 0x0304)
	part := dec(craft.TCPFrame(a, b, 50000, 443, 1, 1, craft.ACK, full[:40]))
	if part.TLS == nil || !part.TLS.Incomplete || part.TLS.NeedBytes != len(full) {
		t.Errorf("partial ClientHello: %+v", part.TLS)
	}
}

func TestCredentialsAreRedacted(t *testing.T) {
	conv := craft.NewTCPConv(a, b, 40000, 21, 1, 1)
	conv.Handshake()
	user := dec(conv.Client([]byte("USER bob\r\n")))
	pass := dec(conv.Client([]byte("PASS s3cret\r\n")))
	if user.Cred == nil || user.Cred.User != "bob" || user.Cred.Secret {
		t.Errorf("USER: %+v", user.Cred)
	}
	if pass.Cred == nil || !pass.Cred.Secret || strings.Contains(pass.Info, "s3cret") {
		t.Errorf("PASS not redacted: %+v %q", pass.Cred, pass.Info)
	}
	h := dec(craft.TCPFrame(a, b, 40001, 80, 1, 1, craft.ACK|craft.PSH,
		craft.HTTPRequest("GET", "router.example", "/", "Authorization: Basic YWRtaW46aHVudGVyMg==")))
	if h.Cred == nil || h.Cred.User != "admin" || !h.Cred.Secret {
		t.Fatalf("basic auth: %+v", h.Cred)
	}
	for _, l := range decode.Dissect(h) {
		for _, f := range l.Fields {
			if strings.Contains(f.Value, "aHVudGVyMg") || strings.Contains(f.Value, "hunter2") {
				t.Errorf("secret shown in detail tree: %s=%s", f.Name, f.Value)
			}
		}
	}
}

func TestLinkTypesAndICMP(t *testing.T) {
	ip := craft.IPv4(a.IP, b.IP, 1, 64, 1, craft.ICMP(8, 0, 7, 3, []byte("ping")))
	p := decode.Decode(ip, decode.LinkRaw, time.Now(), len(ip))
	if p.Transport != "ICMP" || p.Src != a.IP || !strings.Contains(p.Info, "Echo (ping) request") {
		t.Errorf("raw ICMP: %s %q", p.Transport, p.Info)
	}
	null := append([]byte{2, 0, 0, 0}, ip...)
	if q := decode.Decode(null, decode.LinkNull, time.Now(), len(null)); q.Transport != "ICMP" {
		t.Errorf("null link: %s", q.Transport)
	}
	arp := dec(craft.ARPFrame(1, a, b))
	if arp.ARP == nil || !strings.Contains(arp.Info, "Who has 93.184.216.34? Tell 10.0.0.5") {
		t.Errorf("arp: %q", arp.Info)
	}
}
