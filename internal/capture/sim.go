package capture

import (
	"container/heap"
	"context"
	"encoding/base32"
	"encoding/base64"
	"math/rand"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"nexnetwork/internal/craft"
	"nexnetwork/internal/decode"
	"nexnetwork/internal/netutil"
)

// Sim generates a realistic home/office network: background browsing,
// streaming and service chatter, plus a rotating set of attack scenarios.
// It is a discrete-event simulator, so it can run in real time (Run) or in
// virtual time for tests (RunVirtual).
type Sim struct {
	attacks atomic.Bool
	rng     *rand.Rand
	now     time.Time
	q       eventHeap
	seq     uint64
	emit    func(Frame)

	me, gw, tv, laptop, phone, nas, camera, printer, attacker craft.Host
	sites                                                     []site
	nextPort                                                  uint16
	dnsID                                                     uint16
	attackIdx                                                 int
}

type site struct {
	name   string
	ip     netip.Addr
	weight int
}

type simEvent struct {
	at    time.Time
	seq   uint64
	frame []byte
	fn    func()
}

type eventHeap []*simEvent

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	if h[i].at.Equal(h[j].at) {
		return h[i].seq < h[j].seq
	}
	return h[i].at.Before(h[j].at)
}
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)   { *h = append(*h, x.(*simEvent)) }
func (h *eventHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	*h = old[:len(old)-1]
	return e
}

func mac(b ...byte) [6]byte { return [6]byte{b[0], b[1], b[2], b[3], b[4], b[5]} }

func lan(last byte, m [6]byte) craft.Host {
	return craft.Host{MAC: m, IP: netip.AddrFrom4([4]byte{192, 168, 1, last})}
}

// NewSim creates a simulator. attacks enables the attack scenarios.
func NewSim(seed int64, attacks bool) *Sim {
	s := &Sim{rng: rand.New(rand.NewSource(seed)), nextPort: 49152 + uint16(seed%4000)}
	s.attacks.Store(attacks)
	s.gw = lan(1, mac(0x74, 0xda, 0x88, 0x1c, 0x02, 0x01))
	s.me = lan(23, mac(0x3c, 0x52, 0x82, 0xaa, 0x10, 0x23))
	s.tv = lan(40, mac(0xa8, 0x23, 0xfe, 0x31, 0x40, 0x40))
	s.laptop = lan(52, mac(0xf0, 0x18, 0x98, 0x52, 0x52, 0x52))
	s.phone = lan(64, mac(0x9c, 0x28, 0xf7, 0x64, 0x64, 0x64))
	s.nas = lan(10, mac(0x00, 0x11, 0x32, 0x0a, 0x0a, 0x10))
	s.camera = lan(30, mac(0x2c, 0xaa, 0x8e, 0x30, 0x30, 0x30))
	s.printer = lan(60, mac(0x30, 0x05, 0x5c, 0x60, 0x60, 0x60))
	s.attacker = lan(77, mac(0x02, 0x42, 0xde, 0xad, 0xbe, 0x77))
	for i, n := range []struct {
		name string
		w    int
	}{
		{"github.com", 6}, {"api.github.com", 4}, {"www.google.com", 8}, {"fonts.gstatic.com", 5},
		{"www.youtube.com", 5}, {"en.wikipedia.org", 4}, {"news.ycombinator.com", 3}, {"go.dev", 3},
		{"pkg.go.dev", 3}, {"stackoverflow.com", 4}, {"cdn.jsdelivr.net", 4}, {"login.microsoftonline.com", 3},
		{"outlook.office.com", 4}, {"slack.com", 3}, {"api.spotify.com", 3}, {"www.reddit.com", 3},
		{"s3.amazonaws.com", 2}, {"discord.com", 2}, {"settings-win.data.microsoft.com", 2}, {"www.bbc.co.uk", 2},
	} {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(10 + i), byte(20 + i*7)})
		s.sites = append(s.sites, site{n.name, ip, n.w})
	}
	return s
}

// SetAttacks turns attack scenarios on or off while running.
func (s *Sim) SetAttacks(on bool) { s.attacks.Store(on) }

// Name describes the source.
func (s *Sim) Name() string { return "Simulated network" }

// LinkType is Ethernet.
func (s *Sim) LinkType() decode.LinkType { return decode.LinkEthernet }

// Live is true: timestamps follow the wall clock in Run.
func (s *Sim) Live() bool { return true }

// LocalAddrs is nil: the simulator models a network tap that sees every LAN
// host, so direction is judged by internal vs external addresses.
func (s *Sim) LocalAddrs() []netip.Addr { return nil }

// Run generates traffic in real time until ctx is cancelled.
func (s *Sim) Run(ctx context.Context, emit func(Frame)) error {
	s.emit = emit
	s.begin(time.Now())
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for ctx.Err() == nil && len(s.q) > 0 {
		if d := time.Until(s.q[0].at); d > 2*time.Millisecond {
			timer.Reset(d)
			select {
			case <-ctx.Done():
				return nil
			case <-timer.C:
			}
		}
		wall := time.Now()
		for len(s.q) > 0 && !s.q[0].at.After(wall) {
			s.exec(heap.Pop(&s.q).(*simEvent))
		}
	}
	return nil
}

// RunVirtual generates d worth of traffic starting at start without sleeping.
func (s *Sim) RunVirtual(start time.Time, d time.Duration, emit func(Frame)) {
	s.emit = emit
	s.begin(start)
	end := start.Add(d)
	for len(s.q) > 0 && s.q[0].at.Before(end) {
		s.exec(heap.Pop(&s.q).(*simEvent))
	}
}

func (s *Sim) exec(e *simEvent) {
	s.now = e.at
	if e.frame != nil {
		s.emit(Frame{Data: e.frame, TS: e.at, WireLen: len(e.frame)})
		return
	}
	e.fn()
}

func (s *Sim) push(at time.Time, frame []byte, fn func()) {
	s.seq++
	heap.Push(&s.q, &simEvent{at: at, seq: s.seq, frame: frame, fn: fn})
}

func (s *Sim) after(d time.Duration, fn func()) { s.push(s.now.Add(d), nil, fn) }

func (s *Sim) ms(lo, hi float64) time.Duration {
	return time.Duration((lo + s.rng.Float64()*(hi-lo)) * float64(time.Millisecond))
}

// every runs fn repeatedly with a random gap in [lo, hi] seconds.
func (s *Sim) every(first, lo, hi float64, fn func()) {
	var loop func()
	loop = func() {
		fn()
		s.after(s.ms(lo*1000, hi*1000), loop)
	}
	s.after(time.Duration(first*float64(time.Second)), loop)
}

func (s *Sim) port() uint16 {
	s.nextPort++
	if s.nextPort < 49152 {
		s.nextPort = 49152
	}
	return s.nextPort
}

func (s *Sim) ext(ip string) craft.Host {
	return craft.Host{MAC: s.gw.MAC, IP: netip.MustParseAddr(ip)}
}

// script schedules frames at increasing offsets from the current sim time.
type script struct {
	s *Sim
	t time.Duration
}

func (s *Sim) script() *script { return &script{s: s} }

func (sc *script) wait(d time.Duration) *script { sc.t += d; return sc }

func (sc *script) send(frames ...[]byte) *script {
	for _, f := range frames {
		sc.s.push(sc.s.now.Add(sc.t), f, nil)
		sc.t += 40 * time.Microsecond
	}
	return sc
}

// then schedules a callback at the script's current offset.
func (sc *script) then(fn func()) { sc.s.after(sc.t, fn) }

func (s *Sim) begin(start time.Time) {
	s.now = start
	s.q = s.q[:0]
	s.startNormal()
	s.startAttacks()
}

// ---------------- Normal traffic ----------------

func (s *Sim) startNormal() {
	// Initial neighbour discovery: workstation resolves the gateway, attacker announces itself.
	s.after(100*time.Millisecond, func() {
		s.script().send(craft.ARPFrame(1, s.me, s.gw)).wait(s.ms(1, 3)).send(craft.ARPFrame(2, s.gw, s.me))
	})
	s.after(900*time.Millisecond, func() {
		s.script().send(craft.ARPFrame(1, s.attacker, s.attacker))
	})
	s.every(0.3, 0.6, 2.4, s.browse)
	s.every(1.5, 1.4, 2.6, s.videoBurst)
	s.every(4, 55, 70, s.ntp)
	s.every(2, 8, 20, s.ssdp)
	s.every(3, 6, 15, s.mdns)
	s.every(5, 10, 25, s.arpChatter)
	s.every(12, 60, 120, s.sshToNAS)
	s.every(9, 20, 45, s.plainHTTP)
	s.every(20, 50, 90, s.dhcp)
	s.every(7, 15, 30, s.ping)
	s.every(15, 35, 60, s.smbToNAS)
}

func (s *Sim) pickSite() site {
	total := 0
	for _, x := range s.sites {
		total += x.weight
	}
	n := s.rng.Intn(total)
	for _, x := range s.sites {
		if n < x.weight {
			return x
		}
		n -= x.weight
	}
	return s.sites[0]
}

func (s *Sim) dnsLookup(sc *script, client craft.Host, name string, ip netip.Addr, rcode uint8, qtype uint16) {
	s.dnsID += 7919
	id, cp := s.dnsID, s.port()
	sc.send(craft.UDPFrame(client, s.gw, cp, 53, craft.DNSQuery(id, name, qtype)))
	sc.wait(s.ms(3, 25))
	var ans []craft.RR
	if rcode == 0 && ip.IsValid() {
		ans = []craft.RR{{Type: 1, TTL: 300, Addr: ip}}
	}
	sc.send(craft.UDPFrame(s.gw, client, 53, cp, craft.DNSResponse(id, name, qtype, rcode, ans)))
	sc.wait(s.ms(1, 4))
}

// tlsSession scripts a complete TLS connection with request/response exchanges.
func (s *Sim) tlsSession(sc *script, client, server craft.Host, sport uint16, sni string, version uint16, reqs int, respMax int) {
	conv := craft.NewTCPConv(client, server, s.port(), sport, s.rng.Uint32(), s.rng.Uint32())
	rtt := s.ms(12, 70)
	hs := conv.Handshake()
	sc.send(hs[0]).wait(rtt).send(hs[1]).wait(s.ms(0.2, 1)).send(hs[2])
	maxV := uint16(0x0304)
	if version < 0x0304 {
		maxV = 0x0303
	}
	sc.send(conv.Client(craft.ClientHello(sni, []string{"h2", "http/1.1"}, maxV))).wait(rtt)
	sc.send(conv.Server(craft.ServerHello(version, 0x1301)))
	s.segments(sc, conv, false, 2500+s.rng.Intn(2500))
	sc.wait(s.ms(1, 4)).send(conv.Client(craft.AppData(64, 1)))
	for i := 0; i < reqs; i++ {
		sc.wait(s.ms(20, 700))
		sc.send(conv.Client(craft.AppData(200+s.rng.Intn(700), byte(i))))
		sc.wait(rtt)
		s.segments(sc, conv, false, 500+s.rng.Intn(respMax))
	}
	sc.wait(s.ms(300, 3000)).send(conv.Close()...)
}

// segments sends n bytes as MSS-sized TLS records, with ACKs every two segments.
func (s *Sim) segments(sc *script, conv *craft.TCPConv, fromClient bool, n int) {
	for i := 0; n > 0; i++ {
		chunk := min(n, 1443)
		n -= chunk
		if fromClient {
			sc.send(conv.Client(craft.AppData(chunk, byte(i))))
		} else {
			sc.send(conv.Server(craft.AppData(chunk, byte(i))))
		}
		if i%2 == 1 || n == 0 {
			if fromClient {
				sc.send(conv.ServerAck())
			} else {
				sc.send(conv.ClientAck())
			}
		}
		sc.wait(s.ms(0.1, 0.5))
	}
}

func (s *Sim) browse() {
	st := s.pickSite()
	client := s.me
	if s.rng.Intn(5) == 0 {
		client = s.laptop
	}
	sc := s.script()
	s.dnsLookup(sc, client, st.name, st.ip, 0, 1)
	if s.rng.Intn(3) == 0 {
		s.dnsLookup(sc, client, st.name, netip.Addr{}, 0, 28)
	}
	s.tlsSession(sc, client, craft.Host{MAC: s.gw.MAC, IP: st.ip}, 443, st.name, 0x0304, 1+s.rng.Intn(4), 60000)
}

var videoHost = craft.Host{IP: netip.MustParseAddr("198.18.40.12")}

func (s *Sim) videoBurst() {
	srv := videoHost
	srv.MAC = s.gw.MAC
	sc := s.script()
	cp := uint16(55123)
	if s.rng.Intn(8) == 0 {
		s.dnsLookup(sc, s.me, "rr4---sn-q4fl6n7s.googlevideo.com", srv.IP, 0, 1)
		sc.send(craft.UDPFrame(s.me, srv, cp, 443, craft.QUICInitial(1250)))
		sc.wait(s.ms(15, 40)).send(craft.UDPFrame(srv, s.me, 443, cp, craft.QUICInitial(1250)))
	}
	n := 80 + s.rng.Intn(260)
	for i := 0; i < n; i++ {
		sc.send(craft.UDPFrame(srv, s.me, 443, cp, craft.QUICShort(1200+s.rng.Intn(150))))
		if i%10 == 9 {
			sc.send(craft.UDPFrame(s.me, srv, cp, 443, craft.QUICShort(45)))
		}
		sc.wait(s.ms(0.3, 1.2))
	}
}

func (s *Sim) ntp() {
	srv := s.ext("198.18.123.1")
	sc := s.script()
	s.dnsLookup(sc, s.me, "time.windows.com", srv.IP, 0, 1)
	sc.send(craft.UDPFrame(s.me, srv, 123, 123, craft.NTP(3))).wait(s.ms(20, 50)).send(craft.UDPFrame(srv, s.me, 123, 123, craft.NTP(4)))
}

func (s *Sim) ssdp() {
	dst := craft.Host{MAC: mac(0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa), IP: netip.MustParseAddr("239.255.255.250")}
	s.script().send(craft.UDPFrame(s.tv, dst, 50000+uint16(s.rng.Intn(1000)), 1900, craft.SSDP()))
}

func (s *Sim) mdns() {
	dst := craft.Host{MAC: mac(0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb), IP: netip.MustParseAddr("224.0.0.251")}
	q := craft.DNSQuery(0, "_googlecast._tcp.local", 12)
	q[2], q[3] = 0, 0 // mDNS queries carry no flags
	s.script().send(craft.UDPFrame(s.phone, dst, 5353, 5353, q))
}

func (s *Sim) arpChatter() {
	hosts := []craft.Host{s.tv, s.laptop, s.phone, s.nas, s.printer, s.me}
	h := hosts[s.rng.Intn(len(hosts))]
	s.script().send(craft.ARPFrame(1, s.gw, h)).wait(s.ms(1, 5)).send(craft.ARPFrame(2, h, s.gw))
}

func (s *Sim) sshToNAS() {
	conv := craft.NewTCPConv(s.me, s.nas, s.port(), 22, s.rng.Uint32(), s.rng.Uint32())
	sc := s.script()
	sc.send(conv.Handshake()...)
	sc.wait(s.ms(2, 5)).send(conv.Server([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")))
	sc.wait(s.ms(1, 3)).send(conv.Client([]byte("SSH-2.0-OpenSSH_for_Windows_9.5\r\n")))
	sc.send(conv.Client(make([]byte, 1408))).wait(s.ms(2, 5)).send(conv.Server(make([]byte, 1080)))
	for i := 0; i < 25+s.rng.Intn(30); i++ {
		sc.wait(s.ms(120, 900)).send(conv.Client(make([]byte, 36))).wait(s.ms(1, 3)).send(conv.Server(make([]byte, 36+s.rng.Intn(400))))
	}
	sc.send(conv.Close()...)
}

func (s *Sim) plainHTTP() {
	srv := s.ext("198.51.100.20")
	sc := s.script()
	s.dnsLookup(sc, s.me, "portal.example.net", srv.IP, 0, 1)
	conv := craft.NewTCPConv(s.me, srv, s.port(), 80, s.rng.Uint32(), s.rng.Uint32())
	sc.send(conv.Handshake()...)
	sc.send(conv.Client(craft.HTTPRequest("GET", "portal.example.net", "/status?id=42")))
	sc.wait(s.ms(20, 60)).send(conv.Server(craft.HTTPResponse(200, "OK", 1200)))
	sc.send(conv.ClientAck()).wait(s.ms(100, 400)).send(conv.Close()...)
}

func (s *Sim) dhcp() {
	src := craft.Host{MAC: s.phone.MAC, IP: netip.IPv4Unspecified()}
	bc := craft.Host{MAC: craft.Broadcast, IP: netip.MustParseAddr("255.255.255.255")}
	xid := s.rng.Uint32()
	gwbc := craft.Host{MAC: s.gw.MAC, IP: s.gw.IP}
	s.script().send(craft.UDPFrame(src, bc, 68, 67, craft.DHCPDiscover(xid, s.phone.MAC, "Pixel-8", 3))).
		wait(s.ms(2, 8)).send(craft.UDPFrame(gwbc, bc, 67, 68, craft.DHCPDiscover(xid, s.phone.MAC, "Pixel-8", 5)))
}

func (s *Sim) ping() {
	dst := s.ext("1.1.1.1")
	id := uint16(s.rng.Intn(65535))
	sc := s.script()
	for i := uint16(1); i <= 4; i++ {
		data := []byte("abcdefghijklmnopqrstuvwabcdefghi")
		sc.send(craft.ICMPFrame(s.me, dst, 8, id, i, data)).wait(s.ms(8, 20)).send(craft.ICMPFrame(dst, s.me, 0, id, i, data)).wait(time.Second)
	}
}

func (s *Sim) smbToNAS() {
	conv := craft.NewTCPConv(s.me, s.nas, s.port(), 445, s.rng.Uint32(), s.rng.Uint32())
	msg := func(n int) []byte {
		b := make([]byte, 4+n)
		b[2], b[3] = byte(n>>8), byte(n)
		copy(b[4:], "\xfeSMB")
		return b
	}
	sc := s.script()
	sc.send(conv.Handshake()...)
	for i := 0; i < 6; i++ {
		sc.send(conv.Client(msg(120))).wait(s.ms(1, 3)).send(conv.Server(msg(200 + s.rng.Intn(1200))))
	}
	sc.wait(s.ms(100, 500)).send(conv.Close()...)
}

// ---------------- Attacks ----------------

func (s *Sim) startAttacks() {
	beacon := s.ext("203.0.113.66")
	s.every(2, 4.96, 5.04, func() {
		if !s.attacks.Load() {
			return
		}
		sc := s.script()
		conv := craft.NewTCPConv(s.me, beacon, s.port(), 8443, s.rng.Uint32(), s.rng.Uint32())
		sc.send(conv.Handshake()...)
		sc.send(conv.Client(craft.ClientHello("cdn-update.example", nil, 0x0304))).wait(s.ms(40, 60))
		sc.send(conv.Server(craft.ServerHello(0x0304, 0x1302))).send(conv.Client(craft.AppData(180, 7)))
		sc.wait(s.ms(40, 60)).send(conv.Server(craft.AppData(90, 8))).send(conv.Close()...)
	})
	scenarios := []func(){
		s.portScan, s.cleartext, s.dnsTunnel, s.synFlood, s.bruteForce, s.arpSpoof, s.stealthScan,
		s.reverseShell, s.dga, s.pingSweep, s.exfil, s.inboundRDP, s.weakTLS, s.sshOn443, s.largePing, s.icmpFlood,
	}
	s.every(6, 14, 18, func() {
		if !s.attacks.Load() {
			return
		}
		scenarios[s.attackIdx%len(scenarios)]()
		s.attackIdx++
	})
}

func (s *Sim) randomPublic() netip.Addr {
	for {
		a := netip.AddrFrom4([4]byte{byte(11 + s.rng.Intn(212)), byte(s.rng.Intn(256)), byte(s.rng.Intn(256)), byte(1 + s.rng.Intn(254))})
		if netutil.IsExternal(a) {
			return a
		}
	}
}

func (s *Sim) portScan() {
	ports := s.rng.Perm(1024)[:420]
	for _, p := range []int{3306, 3389, 5900, 8080, 8443, 5357} {
		ports = append(ports, p-1)
	}
	open := map[uint16]bool{135: true, 139: true, 445: true, 5357: true}
	sp := uint16(40000 + s.rng.Intn(20000))
	sc := s.script()
	for _, i := range ports {
		port := uint16(i + 1)
		seq := s.rng.Uint32()
		sc.send(craft.TCPFrame(s.attacker, s.me, sp, port, seq, 0, craft.SYN, nil))
		sc.wait(s.ms(0.2, 0.6))
		if open[port] {
			sc.send(craft.TCPFrame(s.me, s.attacker, port, sp, s.rng.Uint32(), seq+1, craft.SYN|craft.ACK, nil))
			sc.send(craft.TCPFrame(s.attacker, s.me, sp, port, seq+1, 0, craft.RST, nil))
		} else {
			sc.send(craft.TCPFrame(s.me, s.attacker, port, sp, 0, seq+1, craft.RST|craft.ACK, nil))
		}
		sc.wait(s.ms(3, 7))
	}
}

func (s *Sim) cleartext() {
	// FTP login to an external server.
	ftp := s.ext("192.0.2.21")
	conv := craft.NewTCPConv(s.me, ftp, s.port(), 21, s.rng.Uint32(), s.rng.Uint32())
	sc := s.script()
	s.dnsLookup(sc, s.me, "ftp.partner-files.example", ftp.IP, 0, 1)
	sc.send(conv.Handshake()...)
	rtt := s.ms(30, 50)
	for _, x := range []struct {
		server bool
		line   string
	}{
		{true, "220 ProFTPD Server (partner-files) ready"}, {false, "USER alice"}, {true, "331 Password required for alice"},
		{false, "PASS Summer2026!"}, {true, "230 User alice logged in"}, {false, "PWD"}, {true, "257 \"/\" is the current directory"},
		{false, "QUIT"}, {true, "221 Goodbye."},
	} {
		if x.server {
			sc.wait(rtt).send(conv.Server([]byte(x.line + "\r\n")))
		} else {
			sc.wait(s.ms(200, 600)).send(conv.Client([]byte(x.line + "\r\n")))
		}
	}
	sc.send(conv.Close()...)

	// HTTP Basic auth to the router's admin page.
	sc2 := s.script().wait(2 * time.Second)
	h := craft.NewTCPConv(s.laptop, s.gw, s.port(), 80, s.rng.Uint32(), s.rng.Uint32())
	sc2.send(h.Handshake()...)
	auth := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin"))
	sc2.send(h.Client(craft.HTTPRequest("GET", "192.168.1.1", "/admin/status.html", auth)))
	sc2.wait(s.ms(3, 8)).send(h.Server(craft.HTTPResponse(200, "OK", 900))).send(h.Close()...)

	// Telnet login to an IP camera.
	sc3 := s.script().wait(4 * time.Second)
	t := craft.NewTCPConv(s.me, s.camera, s.port(), 23, s.rng.Uint32(), s.rng.Uint32())
	sc3.send(t.Handshake()...)
	sc3.wait(s.ms(5, 10)).send(t.Server([]byte("\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27")))
	sc3.wait(s.ms(5, 10)).send(t.Server([]byte("\r\nIPCAM login: ")))
	for _, c := range "root\r\n" {
		sc3.wait(s.ms(80, 200)).send(t.Client([]byte(string(c))))
	}
	sc3.wait(s.ms(5, 10)).send(t.Server([]byte("Password: ")))
	for _, c := range "xc3511\r\n" {
		sc3.wait(s.ms(80, 200)).send(t.Client([]byte(string(c))))
	}
	sc3.wait(s.ms(10, 30)).send(t.Server([]byte("\r\nBusyBox v1.24.1 built-in shell (ash)\r\n# "))).send(t.Close()...)

	// SNMP v2c GET with the default community.
	snmp := []byte{0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', 0xa0, 0x1c, 0x02, 0x04, 0, 0, 0, 1,
		0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00}
	s.script().wait(6 * time.Second).send(craft.UDPFrame(s.laptop, s.printer, s.port(), 161, snmp))
}

func (s *Sim) dnsTunnel() {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	sc := s.script()
	for i := 0; i < 45; i++ {
		a := make([]byte, 30)
		b := make([]byte, 10)
		s.rng.Read(a)
		s.rng.Read(b)
		name := strings.ToLower(enc.EncodeToString(a) + "." + enc.EncodeToString(b) + ".t.sync-cdn.example")
		s.dnsID += 31
		id, cp := s.dnsID, s.port()
		sc.send(craft.UDPFrame(s.laptop, s.gw, cp, 53, craft.DNSQuery(id, name, 16)))
		reply := make([]byte, 60)
		s.rng.Read(reply)
		sc.wait(s.ms(20, 60)).send(craft.UDPFrame(s.gw, s.laptop, 53, cp, craft.DNSResponse(id, name, 16, 0,
			[]craft.RR{{Type: 16, TTL: 0, Text: base64.StdEncoding.EncodeToString(reply)}})))
		sc.wait(s.ms(150, 350))
	}
}

func (s *Sim) synFlood() {
	sc := s.script()
	for i := 0; i < 2400; i++ {
		src := craft.Host{MAC: s.gw.MAC, IP: s.randomPublic()}
		sp, seq := uint16(1024+s.rng.Intn(60000)), s.rng.Uint32()
		sc.send(craft.TCPFrame(src, s.me, sp, 80, seq, 0, craft.SYN, nil))
		if i%2 == 0 {
			sc.send(craft.TCPFrame(s.me, src, 80, sp, s.rng.Uint32(), seq+1, craft.SYN|craft.ACK, nil))
		}
		sc.wait(s.ms(1.2, 2.0))
	}
}

func (s *Sim) bruteForce() {
	atk := s.ext("198.51.100.200")
	sc := s.script()
	for i := 0; i < 24; i++ {
		conv := craft.NewTCPConv(atk, s.me, s.port(), 22, s.rng.Uint32(), s.rng.Uint32())
		sc.send(conv.Handshake()...)
		sc.wait(s.ms(2, 4)).send(conv.Server([]byte("SSH-2.0-OpenSSH_for_Windows_9.5\r\n")))
		sc.wait(s.ms(30, 50)).send(conv.Client([]byte("SSH-2.0-libssh2_1.10.0\r\n")))
		sc.send(conv.Client(make([]byte, 960))).wait(s.ms(2, 4)).send(conv.Server(make([]byte, 1080)))
		sc.wait(s.ms(40, 80)).send(conv.Client(make([]byte, 96))).wait(s.ms(200, 300)).send(conv.Server(make([]byte, 64)))
		sc.send(conv.Close()...)
		sc.wait(s.ms(250, 450))
	}
}

func (s *Sim) arpSpoof() {
	asGW := craft.Host{MAC: s.attacker.MAC, IP: s.gw.IP}
	asMe := craft.Host{MAC: s.attacker.MAC, IP: s.me.IP}
	sc := s.script()
	for i := 0; i < 10; i++ {
		sc.send(craft.ARPFrame(2, asGW, s.me)).send(craft.ARPFrame(2, asMe, s.gw)).wait(time.Second)
	}
}

func (s *Sim) stealthScan() {
	sc := s.script()
	sp := uint16(50000 + s.rng.Intn(10000))
	flags := []uint8{craft.FIN | craft.PSH | craft.URG, 0, craft.FIN, craft.SYN | craft.FIN}
	for i, port := range s.rng.Perm(1000)[:60] {
		sc.send(craft.TCPFrame(s.attacker, s.me, sp, uint16(port+1), s.rng.Uint32(), 0, flags[i%len(flags)], nil))
		sc.wait(s.ms(15, 30))
	}
}

func (s *Sim) reverseShell() {
	c2 := s.ext("203.0.113.99")
	conv := craft.NewTCPConv(s.me, c2, s.port(), 4444, s.rng.Uint32(), s.rng.Uint32())
	sc := s.script()
	sc.send(conv.Handshake()...)
	sc.wait(s.ms(10, 20)).send(conv.Client([]byte("Microsoft Windows [Version 10.0.26300]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\nC:\\Users\\victim>")))
	for _, cmd := range []string{"whoami", "ipconfig /all", "net user", "dir C:\\Users\\victim\\Documents"} {
		sc.wait(s.ms(1500, 2500)).send(conv.Server([]byte(cmd + "\r\n")))
		sc.wait(s.ms(50, 150)).send(conv.Client(make([]byte, 300+s.rng.Intn(1100))))
	}
	sc.wait(time.Second).send(conv.Close()...)
}

func (s *Sim) dga() {
	tlds := []string{"info", "top", "xyz", "biz", "net", "ru"}
	sc := s.script()
	for i := 0; i < 28; i++ {
		b := make([]byte, 10+s.rng.Intn(8))
		for j := range b {
			b[j] = byte('a' + s.rng.Intn(26))
		}
		s.dnsLookup(sc, s.laptop, string(b)+"."+tlds[s.rng.Intn(len(tlds))], netip.Addr{}, 3, 1)
		sc.wait(s.ms(100, 300))
	}
}

func (s *Sim) pingSweep() {
	live := map[byte]craft.Host{1: s.gw, 10: s.nas, 23: s.me, 30: s.camera, 40: s.tv, 52: s.laptop, 60: s.printer, 64: s.phone}
	sc := s.script()
	for i := 1; i < 255; i++ {
		if i == 77 {
			continue
		}
		dst := craft.Host{IP: netip.AddrFrom4([4]byte{192, 168, 1, byte(i)})}
		if h, ok := live[byte(i)]; ok {
			dst = h
		}
		sc.send(craft.ICMPFrame(s.attacker, dst, 8, 0x77, uint16(i), nil))
		if _, ok := live[byte(i)]; ok {
			sc.wait(s.ms(0.5, 2)).send(craft.ICMPFrame(dst, s.attacker, 0, 0x77, uint16(i), nil))
		}
		sc.wait(s.ms(10, 20))
	}
}

func (s *Sim) exfil() {
	dst := s.ext("192.0.2.150")
	sc := s.script()
	s.dnsLookup(sc, s.me, "upload.files-drop.example", dst.IP, 0, 1)
	conv := craft.NewTCPConv(s.me, dst, s.port(), 443, s.rng.Uint32(), s.rng.Uint32())
	sc.send(conv.Handshake()...)
	sc.send(conv.Client(craft.ClientHello("upload.files-drop.example", []string{"h2"}, 0x0304))).wait(s.ms(40, 60))
	sc.send(conv.Server(craft.ServerHello(0x0304, 0x1301)))
	sc.then(func() { s.stream(conv, 26<<20) })
}

// stream uploads n bytes from client to server in callback-sized chunks.
func (s *Sim) stream(conv *craft.TCPConv, n int) {
	var step func()
	left := n
	step = func() {
		sc := s.script()
		for i := 0; i < 128 && left > 0; i++ {
			c := min(left, 1443)
			left -= c
			sc.send(conv.Client(craft.AppData(c, byte(i))))
			if i%2 == 1 {
				sc.send(conv.ServerAck())
			}
			sc.wait(s.ms(0.3, 0.6))
		}
		if left > 0 {
			sc.then(step)
		} else {
			sc.send(conv.Close()...)
		}
	}
	step()
}

func (s *Sim) inboundRDP() {
	atk := s.ext("203.0.113.200")
	conv := craft.NewTCPConv(atk, s.me, s.port(), 3389, s.rng.Uint32(), s.rng.Uint32())
	sc := s.script()
	sc.send(conv.Handshake()...)
	sc.send(conv.Client([]byte("\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00")))
	sc.wait(s.ms(2, 4)).send(conv.Server([]byte("\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x1f\x08\x00\x02\x00\x00\x00")))
	sc.send(conv.Client(make([]byte, 400))).wait(s.ms(2, 4)).send(conv.Server(make([]byte, 1200))).wait(time.Second).send(conv.Close()...)
}

func (s *Sim) weakTLS() {
	srv := s.ext("198.51.100.45")
	sc := s.script()
	s.dnsLookup(sc, s.me, "legacy.intranet-portal.example", srv.IP, 0, 1)
	s.tlsSession(sc, s.me, srv, 443, "legacy.intranet-portal.example", 0x0301, 2, 8000)
}

func (s *Sim) sshOn443() {
	srv := s.ext("203.0.113.10")
	conv := craft.NewTCPConv(s.me, srv, s.port(), 443, s.rng.Uint32(), s.rng.Uint32())
	sc := s.script()
	sc.send(conv.Handshake()...)
	sc.wait(s.ms(30, 50)).send(conv.Server([]byte("SSH-2.0-OpenSSH_8.4p1 Debian-5\r\n")))
	sc.send(conv.Client([]byte("SSH-2.0-PuTTY_Release_0.81\r\n")))
	for i := 0; i < 12; i++ {
		sc.wait(s.ms(100, 400)).send(conv.Client(make([]byte, 52))).wait(s.ms(30, 50)).send(conv.Server(make([]byte, 52+s.rng.Intn(600))))
	}
	sc.send(conv.Close()...)
}

func (s *Sim) largePing() {
	dst := s.ext("198.51.100.77")
	data := make([]byte, 1400)
	for i := range data {
		data[i] = byte('A' + i%26)
	}
	sc := s.script()
	for i := uint16(1); i <= 12; i++ {
		sc.send(craft.ICMPFrame(s.laptop, dst, 8, 0x4242, i, data)).wait(s.ms(30, 60)).send(craft.ICMPFrame(dst, s.laptop, 0, 0x4242, i, data)).wait(s.ms(300, 600))
	}
}

func (s *Sim) icmpFlood() {
	sc := s.script()
	for i := 0; i < 450; i++ {
		sc.send(craft.ICMPFrame(s.attacker, s.me, 8, 0x0f0f, uint16(i), make([]byte, 56)))
		if i%3 == 0 {
			sc.send(craft.ICMPFrame(s.me, s.attacker, 0, 0x0f0f, uint16(i), make([]byte, 56)))
		}
		sc.wait(s.ms(4, 9))
	}
}
