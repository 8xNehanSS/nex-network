package detect

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"nexnetwork/internal/decode"
	"nexnetwork/internal/flow"
	"nexnetwork/internal/netutil"
)

func newDetectors() []detector {
	return []detector{
		&scanDetector{}, &sweepDetector{}, &flagDetector{}, &synFloodDetector{}, &icmpDetector{},
		&bruteDetector{}, &credDetector{}, &insecureDetector{}, &portDetector{}, &dnsDetector{},
		&dgaDetector{}, &beaconDetector{}, &exfilDetector{}, &arpDetector{}, &blockDetector{},
		&mismatchDetector{}, &tlsDetector{}, &inboundDetector{},
	}
}

type pair struct{ a, b netip.Addr }

func flowID(f *flow.Flow) uint64 {
	if f == nil {
		return 0
	}
	return f.ID
}

func probeTarget(a netip.Addr) bool {
	s := netutil.Classify(a)
	return s != netutil.ScopeMulticast && s != netutil.ScopeBroadcast && s != netutil.ScopeUnknown
}

func isSynOnly(p *decode.Packet) bool {
	return p.IsTCP() && p.TCPFlags&decode.SYN != 0 && p.TCPFlags&(decode.ACK|decode.RST|decode.FIN) == 0
}

func stealthName(fl uint8) string {
	switch {
	case fl == 0:
		return "NULL"
	case fl&(decode.FIN|decode.PSH|decode.URG) == decode.FIN|decode.PSH|decode.URG && fl&decode.ACK == 0:
		return "XMAS"
	case fl&decode.SYN != 0 && fl&decode.FIN != 0:
		return "SYN+FIN"
	case fl&decode.SYN != 0 && fl&decode.RST != 0:
		return "SYN+RST"
	case fl&decode.FIN != 0 && fl&decode.ACK == 0:
		return "FIN"
	}
	return ""
}

func joinPorts(ps []uint16, total int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = fmt.Sprint(p)
	}
	out := strings.Join(s, ", ")
	if total > len(ps) {
		out += fmt.Sprintf(" … (+%d more)", total-len(ps))
	}
	return out
}

// ---- Port scan ----

type scanState struct {
	ports map[uint16]time.Time
	proto string
}

type scanDetector struct{ m map[pair]*scanState }

func (d *scanDetector) reset() { d.m = nil }

func (d *scanDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if !e.on("port-scan") || !p.Src.IsValid() {
		return
	}
	probe := false
	switch p.Transport {
	case "TCP":
		probe = isSynOnly(p) || stealthName(p.TCPFlags) != ""
	case "UDP":
		probe = isNew && fromClient
	}
	if !probe || !probeTarget(p.Dst) {
		return
	}
	if d.m == nil {
		d.m = map[pair]*scanState{}
	}
	k := pair{p.Src, p.Dst}
	st := d.m[k]
	if st == nil {
		st = &scanState{ports: map[uint16]time.Time{}, proto: p.Transport}
		d.m[k] = st
	}
	st.ports[p.DstPort] = p.TS
	n, th := len(st.ports), int(e.val("portscan.ports"))
	if n < th || !e.allow("ps|"+k.a.String()+k.b.String(), p.TS, 10*time.Second) {
		return
	}
	sev := Medium
	if n >= th*5 {
		sev = High
	}
	src, dst := p.Src.String(), p.Dst.String()
	e.raise("port-scan", sev, src, dst,
		fmt.Sprintf("Port scan of %s by %s", dst, src),
		fmt.Sprintf("%s probed %d distinct %s ports on %s within 60 seconds.", src, n, st.proto, dst),
		"ports: "+joinPorts(sortedPorts(st.ports, 30), n), p.TS, flowID(f))
}

func (d *scanDetector) tick(e *Engine, now time.Time) {
	for k, st := range d.m {
		for port, t := range st.ports {
			if now.Sub(t) > time.Minute {
				delete(st.ports, port)
			}
		}
		if len(st.ports) == 0 {
			delete(d.m, k)
		}
	}
}

// ---- Host sweep ----

type sweepKey struct {
	src  netip.Addr
	kind string
}

type sweepDetector struct {
	m map[sweepKey]map[netip.Addr]time.Time
}

func (d *sweepDetector) reset() { d.m = nil }

var sweepSkipPorts = map[uint16]bool{80: true, 443: true, 8080: true, 8443: true, 53: true, 853: true}

func (d *sweepDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if !e.on("host-sweep") {
		return
	}
	var src, target netip.Addr
	kind := ""
	th := int(e.val("sweep.hosts"))
	switch {
	case p.ARP != nil && p.ARP.Op == 1 && !p.ARP.SenderIP.IsUnspecified() && p.ARP.SenderIP != p.ARP.TargetIP:
		src, target, kind = p.ARP.SenderIP, p.ARP.TargetIP, "ARP requests"
		th *= 2
	case p.Transport == "ICMP" && p.ICMPType == 8, p.Transport == "ICMPv6" && p.ICMPType == 128:
		src, target, kind = p.Src, p.Dst, "ICMP echo requests"
	case isSynOnly(p) && !sweepSkipPorts[p.DstPort]:
		src, target, kind = p.Src, p.Dst, fmt.Sprintf("TCP SYNs to port %d", p.DstPort)
	default:
		return
	}
	if !probeTarget(target) {
		return
	}
	if d.m == nil {
		d.m = map[sweepKey]map[netip.Addr]time.Time{}
	}
	k := sweepKey{src, kind}
	hosts := d.m[k]
	if hosts == nil {
		hosts = map[netip.Addr]time.Time{}
		d.m[k] = hosts
	}
	hosts[target] = p.TS
	n := len(hosts)
	if n < th || !e.allow("sw|"+src.String()+kind, p.TS, 10*time.Second) {
		return
	}
	sample := make([]string, 0, 12)
	for h := range hosts {
		if len(sample) == 12 {
			break
		}
		sample = append(sample, h.String())
	}
	e.raise("host-sweep", Medium, src.String(), "",
		fmt.Sprintf("Host sweep by %s (%s)", src, kind),
		fmt.Sprintf("%s sent %s to %d different hosts within 60 seconds.", src, kind, n),
		"targets include: "+strings.Join(sample, ", "), p.TS, flowID(f))
}

func (d *sweepDetector) tick(e *Engine, now time.Time) {
	for k, hosts := range d.m {
		for h, t := range hosts {
			if now.Sub(t) > time.Minute {
				delete(hosts, h)
			}
		}
		if len(hosts) == 0 {
			delete(d.m, k)
		}
	}
}

// ---- Abnormal TCP flags ----

type flagDetector struct{}

func (d *flagDetector) reset()                  {}
func (d *flagDetector) tick(*Engine, time.Time) {}

func (d *flagDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if !p.IsTCP() || p.Malformed {
		return
	}
	name := stealthName(p.TCPFlags)
	if name == "" || !e.allow("sf|"+p.Src.String()+"|"+p.Dst.String(), p.TS, 5*time.Second) {
		return
	}
	src, dst := p.Src.String(), p.Dst.String()
	e.raise("stealth-scan", Medium, src, dst,
		fmt.Sprintf("%s scan packets from %s", name, src),
		fmt.Sprintf("%s sent TCP segments with an invalid %s flag combination to %s. Legitimate TCP stacks never send these; scanners use them to slip past stateless filters and fingerprint operating systems.", src, name, dst),
		fmt.Sprintf("%s probe → port %d", name, p.DstPort), p.TS, flowID(f))
}

// ---- SYN flood ----

type synWindow struct {
	start time.Time
	syns  int
	flows []*flow.Flow
	srcs  map[netip.Addr]struct{}
}

type synFloodDetector struct{ m map[netip.AddrPort]*synWindow }

func (d *synFloodDetector) reset() { d.m = nil }

func (d *synFloodDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if !isSynOnly(p) || !e.on("syn-flood") {
		return
	}
	if d.m == nil {
		d.m = map[netip.AddrPort]*synWindow{}
	}
	k := netip.AddrPortFrom(p.Dst, p.DstPort)
	w := d.m[k]
	if w != nil && p.TS.Sub(w.start) > 5*time.Second {
		d.evaluate(e, k, w, p.TS)
		w = nil
	}
	if w == nil {
		w = &synWindow{start: p.TS, srcs: map[netip.Addr]struct{}{}}
		d.m[k] = w
	}
	w.syns++
	if isNew && f != nil && len(w.flows) < 8192 {
		w.flows = append(w.flows, f)
	}
	if len(w.srcs) < 8192 {
		w.srcs[p.Src] = struct{}{}
	}
}

func (d *synFloodDetector) evaluate(e *Engine, k netip.AddrPort, w *synWindow, now time.Time) {
	if float64(w.syns) < e.val("synflood.syns") || len(w.flows) == 0 {
		return
	}
	done := 0
	for _, f := range w.flows {
		if f.HandshakeDone {
			done++
		}
	}
	ratio := float64(done) / float64(len(w.flows))
	if ratio >= 0.25 {
		return
	}
	src := "multiple sources"
	if len(w.srcs) == 1 {
		for s := range w.srcs {
			src = s.String()
		}
	}
	sev := High
	if len(w.srcs) > 50 {
		sev = Critical
	}
	e.raise("syn-flood", sev, src, k.String(),
		fmt.Sprintf("SYN flood against %s", k),
		fmt.Sprintf("%s received %d SYNs in 5 seconds from %d source address(es); only %.0f%% of handshakes completed.", k, w.syns, len(w.srcs), ratio*100),
		fmt.Sprintf("%d SYN / 5 s, %d sources, %.0f%% completed", w.syns, len(w.srcs), ratio*100), now, 0)
}

func (d *synFloodDetector) tick(e *Engine, now time.Time) {
	for k, w := range d.m {
		if now.Sub(w.start) > 5*time.Second {
			d.evaluate(e, k, w, now)
			delete(d.m, k)
		}
	}
}

// ---- ICMP flood / oversized ICMP ----

type countWindow struct {
	start time.Time
	n     int
}

type icmpDetector struct{ m map[pair]*countWindow }

func (d *icmpDetector) reset() { d.m = nil }

func (d *icmpDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	echo := p.Transport == "ICMP" && p.ICMPType == 8 || p.Transport == "ICMPv6" && p.ICMPType == 128
	if !echo {
		return
	}
	k := pair{p.Src, p.Dst}
	src, dst := p.Src.String(), p.Dst.String()
	if float64(p.PayLen) >= e.val("icmp.large") && e.allow("il|"+src+dst, p.TS, time.Minute) {
		e.raise("icmp-large", Low, src, dst,
			fmt.Sprintf("Oversized ICMP echo from %s", src),
			fmt.Sprintf("%s sent ICMP echo requests carrying %d bytes of data to %s. Typical pings carry 32–64 bytes.", src, p.PayLen, dst),
			fmt.Sprintf("payload %d bytes", p.PayLen), p.TS, flowID(f))
	}
	if !e.on("icmp-flood") {
		return
	}
	if d.m == nil {
		d.m = map[pair]*countWindow{}
	}
	w := d.m[k]
	if w == nil || p.TS.Sub(w.start) > 5*time.Second {
		w = &countWindow{start: p.TS}
		d.m[k] = w
	}
	w.n++
	if float64(w.n) >= e.val("icmpflood.echos") && e.allow("if|"+src+dst, p.TS, 10*time.Second) {
		e.raise("icmp-flood", Medium, src, dst,
			fmt.Sprintf("ICMP flood from %s to %s", src, dst),
			fmt.Sprintf("%s sent %d ICMP echo requests to %s within 5 seconds.", src, w.n, dst),
			fmt.Sprintf("%d echo requests / 5 s", w.n), p.TS, flowID(f))
	}
}

func (d *icmpDetector) tick(e *Engine, now time.Time) {
	for k, w := range d.m {
		if now.Sub(w.start) > 10*time.Second {
			delete(d.m, k)
		}
	}
}

// ---- Brute force ----

var authPorts = map[uint16]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 445: "SMB",
	587: "SMTP", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
	5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6379: "Redis", 27017: "MongoDB",
}

type bruteDetector struct{ m map[string][]time.Time }

func (d *bruteDetector) reset() { d.m = nil }

func (d *bruteDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	svc, ok := authPorts[p.DstPort]
	if !ok || !isNew || !isSynOnly(p) || !e.on("brute-force") {
		return
	}
	if d.m == nil {
		d.m = map[string][]time.Time{}
	}
	src, dst := p.Src.String(), netip.AddrPortFrom(p.Dst, p.DstPort).String()
	k := src + "|" + dst
	ts := append(d.m[k], p.TS)
	for len(ts) > 0 && p.TS.Sub(ts[0]) > time.Minute {
		ts = ts[1:]
	}
	d.m[k] = ts
	if float64(len(ts)) < e.val("brute.attempts") || !e.allow("bf|"+k, p.TS, 15*time.Second) {
		return
	}
	e.raise("brute-force", High, src, dst,
		fmt.Sprintf("Possible %s brute force against %s", svc, dst),
		fmt.Sprintf("%s opened %d connections to the %s service on %s within 60 seconds, consistent with password guessing.", src, len(ts), svc, dst),
		fmt.Sprintf("%d %s connection attempts / 60 s", len(ts), svc), p.TS, flowID(f))
}

func (d *bruteDetector) tick(e *Engine, now time.Time) {
	for k, ts := range d.m {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > time.Minute {
			delete(d.m, k)
		}
	}
}

// ---- Cleartext credentials ----

type credDetector struct{}

func (d *credDetector) reset()                  {}
func (d *credDetector) tick(*Engine, time.Time) {}

func (d *credDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	c := p.Cred
	if c == nil || !c.Secret {
		return
	}
	user := c.User
	if user == "" && f != nil {
		user = f.CredUser
	}
	if f != nil {
		f.Tag("cleartext-credentials")
	}
	src, dst := p.Src.String(), netip.AddrPortFrom(p.Dst, p.DstPort).String()
	if c.Proto == "SNMP" {
		e.raise("cleartext-creds", Medium, src, dst,
			fmt.Sprintf("SNMP community string sent in cleartext to %s", dst),
			fmt.Sprintf("%s used SNMP v1/v2c with community %q. Community strings act as passwords and are readable by anyone on the path.", src, user),
			"community="+user, p.TS, flowID(f))
		return
	}
	ev := "password redacted"
	if user != "" {
		ev = fmt.Sprintf("user=%q, password redacted", user)
	}
	e.raise("cleartext-creds", High, src, dst,
		fmt.Sprintf("Cleartext %s credentials sent to %s", c.Proto, dst),
		fmt.Sprintf("%s sent a %s password%s without encryption. Anyone able to observe this network path can read it.", src, c.Proto, userSuffix(user)),
		ev, p.TS, flowID(f))
}

func userSuffix(u string) string {
	if u == "" {
		return ""
	}
	return fmt.Sprintf(" for user %q", u)
}

// ---- Insecure protocols ----

var insecureApps = map[string]string{"Telnet": "Telnet", "FTP": "FTP", "TFTP": "TFTP", "Rlogin": "rlogin", "RSH": "rsh"}

type insecureDetector struct{}

func (d *insecureDetector) reset()                  {}
func (d *insecureDetector) tick(*Engine, time.Time) {}

func (d *insecureDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	name, ok := insecureApps[p.App]
	if !ok || f == nil || f.HasTag("insecure-protocol") || p.PayLen <= 0 {
		return
	}
	f.Tag("insecure-protocol")
	src, dst := f.Client.Addr().String(), f.Server.String()
	e.raise("insecure-proto", Low, src, dst,
		fmt.Sprintf("Unencrypted %s session with %s", name, dst),
		fmt.Sprintf("%s used %s with %s. Everything in the session, including any log-in, travels in cleartext.", src, name, dst),
		"", p.TS, f.ID)
}

// ---- Suspicious ports ----

type portInfo struct {
	sev Severity
	why string
}

var suspiciousPorts = map[uint16]portInfo{
	4444:  {High, "Metasploit default reverse-shell handler"},
	4445:  {Medium, "common Metasploit alternate handler"},
	31337: {High, "Back Orifice / 'eleet' backdoor"},
	12345: {High, "NetBus trojan"},
	12346: {High, "NetBus trojan"},
	27374: {High, "SubSeven trojan"},
	50050: {High, "Cobalt Strike team server default"},
	1337:  {Medium, "commonly used backdoor port"},
	6666:  {Medium, "IRC, frequently used for botnet C2"},
	6667:  {Medium, "IRC, frequently used for botnet C2"},
	6668:  {Medium, "IRC, frequently used for botnet C2"},
	6669:  {Medium, "IRC, frequently used for botnet C2"},
	6697:  {Medium, "IRC over TLS, frequently used for botnet C2"},
	3127:  {Medium, "MyDoom backdoor"},
	2745:  {Medium, "Bagle backdoor"},
	4899:  {Medium, "Radmin remote administration"},
	3333:  {Medium, "Stratum cryptocurrency-mining pool"},
	14444: {Medium, "Stratum cryptocurrency-mining pool"},
	5555:  {Medium, "Android Debug Bridge / common RAT port"},
	9001:  {Low, "Tor relay (ORPort)"},
	9030:  {Low, "Tor directory port"},
	9050:  {Low, "Tor SOCKS proxy"},
	9150:  {Low, "Tor Browser SOCKS proxy"},
	5938:  {Low, "TeamViewer remote access"},
}

type portDetector struct{}

func (d *portDetector) reset()                  {}
func (d *portDetector) tick(*Engine, time.Time) {}

func (d *portDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if f == nil || f.HasTag("suspicious-port") || (f.Transport != "TCP" && f.Transport != "UDP") {
		return
	}
	port := f.Server.Port()
	info, ok := suspiciousPorts[port]
	if !ok {
		return
	}
	outbound := e.IsLocal(f.Client.Addr()) && netutil.IsExternal(f.Server.Addr())
	trigger := false
	switch f.Transport {
	case "TCP":
		// Outbound attempts count immediately; others only once the port answered.
		trigger = outbound && isSynOnly(p) || f.SawSYNACK
	case "UDP":
		trigger = isNew && fromClient
	}
	if !trigger {
		return
	}
	f.Tag("suspicious-port")
	src, dst := f.Client.Addr().String(), f.Server.String()
	state := "connected"
	if !f.SawSYNACK && f.Transport == "TCP" {
		state = "attempted to connect"
	}
	e.raise("suspicious-port", info.sev, src, dst,
		fmt.Sprintf("Connection to suspicious port %d on %s", port, f.Server.Addr()),
		fmt.Sprintf("%s %s to %s over %s. Port %d is associated with %s.", src, state, dst, f.Transport, port, info.why),
		info.why, p.TS, f.ID)
}

// ---- DNS tunnelling ----

type dnsKey struct {
	client netip.Addr
	domain string
}

type dnsState struct {
	susp []time.Time
	subs map[string]time.Time
	last time.Time
}

type dnsDetector struct {
	m   map[dnsKey]*dnsState
	txt map[netip.Addr][]time.Time
}

func (d *dnsDetector) reset() { d.m, d.txt = nil, nil }

func longestLabel(s string) int {
	n := 0
	for _, l := range strings.Split(s, ".") {
		n = max(n, len(l))
	}
	return n
}

func (d *dnsDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if p.DNS == nil || p.DNS.Response || p.App != "DNS" || !e.on("dns-tunnel") {
		return
	}
	if d.m == nil {
		d.m = map[dnsKey]*dnsState{}
		d.txt = map[netip.Addr][]time.Time{}
	}
	for _, q := range p.DNS.Questions {
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		if strings.HasSuffix(name, ".arpa") || !strings.Contains(name, ".") {
			continue
		}
		if q.Type == 16 || q.Type == 10 {
			ts := append(d.txt[p.Src], p.TS)
			for len(ts) > 0 && p.TS.Sub(ts[0]) > time.Minute {
				ts = ts[1:]
			}
			d.txt[p.Src] = ts
			if len(ts) >= 30 && e.allow("txt|"+p.Src.String(), p.TS, 30*time.Second) {
				e.raise("dns-tunnel", Medium, p.Src.String(), "",
					fmt.Sprintf("High volume of DNS TXT queries from %s", p.Src),
					fmt.Sprintf("%s sent %d TXT/NULL queries in 60 seconds. TXT records are the usual carrier for DNS tunnel downstream data.", p.Src, len(ts)),
					name, p.TS, flowID(f))
			}
		}
		reg := netutil.RegisteredDomain(name)
		sub := strings.TrimSuffix(strings.TrimSuffix(name, reg), ".")
		if sub == "" {
			continue
		}
		k := dnsKey{p.Src, reg}
		st := d.m[k]
		if st == nil {
			st = &dnsState{subs: map[string]time.Time{}}
			d.m[k] = st
		}
		st.last = p.TS
		if len(st.subs) < 5000 {
			st.subs[sub] = p.TS
		}
		label := longestLabel(sub)
		ent := netutil.Entropy(strings.ReplaceAll(sub, ".", ""))
		lim := int(e.val("dns.label"))
		if (label >= lim || len(sub) >= 2*lim) && ent >= e.val("dns.entropy") {
			st.susp = append(st.susp, p.TS)
			for len(st.susp) > 0 && p.TS.Sub(st.susp[0]) > time.Minute {
				st.susp = st.susp[1:]
			}
			if float64(len(st.susp)) >= e.val("dns.queries") && e.allow("dt|"+p.Src.String()+reg, p.TS, 15*time.Second) {
				shown := name
				if len(shown) > 90 {
					shown = shown[:90] + "…"
				}
				e.raise("dns-tunnel", High, p.Src.String(), reg,
					fmt.Sprintf("Possible DNS tunnelling via %s", reg),
					fmt.Sprintf("%s sent %d queries with long, high-entropy subdomains under %s within 60 seconds (longest label %d chars, entropy %.2f bits/char). This is how tools like iodine and dnscat2 encode data in DNS.", p.Src, len(st.susp), reg, label, ent),
					shown, p.TS, flowID(f))
			}
		} else if len(st.subs) >= 150 && e.allow("ds|"+p.Src.String()+reg, p.TS, time.Minute) {
			e.raise("dns-tunnel", Medium, p.Src.String(), reg,
				fmt.Sprintf("Unusual number of unique subdomains of %s", reg),
				fmt.Sprintf("%s looked up %d different subdomains of %s within a few minutes.", p.Src, len(st.subs), reg),
				name, p.TS, flowID(f))
		}
	}
}

func (d *dnsDetector) tick(e *Engine, now time.Time) {
	for k, st := range d.m {
		if now.Sub(st.last) > 2*time.Minute {
			delete(d.m, k)
			continue
		}
		for s, t := range st.subs {
			if now.Sub(t) > 2*time.Minute {
				delete(st.subs, s)
			}
		}
	}
	for k, ts := range d.txt {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > time.Minute {
			delete(d.txt, k)
		}
	}
}

// ---- NXDOMAIN bursts (DGA) ----

type dgaDetector struct {
	m map[netip.Addr]map[string]time.Time
}

func (d *dgaDetector) reset() { d.m = nil }

var localSuffixes = []string{".local", ".lan", ".home", ".arpa", ".internal", ".localdomain", ".corp", ".home.arpa"}

func (d *dgaDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if p.DNS == nil || !p.DNS.Response || p.DNS.RCode != 3 || p.App != "DNS" || !e.on("dga") {
		return
	}
	if d.m == nil {
		d.m = map[netip.Addr]map[string]time.Time{}
	}
	client := p.Dst
	for _, q := range p.DNS.Questions {
		name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		if !strings.Contains(name, ".") || strings.HasPrefix(name, "wpad.") {
			continue
		}
		skip := false
		for _, s := range localSuffixes {
			if strings.HasSuffix(name, s) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		st := d.m[client]
		if st == nil {
			st = map[string]time.Time{}
			d.m[client] = st
		}
		st[netutil.RegisteredDomain(name)] = p.TS
		if float64(len(st)) >= e.val("dga.nx") && e.allow("dga|"+client.String(), p.TS, 30*time.Second) {
			var sample []string
			for n := range st {
				if len(sample) == 8 {
					break
				}
				sample = append(sample, n)
			}
			e.raise("dga", Medium, client.String(), "",
				fmt.Sprintf("Burst of failed lookups (NXDOMAIN) from %s", client),
				fmt.Sprintf("%s received 'no such name' answers for %d distinct domains within 60 seconds, typical of malware cycling through algorithmically generated C2 domains.", client, len(st)),
				"e.g. "+strings.Join(sample, ", "), p.TS, flowID(f))
		}
	}
}

func (d *dgaDetector) tick(e *Engine, now time.Time) {
	for c, st := range d.m {
		for n, t := range st {
			if now.Sub(t) > time.Minute {
				delete(st, n)
			}
		}
		if len(st) == 0 {
			delete(d.m, c)
		}
	}
}

// ---- Beaconing ----

type beaconKey struct {
	client, server netip.Addr
	port           uint16
	proto          uint8
}

type beaconDetector struct{ m map[beaconKey][]time.Time }

func (d *beaconDetector) reset() { d.m = nil }

var beaconSkipPorts = map[uint16]bool{53: true, 123: true, 5353: true, 1900: true, 137: true, 138: true, 67: true, 68: true, 5355: true, 3702: true}

func (d *beaconDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if f == nil || !isNew || !fromClient || !e.on("beaconing") {
		return
	}
	if p.IsTCP() && !isSynOnly(p) {
		return
	}
	if !netutil.IsExternal(f.Server.Addr()) || beaconSkipPorts[f.Server.Port()] {
		return
	}
	if d.m == nil {
		d.m = map[beaconKey][]time.Time{}
	}
	k := beaconKey{f.Client.Addr(), f.Server.Addr(), f.Server.Port(), f.Proto}
	ts := append(d.m[k], p.TS)
	if len(ts) > 32 {
		ts = ts[len(ts)-32:]
	}
	d.m[k] = ts
	n := int(e.val("beacon.samples"))
	if len(ts) < n {
		return
	}
	win := ts[len(ts)-n:]
	var sum float64
	iv := make([]float64, 0, n-1)
	for i := 1; i < len(win); i++ {
		x := win[i].Sub(win[i-1]).Seconds()
		iv = append(iv, x)
		sum += x
	}
	mean := sum / float64(len(iv))
	if mean < 1 || mean > 7200 {
		return
	}
	var ss float64
	for _, x := range iv {
		ss += (x - mean) * (x - mean)
	}
	sd := math.Sqrt(ss / float64(len(iv)))
	cv := sd / mean * 100
	if cv > e.val("beacon.jitter") || !e.allow(fmt.Sprintf("bc|%v", k), p.TS, time.Minute) {
		return
	}
	dst := netip.AddrPortFrom(k.server, k.port).String()
	host := ""
	if f.Host != "" {
		host = " (" + f.Host + ")"
	}
	e.raise("beaconing", Medium, k.client.String(), dst,
		fmt.Sprintf("Periodic beaconing to %s%s every ~%.0fs", dst, host, mean),
		fmt.Sprintf("%s opened %d new connections to %s%s at a regular interval of %.1f s (jitter %.1f%%). Highly regular check-ins are characteristic of C2 implants; software updaters can also behave this way.", k.client, len(ts), dst, host, mean, cv),
		fmt.Sprintf("interval %.1fs ± %.2fs over %d connections", mean, sd, n), p.TS, f.ID)
}

func (d *beaconDetector) tick(e *Engine, now time.Time) {
	for k, ts := range d.m {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) > 2*time.Hour {
			delete(d.m, k)
		}
	}
}

// ---- Exfiltration ----

type exfilWindow struct {
	start   time.Time
	out, in uint64
}

type exfilDetector struct{ m map[pair]*exfilWindow }

func (d *exfilDetector) reset() { d.m = nil }

func (d *exfilDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if f == nil || !e.on("exfiltration") {
		return
	}
	var k pair
	outbound := false
	switch {
	case e.IsLocal(p.Src) && netutil.IsExternal(p.Dst):
		k, outbound = pair{p.Src, p.Dst}, true
	case e.IsLocal(p.Dst) && netutil.IsExternal(p.Src):
		k = pair{p.Dst, p.Src}
	default:
		return
	}
	if d.m == nil {
		d.m = map[pair]*exfilWindow{}
	}
	w := d.m[k]
	if w == nil || p.TS.Sub(w.start) > 10*time.Minute {
		w = &exfilWindow{start: p.TS}
		d.m[k] = w
	}
	if !outbound {
		w.in += uint64(p.WireLen)
		return
	}
	w.out += uint64(p.WireLen)
	th := e.val("exfil.mb") * (1 << 20)
	if float64(w.out) < th || float64(w.out) < e.val("exfil.ratio")*float64(w.in) {
		return
	}
	if !e.allow("ex|"+k.a.String()+k.b.String(), p.TS, 30*time.Second) {
		return
	}
	sev := Medium
	if float64(w.out) >= 4*th {
		sev = High
	}
	ratio := "∞"
	if w.in > 0 {
		ratio = fmt.Sprintf("%.0f", float64(w.out)/float64(w.in))
	}
	host := ""
	if f.Host != "" {
		host = " (" + f.Host + ")"
	}
	e.raise("exfiltration", sev, k.a.String(), k.b.String()+host,
		fmt.Sprintf("Large outbound transfer to %s%s", k.b, host),
		fmt.Sprintf("%s sent %s to external host %s%s in %s while receiving %s (ratio %s:1).", k.a, netutil.Bytes(w.out), k.b, host, p.TS.Sub(w.start).Round(time.Second), netutil.Bytes(w.in), ratio),
		fmt.Sprintf("%s out / %s in", netutil.Bytes(w.out), netutil.Bytes(w.in)), p.TS, f.ID)
}

func (d *exfilDetector) tick(e *Engine, now time.Time) {
	for k, w := range d.m {
		if now.Sub(w.start) > 10*time.Minute {
			delete(d.m, k)
		}
	}
}

// ---- ARP spoofing ----

type arpEntry struct {
	mac  [6]byte
	orig [6]byte // first MAC seen for the IP; the legitimate owner re-asserting is not an alert
	ts   time.Time
}

type arpDetector struct {
	ipmac  map[netip.Addr]arpEntry
	macips map[[6]byte]map[netip.Addr]time.Time
}

func (d *arpDetector) reset() { d.ipmac, d.macips = nil, nil }

func (d *arpDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	a := p.ARP
	if a == nil || a.SenderIP.IsUnspecified() || a.SenderMAC == [6]byte{} || !e.on("arp-spoof") {
		return
	}
	if d.ipmac == nil {
		d.ipmac = map[netip.Addr]arpEntry{}
		d.macips = map[[6]byte]map[netip.Addr]time.Time{}
	}
	ips := d.macips[a.SenderMAC]
	if ips == nil {
		ips = map[netip.Addr]time.Time{}
		d.macips[a.SenderMAC] = ips
	}
	ips[a.SenderIP] = p.TS
	newMAC := decode.MACString(a.SenderMAC)
	old, known := d.ipmac[a.SenderIP]
	if known && old.mac != a.SenderMAC && a.SenderMAC != old.orig && p.TS.Sub(old.ts) < 30*time.Minute {
		var others []string
		for ip := range ips {
			if ip != a.SenderIP {
				others = append(others, ip.String())
			}
		}
		sev := Medium
		desc := fmt.Sprintf("The MAC address for %s changed from %s to %s.", a.SenderIP, decode.MACString(old.mac), newMAC)
		if len(others) > 0 {
			sev = High
			desc += fmt.Sprintf(" %s also answers for %s, so it is most likely impersonating %s to intercept traffic (man-in-the-middle).", newMAC, strings.Join(others, ", "), a.SenderIP)
		} else {
			desc += " This can be a legitimate NIC/DHCP change, or the start of ARP cache poisoning."
		}
		e.raise("arp-spoof", sev, newMAC, a.SenderIP.String(),
			fmt.Sprintf("ARP spoofing: %s claimed by %s", a.SenderIP, newMAC), desc,
			fmt.Sprintf("%s: %s → %s", a.SenderIP, decode.MACString(old.mac), newMAC), p.TS, 0)
	}
	orig := a.SenderMAC
	if known {
		orig = old.orig
	}
	d.ipmac[a.SenderIP] = arpEntry{mac: a.SenderMAC, orig: orig, ts: p.TS}
	if a.Op == 2 && len(ips) >= 4 && e.allow("am|"+newMAC, p.TS, time.Minute) {
		var all []string
		for ip := range ips {
			all = append(all, ip.String())
		}
		e.raise("arp-spoof", Medium, newMAC, "",
			fmt.Sprintf("One MAC address (%s) claims %d IP addresses", newMAC, len(ips)),
			fmt.Sprintf("%s sent ARP replies for %d different IP addresses. Outside of routers using proxy ARP this indicates ARP poisoning.", newMAC, len(ips)),
			strings.Join(all, ", "), p.TS, 0)
	}
}

func (d *arpDetector) tick(e *Engine, now time.Time) {
	for mac, ips := range d.macips {
		for ip, t := range ips {
			if now.Sub(t) > 10*time.Minute {
				delete(ips, ip)
			}
		}
		if len(ips) == 0 {
			delete(d.macips, mac)
		}
	}
}

// ---- Blocklist ----

type blockDetector struct{}

func (d *blockDetector) reset()                  {}
func (d *blockDetector) tick(*Engine, time.Time) {}

func (d *blockDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	bl := e.Blocklist
	if bl == nil || bl.Len() == 0 {
		return
	}
	if isNew && f != nil {
		for _, a := range []netip.Addr{f.Server.Addr(), f.Client.Addr()} {
			if bl.MatchAddr(a) {
				other := f.Client.Addr()
				if other == a {
					other = f.Server.Addr()
				}
				e.raise("blocklist", High, other.String(), a.String(),
					fmt.Sprintf("Traffic with blocklisted address %s", a),
					fmt.Sprintf("%s exchanged traffic with %s, which is on your blocklist.", other, a),
					fmt.Sprintf("%s %s to %s", f.Transport, f.Client, f.Server), p.TS, f.ID)
			}
		}
	}
	check := func(name, how string) {
		if m, ok := bl.MatchDomain(name); ok {
			// Keyed on the blocklist entry: a tunnel through one listed
			// domain uses endless subdomains but is one finding.
			e.raise("blocklist", High, p.Src.String(), m,
				fmt.Sprintf("Contact with blocklisted domain %s", m),
				fmt.Sprintf("%s looked up or connected to names under %s, which is on your blocklist.", p.Src, m),
				fmt.Sprintf("%s %s", how, name), p.TS, flowID(f))
		}
	}
	if p.DNS != nil && !p.DNS.Response {
		for _, q := range p.DNS.Questions {
			check(q.Name, "DNS query")
		}
	}
	if p.TLS != nil && p.TLS.SNI != "" {
		check(p.TLS.SNI, "TLS SNI")
	}
	if p.HTTP != nil && p.HTTP.Host != "" {
		check(p.HTTP.Host, "HTTP Host")
	}
}

// ---- Protocol / port mismatch ----

type mismatchDetector struct{}

func (d *mismatchDetector) reset()                  {}
func (d *mismatchDetector) tick(*Engine, time.Time) {}

func (d *mismatchDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if f == nil || p.PayLen <= 0 || f.HasTag("proto-mismatch") {
		return
	}
	sp := f.Server.Port()
	var sev Severity
	title, why := "", ""
	proto := p.App
	switch {
	case p.Banner != "" && sp != 22 && sp != 2222:
		sev, title = Medium, fmt.Sprintf("SSH running on port %d", sp)
		why = fmt.Sprintf("An SSH session was detected on port %d instead of 22. SSH on web ports is a common way to tunnel through firewalls.", sp)
	case sp == 53 && (p.TLS != nil || p.HTTP != nil || p.Banner != ""):
		sev, title = High, fmt.Sprintf("%s traffic on DNS port 53", proto)
		why = fmt.Sprintf("%s was detected on port 53, which firewalls usually leave open for DNS.", proto)
	case sp == 53 && p.IsUDP() && p.DNS == nil && p.PayLen >= 12:
		sev, title = Medium, "Non-DNS data on UDP port 53"
		why = "A UDP datagram to port 53 did not parse as DNS. VPNs and tunnels sometimes hide on port 53."
	case sp == 443 && p.HTTP != nil && p.IsTCP():
		sev, title = Low, "Cleartext HTTP on port 443"
		why = "Unencrypted HTTP was sent on the HTTPS port, which defeats inspection expecting TLS."
	default:
		return
	}
	f.Tag("proto-mismatch")
	e.raise("proto-mismatch", sev, f.Client.Addr().String(), f.Server.String(), title,
		fmt.Sprintf("%s Flow %s → %s.", why, f.Client, f.Server), netutil.Printable(p.Payload(), 60), p.TS, f.ID)
}

// ---- Deprecated TLS ----

type tlsDetector struct{}

func (d *tlsDetector) reset()                  {}
func (d *tlsDetector) tick(*Engine, time.Time) {}

func (d *tlsDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	t := p.TLS
	if t == nil || !t.ServerHello || t.Version == 0 || t.Version >= 0x0303 {
		return
	}
	server := netip.AddrPortFrom(p.Src, p.SrcPort).String()
	host := ""
	if f != nil && f.Host != "" {
		host = " (" + f.Host + ")"
	}
	e.raise("weak-tls", Low, p.Dst.String(), server,
		fmt.Sprintf("%s negotiated with %s%s", decode.TLSVersionName(t.Version), server, host),
		fmt.Sprintf("The server %s%s selected %s, a deprecated protocol version with known cryptographic weaknesses.", server, host, decode.TLSVersionName(t.Version)),
		"", p.TS, flowID(f))
}

// ---- Inbound exposure ----

type inboundDetector struct{}

func (d *inboundDetector) reset()                  {}
func (d *inboundDetector) tick(*Engine, time.Time) {}

func (d *inboundDetector) onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	if !p.IsTCP() || p.TCPFlags&(decode.SYN|decode.ACK) != decode.SYN|decode.ACK {
		return
	}
	if !e.IsLocal(p.Src) || !netutil.IsExternal(p.Dst) {
		return
	}
	svc := decode.TCPServices[p.SrcPort]
	sev := Low
	if p.SrcPort < 1024 || svc != "" {
		sev = Medium
	}
	if svc == "" {
		svc = "unknown service"
	}
	// One alert per exposed service: keyed on the local end so a flood of
	// spoofed sources adds evidence lines instead of thousands of alerts.
	local := netip.AddrPortFrom(p.Src, p.SrcPort).String()
	e.raise("inbound-exposed", sev, "internet", local,
		fmt.Sprintf("Inbound connection from internet to %s (%s)", local, svc),
		fmt.Sprintf("%s accepted TCP connections on port %d (%s) from internet hosts, so this service is reachable from outside.", p.Src, p.SrcPort, svc),
		"answered "+p.Dst.String(), p.TS, flowID(f))
}
