// Package detect runs behavioural detection rules over decoded packets and
// flows and produces deduplicated alerts.
package detect

import (
	"net/netip"
	"sort"
	"strings"
	"time"

	"nexnetwork/internal/decode"
	"nexnetwork/internal/flow"
	"nexnetwork/internal/netutil"
)

// Severity of an alert.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	return [...]string{"info", "low", "medium", "high", "critical"}[s]
}

// RuleMeta describes a detection rule.
type RuleMeta struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Category       string   `json:"category"`
	MITRE          string   `json:"mitre"`
	Severity       Severity `json:"-"`
	SeverityName   string   `json:"severity"`
	Description    string   `json:"description"`
	Recommendation string   `json:"recommendation"`
	Enabled        bool     `json:"enabled"`
	NeedsL2        bool     `json:"needsL2"`
}

// Rules lists every detection rule.
var Rules = []RuleMeta{
	{ID: "port-scan", Name: "Port scan", Category: "Reconnaissance", MITRE: "T1046 Network Service Discovery", Severity: Medium,
		Description:    "One source probed many distinct ports on a single host within a short window (SYN, UDP or stealth probes).",
		Recommendation: "Identify the scanning host. If it is not an authorised scanner, isolate it and check it for compromise."},
	{ID: "host-sweep", Name: "Host sweep", Category: "Reconnaissance", MITRE: "T1018 Remote System Discovery", Severity: Medium,
		Description:    "One source probed many different hosts (ICMP echo, ARP or TCP SYN to the same port), a typical sign of network mapping or worm propagation.",
		Recommendation: "Confirm whether the sweeping host runs inventory or monitoring software; otherwise investigate it."},
	{ID: "stealth-scan", Name: "Abnormal TCP flags", Category: "Reconnaissance", MITRE: "T1046 Network Service Discovery", Severity: Medium,
		Description:    "TCP segments with flag combinations that never occur in normal traffic (NULL, FIN-only, XMAS, SYN+FIN, SYN+RST). Used by stealth scanners and OS fingerprinting.",
		Recommendation: "Treat the source as a scanner. Block it at the firewall if it is external."},
	{ID: "syn-flood", Name: "SYN flood", Category: "Denial of Service", MITRE: "T1498.001 Direct Network Flood", Severity: High,
		Description:    "A service received a burst of TCP SYNs where few handshakes completed, exhausting half-open connection slots.",
		Recommendation: "Enable SYN cookies / rate limiting on the target and filter the sources upstream."},
	{ID: "icmp-flood", Name: "ICMP flood", Category: "Denial of Service", MITRE: "T1498 Network Denial of Service", Severity: Medium,
		Description:    "An unusually high rate of ICMP echo requests towards one host.",
		Recommendation: "Rate-limit ICMP at the perimeter and identify the sending host."},
	{ID: "icmp-large", Name: "Oversized ICMP payload", Category: "Command and Control", MITRE: "T1095 Non-Application Layer Protocol", Severity: Low,
		Description:    "ICMP echo packets carrying large payloads. Normal pings carry 32–64 bytes; large payloads can indicate ICMP tunnelling or data smuggling.",
		Recommendation: "Inspect the payload contents and the process generating the traffic."},
	{ID: "brute-force", Name: "Brute-force login", Category: "Credential Access", MITRE: "T1110 Brute Force", Severity: High,
		Description:    "Many connection attempts from one source to an authentication service (SSH, RDP, FTP, SMB, databases…) in a short time.",
		Recommendation: "Block the source, enforce account lockout and MFA, and review authentication logs on the target."},
	{ID: "cleartext-creds", Name: "Cleartext credentials", Category: "Credential Access", MITRE: "T1552 Unsecured Credentials", Severity: High,
		Description:    "A user name and password (or SNMP community) crossed the network unencrypted (FTP, POP3, IMAP, SMTP AUTH, HTTP Basic, SNMP).",
		Recommendation: "Change the exposed password and move the service to an encrypted protocol (SFTP/FTPS, IMAPS, HTTPS, SNMPv3)."},
	{ID: "insecure-proto", Name: "Insecure protocol", Category: "Policy", MITRE: "T1040 Network Sniffing (exposure)", Severity: Low,
		Description:    "A session used a legacy protocol without encryption (Telnet, FTP, TFTP, rlogin/rsh).",
		Recommendation: "Replace with SSH/SFTP or an encrypted equivalent."},
	{ID: "suspicious-port", Name: "Suspicious port", Category: "Command and Control", MITRE: "T1571 Non-Standard Port", Severity: Medium,
		Description:    "A connection to a port associated with backdoors, remote-access trojans, IRC botnets or Tor.",
		Recommendation: "Identify the process that opened the connection and verify it is legitimate."},
	{ID: "dns-tunnel", Name: "DNS tunnelling", Category: "Command and Control", MITRE: "T1071.004 Application Layer Protocol: DNS", Severity: High,
		Description:    "Repeated DNS queries with long, high-entropy subdomains under one domain: the pattern of data encoded into DNS names.",
		Recommendation: "Block the domain at the resolver and investigate the querying host for tunnelling tools or malware."},
	{ID: "dga", Name: "Domain generation (NXDOMAIN burst)", Category: "Command and Control", MITRE: "T1568.002 Domain Generation Algorithms", Severity: Medium,
		Description:    "A host received many 'no such domain' answers for distinct domains, typical of malware cycling through generated C2 domains.",
		Recommendation: "Check the host for malware; review the queried names for random-looking patterns."},
	{ID: "beaconing", Name: "Periodic beaconing", Category: "Command and Control", MITRE: "T1071 Application Layer Protocol", Severity: Medium,
		Description:    "A host opened new connections to the same destination at a highly regular interval, the heartbeat of many C2 implants.",
		Recommendation: "Identify the process behind the connections. Legitimate updaters also poll; unknown destinations warrant investigation."},
	{ID: "exfiltration", Name: "Large outbound transfer", Category: "Exfiltration", MITRE: "T1048 Exfiltration Over Alternative Protocol", Severity: Medium,
		Description:    "A local host sent far more data to an external host than it received, above the configured volume.",
		Recommendation: "Confirm the transfer is an expected backup/upload. If not, contain the host and review what was sent."},
	{ID: "arp-spoof", Name: "ARP spoofing", Category: "Credential Access", MITRE: "T1557.002 ARP Cache Poisoning", Severity: High, NeedsL2: true,
		Description:    "An IP address suddenly maps to a different MAC address, or one MAC claims several IPs: classic man-in-the-middle preparation.",
		Recommendation: "Locate the device with the new MAC (switch port tables), enable Dynamic ARP Inspection, and use static ARP for gateways."},
	{ID: "blocklist", Name: "Blocklisted host", Category: "Threat Intelligence", MITRE: "—", Severity: High,
		Description:    "Traffic to or from an IP, network or domain on your blocklist.",
		Recommendation: "Investigate why the host contacted a blocklisted destination."},
	{ID: "proto-mismatch", Name: "Protocol on unexpected port", Category: "Defense Evasion", MITRE: "T1571 Non-Standard Port", Severity: Medium,
		Description:    "A protocol was detected on a port reserved for something else, e.g. SSH on 443 or non-DNS data on port 53, a common way to slip past firewalls.",
		Recommendation: "Verify the service owner; tunnels on well-known ports often bypass egress filtering."},
	{ID: "weak-tls", Name: "Deprecated TLS", Category: "Policy", MITRE: "—", Severity: Low,
		Description:    "A TLS session negotiated SSL 3.0, TLS 1.0 or TLS 1.1, which have known weaknesses.",
		Recommendation: "Upgrade the server or client to TLS 1.2+."},
	{ID: "inbound-exposed", Name: "Inbound connection from internet", Category: "Initial Access", MITRE: "T1133 External Remote Services", Severity: Low,
		Description:    "A local host accepted a TCP connection initiated by an internet host, so a service is reachable from outside.",
		Recommendation: "Confirm the service should be exposed; restrict it with firewall rules or a VPN if not."},
}

func init() {
	for i := range Rules {
		Rules[i].SeverityName = Rules[i].Severity.String()
	}
}

func ruleMeta(id string) *RuleMeta {
	for i := range Rules {
		if Rules[i].ID == id {
			return &Rules[i]
		}
	}
	return nil
}

// ThresholdDef describes a tunable detection parameter.
type ThresholdDef struct {
	Key     string  `json:"key"`
	Rule    string  `json:"rule"`
	Label   string  `json:"label"`
	Unit    string  `json:"unit"`
	Default float64 `json:"default"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Step    float64 `json:"step"`
}

// Thresholds lists every tunable parameter.
var Thresholds = []ThresholdDef{
	{"portscan.ports", "port-scan", "Distinct ports probed on one host", "ports / 60 s", 15, 3, 65535, 1},
	{"sweep.hosts", "host-sweep", "Distinct hosts probed by one source", "hosts / 60 s", 20, 3, 65535, 1},
	{"synflood.syns", "syn-flood", "SYNs to one service", "SYN / 5 s", 200, 10, 1e6, 10},
	{"icmpflood.echos", "icmp-flood", "Echo requests to one host", "pkts / 5 s", 100, 5, 1e6, 5},
	{"icmp.large", "icmp-large", "ICMP payload considered large", "bytes", 1000, 64, 65000, 8},
	{"brute.attempts", "brute-force", "Connections to one login service", "conns / 60 s", 10, 3, 1e5, 1},
	{"dns.label", "dns-tunnel", "Suspicious DNS label length", "chars", 40, 10, 63, 1},
	{"dns.entropy", "dns-tunnel", "Suspicious subdomain entropy", "bits / char", 3.5, 1, 6, 0.1},
	{"dns.queries", "dns-tunnel", "Suspicious queries per domain", "queries / 60 s", 8, 1, 1e5, 1},
	{"dga.nx", "dga", "NXDOMAIN answers for distinct domains", "domains / 60 s", 12, 3, 1e5, 1},
	{"beacon.samples", "beaconing", "Connections observed before judging", "conns", 8, 4, 64, 1},
	{"beacon.jitter", "beaconing", "Maximum interval jitter", "%", 12, 1, 50, 1},
	{"exfil.mb", "exfiltration", "Outbound volume to one external host", "MB / 10 min", 20, 1, 1e6, 1},
	{"exfil.ratio", "exfiltration", "Outbound ÷ inbound bytes", "×", 5, 1, 1e4, 1},
}

// Config holds thresholds and disabled rules.
type Config struct {
	Values   map[string]float64 `json:"values"`
	Disabled map[string]bool    `json:"disabled"`
}

// DefaultConfig returns the default configuration.
func DefaultConfig() Config {
	c := Config{Values: map[string]float64{}, Disabled: map[string]bool{}}
	for _, t := range Thresholds {
		c.Values[t.Key] = t.Default
	}
	return c
}

// Alert is one (deduplicated) detection.
type Alert struct {
	ID          uint64    `json:"id"`
	Rule        string    `json:"rule"`
	RuleName    string    `json:"ruleName"`
	Category    string    `json:"category"`
	MITRE       string    `json:"mitre"`
	Severity    Severity  `json:"-"`
	SevName     string    `json:"severity"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Src         string    `json:"src"`
	Dst         string    `json:"dst"`
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	Count       int       `json:"count"`
	Evidence    []string  `json:"evidence"`
	Acked       bool      `json:"acked"`
	FlowID      uint64    `json:"flowId"`
}

// Engine evaluates rules. It is not safe for concurrent use; the capture
// engine serialises calls.
type Engine struct {
	cfg       Config
	detectors []detector
	alerts    []*Alert
	byKey     map[string]*Alert
	nextID    uint64
	throttle  map[string]time.Time
	lastPrune time.Time
	Cooldown  time.Duration
	MaxAlerts int
	IsLocal   func(netip.Addr) bool
	Blocklist *Blocklist
	OnAlert   func(a *Alert, isNew bool)
}

type detector interface {
	onPacket(e *Engine, p *decode.Packet, f *flow.Flow, fromClient, isNew bool)
	tick(e *Engine, now time.Time)
	reset()
}

// New creates a detection engine.
func New(cfg Config) *Engine {
	e := &Engine{
		byKey:     map[string]*Alert{},
		throttle:  map[string]time.Time{},
		Cooldown:  10 * time.Minute,
		MaxAlerts: 5000,
		IsLocal:   netutil.IsInternal,
		Blocklist: &Blocklist{},
	}
	e.SetConfig(cfg)
	e.detectors = newDetectors()
	return e
}

// SetConfig replaces thresholds; missing values fall back to defaults.
func (e *Engine) SetConfig(c Config) {
	d := DefaultConfig()
	for k, v := range c.Values {
		d.Values[k] = v
	}
	for k, v := range c.Disabled {
		if v {
			d.Disabled[k] = true
		}
	}
	e.cfg = d
}

// Config returns a copy of the current configuration.
func (e *Engine) Config() Config {
	c := Config{Values: map[string]float64{}, Disabled: map[string]bool{}}
	for k, v := range e.cfg.Values {
		c.Values[k] = v
	}
	for k, v := range e.cfg.Disabled {
		c.Disabled[k] = v
	}
	return c
}

func (e *Engine) val(k string) float64 { return e.cfg.Values[k] }
func (e *Engine) on(rule string) bool  { return !e.cfg.Disabled[rule] }

// Process evaluates all rules against one packet.
func (e *Engine) Process(p *decode.Packet, f *flow.Flow, fromClient, isNew bool) {
	for _, d := range e.detectors {
		d.onPacket(e, p, f, fromClient, isNew)
	}
}

// Tick runs time-based evaluation and pruning; call about once per second.
func (e *Engine) Tick(now time.Time) {
	for _, d := range e.detectors {
		d.tick(e, now)
	}
	if now.Sub(e.lastPrune) > 30*time.Second {
		e.lastPrune = now
		for k, t := range e.throttle {
			if now.Sub(t) > 5*time.Minute {
				delete(e.throttle, k)
			}
		}
	}
}

// allow returns true at most once per interval for a key.
func (e *Engine) allow(key string, now time.Time, every time.Duration) bool {
	if t, ok := e.throttle[key]; ok && now.Sub(t) < every && !now.Before(t) {
		return false
	}
	e.throttle[key] = now
	return true
}

// raise records an alert, merging with a recent alert for the same rule and endpoints.
func (e *Engine) raise(rule string, sev Severity, src, dst, title, desc, evidence string, ts time.Time, flowID uint64) {
	if !e.on(rule) {
		return
	}
	key := rule + "|" + src + "|" + dst
	if a, ok := e.byKey[key]; ok && ts.Sub(a.LastSeen) < e.Cooldown {
		a.Count++
		if ts.After(a.LastSeen) {
			a.LastSeen = ts
		}
		if sev > a.Severity {
			a.Severity, a.SevName = sev, sev.String()
		}
		a.Title, a.Description = title, desc
		a.Acked = false
		if evidence != "" {
			a.Evidence = appendCapped(a.Evidence, evidence, 25)
		}
		if e.OnAlert != nil {
			e.OnAlert(a, false)
		}
		return
	}
	m := ruleMeta(rule)
	e.nextID++
	a := &Alert{
		ID: e.nextID, Rule: rule, Severity: sev, SevName: sev.String(), Title: title, Description: desc,
		Src: src, Dst: dst, FirstSeen: ts, LastSeen: ts, Count: 1, FlowID: flowID,
	}
	if m != nil {
		a.RuleName, a.Category, a.MITRE = m.Name, m.Category, m.MITRE
	}
	if evidence != "" {
		a.Evidence = []string{evidence}
	}
	e.byKey[key] = a
	e.alerts = append(e.alerts, a)
	if len(e.alerts) > e.MaxAlerts {
		old := e.alerts[0]
		e.alerts = e.alerts[1:]
		for k, v := range e.byKey {
			if v == old {
				delete(e.byKey, k)
			}
		}
	}
	if e.OnAlert != nil {
		e.OnAlert(a, true)
	}
}

func appendCapped(s []string, v string, n int) []string {
	if len(s) > 0 && s[len(s)-1] == v {
		return s
	}
	s = append(s, v)
	if len(s) > n {
		s = s[len(s)-n:]
	}
	return s
}

// Alerts returns copies of all alerts, newest first.
func (e *Engine) Alerts() []Alert {
	out := make([]Alert, 0, len(e.alerts))
	for i := len(e.alerts) - 1; i >= 0; i-- {
		a := *e.alerts[i]
		a.Evidence = append([]string(nil), a.Evidence...)
		out = append(out, a)
	}
	return out
}

// Counts returns the number of unacknowledged alerts per severity.
func (e *Engine) Counts() map[string]int {
	m := map[string]int{"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0, "total": 0, "open": 0}
	for _, a := range e.alerts {
		m["total"]++
		if !a.Acked {
			m[a.SevName]++
			m["open"]++
		}
	}
	return m
}

// Ack marks an alert (or all when id==0) as acknowledged.
func (e *Engine) Ack(id uint64) {
	for _, a := range e.alerts {
		if id == 0 || a.ID == id {
			a.Acked = true
		}
	}
}

// Clear removes all alerts and detector state.
func (e *Engine) Clear() {
	e.alerts = nil
	e.byKey = map[string]*Alert{}
	e.throttle = map[string]time.Time{}
	for _, d := range e.detectors {
		d.reset()
	}
}

// RulesView returns rule metadata with the enabled flag filled in.
func (e *Engine) RulesView() []RuleMeta {
	out := make([]RuleMeta, len(Rules))
	copy(out, Rules)
	for i := range out {
		out[i].Enabled = e.on(out[i].ID)
	}
	return out
}

// ---- Blocklist ----

// Blocklist matches IPs, CIDR networks and domain suffixes.
type Blocklist struct {
	prefixes []netip.Prefix
	domains  map[string]bool
	Raw      string
}

// ParseBlocklist parses one entry per line; '#' starts a comment.
func ParseBlocklist(text string) (*Blocklist, []string) {
	b := &Blocklist{domains: map[string]bool{}, Raw: text}
	var bad []string
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(strings.ToLower(line))
		if line == "" {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			b.prefixes = append(b.prefixes, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(line); err == nil {
			b.prefixes = append(b.prefixes, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		if strings.Contains(line, ".") && !strings.ContainsAny(line, " /:") {
			b.domains[strings.TrimPrefix(strings.TrimSuffix(line, "."), "*.")] = true
			continue
		}
		bad = append(bad, line)
	}
	return b, bad
}

// Len returns the number of entries.
func (b *Blocklist) Len() int { return len(b.prefixes) + len(b.domains) }

// MatchAddr reports whether an address is blocklisted.
func (b *Blocklist) MatchAddr(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range b.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// MatchDomain reports whether a name or any parent domain is blocklisted.
func (b *Blocklist) MatchDomain(name string) (string, bool) {
	if len(b.domains) == 0 {
		return "", false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for {
		if b.domains[name] {
			return name, true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return "", false
		}
		name = name[i+1:]
	}
}

func sortedPorts(m map[uint16]time.Time, n int) []uint16 {
	out := make([]uint16, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if len(out) > n {
		out = out[:n]
	}
	return out
}
