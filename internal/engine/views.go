package engine

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"nexnetwork/internal/capture"
	"nexnetwork/internal/decode"
	"nexnetwork/internal/detect"
	"nexnetwork/internal/filter"
	"nexnetwork/internal/flow"
	"nexnetwork/internal/netutil"
	"nexnetwork/internal/stats"
)

// Item is a named value for bar lists.
type Item struct {
	Name  string  `json:"name"`
	Value float64 `json:"value"`
	Count uint64  `json:"count"`
	Extra string  `json:"extra,omitempty"`
}

// HostItem is one row of the top-talkers list.
type HostItem struct {
	Addr  string `json:"addr"`
	Name  string `json:"name"`
	Scope string `json:"scope"`
	MAC   string `json:"mac"`
	Sent  uint64 `json:"sent"`
	Recv  uint64 `json:"recv"`
	Flows uint64 `json:"flows"`
}

// Dashboard is the live overview.
type Dashboard struct {
	Epoch        uint64         `json:"epoch"`
	Running      bool           `json:"running"`
	Finished     bool           `json:"finished"`
	Live         bool           `json:"live"`
	Source       string         `json:"source"`
	SourceKind   string         `json:"sourceKind"`
	Error        string         `json:"error"`
	Elapsed      float64        `json:"elapsed"`
	Now          int64          `json:"now"`
	Packets      uint64         `json:"packets"`
	Bytes        uint64         `json:"bytes"`
	Dropped      uint64         `json:"dropped"`
	Malformed    uint64         `json:"malformed"`
	PPS          float64        `json:"pps"`
	BpsIn        float64        `json:"bpsIn"`
	BpsOut       float64        `json:"bpsOut"`
	BpsLocal     float64        `json:"bpsLocal"`
	BytesIn      uint64         `json:"bytesIn"`
	BytesOut     uint64         `json:"bytesOut"`
	BytesLocal   uint64         `json:"bytesLocal"`
	ActiveFlows  int            `json:"activeFlows"`
	TotalFlows   uint64         `json:"totalFlows"`
	Hosts        int            `json:"hosts"`
	Alerts       map[string]int `json:"alerts"`
	Timeline     []stats.Point  `json:"timeline"`
	Protocols    []Item         `json:"protocols"`
	Transports   []Item         `json:"transports"`
	TopHosts     []HostItem     `json:"topHosts"`
	TopPorts     []Item         `json:"topPorts"`
	TopDomains   []Item         `json:"topDomains"`
	Sizes        []Item         `json:"sizes"`
	TCPStates    []Item         `json:"tcpStates"`
	RecentAlerts []detect.Alert `json:"recentAlerts"`
	// Hint explains a live capture that shows less than expected: one of
	// the Hint constants, or "" when nothing looks wrong.
	Hint string `json:"hint"`
}

// Dashboard builds the overview snapshot. window is the timeline length in seconds.
func (e *Engine) Dashboard(window int) Dashboard {
	if window <= 0 || window > stats.TimelineLen-1 {
		window = 120
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	now := e.nowLocked()
	d := Dashboard{
		Epoch: e.epoch, Running: e.running, Finished: e.finished, Live: e.live, Source: e.srcName, SourceKind: e.srcKind,
		Error: e.lastErr, Now: now.UnixMilli(), Packets: e.st.Packets, Bytes: e.st.Bytes,
		Dropped: e.dropped.Load(), Malformed: e.st.Malformed,
		BytesIn: e.st.BytesIn, BytesOut: e.st.BytesOut, BytesLocal: e.st.Local,
		ActiveFlows: e.flows.Len(), TotalFlows: e.flows.Created, Hosts: len(e.st.Hosts),
		Alerts: e.det.Counts(),
	}
	if e.live {
		if !e.startWall.IsZero() && e.running {
			d.Elapsed = time.Since(e.startWall).Seconds()
		}
	} else if !e.firstTS.IsZero() {
		d.Elapsed = e.lastTS.Sub(e.firstTS).Seconds()
	}
	d.PPS, d.BpsIn, d.BpsOut, d.BpsLocal = e.st.Rates(now, 3)
	d.Timeline = e.st.Timeline(now, window)

	d.Protocols = topCounters(e.st.Protocols, 12, e.st.Bytes)
	d.Transports = topCounters(e.st.Transports, 8, e.st.Bytes)
	d.TopPorts = topCounters(e.st.Ports, 10, e.st.Bytes)
	for i := range d.TopPorts {
		proto, port, _ := strings.Cut(d.TopPorts[i].Name, "/")
		m := decode.TCPServices
		if proto == "UDP" {
			m = decode.UDPServices
		}
		var n int
		fmt.Sscan(port, &n)
		d.TopPorts[i].Extra = m[uint16(n)]
	}

	hosts := make([]*stats.HostStat, 0, len(e.st.Hosts))
	for _, h := range e.st.Hosts {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Sent+hosts[i].Recv > hosts[j].Sent+hosts[j].Recv })
	for _, h := range hosts[:min(10, len(hosts))] {
		d.TopHosts = append(d.TopHosts, HostItem{
			Addr: h.Addr.String(), Name: e.nameFor(h.Addr), Scope: e.scope(h.Addr), MAC: h.MAC,
			Sent: h.Sent, Recv: h.Recv, Flows: h.Flows,
		})
	}

	type dom struct {
		name string
		d    *stats.DomainStat
	}
	doms := make([]dom, 0, len(e.st.Domains))
	for n, s := range e.st.Domains {
		doms = append(doms, dom{n, s})
	}
	sort.Slice(doms, func(i, j int) bool {
		if doms[i].d.Bytes != doms[j].d.Bytes {
			return doms[i].d.Bytes > doms[j].d.Bytes
		}
		return doms[i].d.Queries > doms[j].d.Queries
	})
	for _, x := range doms[:min(10, len(doms))] {
		d.TopDomains = append(d.TopDomains, Item{Name: x.name, Value: float64(x.d.Bytes), Count: x.d.Queries, Extra: fmt.Sprint(x.d.Flows)})
	}

	for i, n := range e.st.Sizes {
		d.Sizes = append(d.Sizes, Item{Name: stats.SizeLabels[i], Value: float64(n), Count: n})
	}
	states := map[string]uint64{}
	e.flows.Each(func(f *flow.Flow) {
		if f.Transport == "TCP" {
			states[f.State.String()]++
		}
	})
	for _, s := range []string{"ESTABLISHED", "SYN_SENT", "SYN_RCVD", "CLOSING", "CLOSED", "RESET", "NEW"} {
		if states[s] > 0 {
			d.TCPStates = append(d.TCPStates, Item{Name: s, Value: float64(states[s]), Count: states[s]})
		}
	}
	all := e.det.Alerts()
	d.RecentAlerts = all[:min(6, len(all))]
	d.Hint = e.hintLocked()
	return d
}

// Capture hints, reported in Dashboard.Hint.
const (
	// HintNoPackets: a live interface has delivered nothing for a while,
	// usually because it is not the one carrying traffic.
	HintNoPackets = "no-packets"
	// HintOutboundOnly: a raw socket sees this computer's own packets but
	// almost none coming back. Windows Firewall filters inbound packets
	// before a raw socket receives them unless NexNetwork is allowed in.
	HintOutboundOnly = "outbound-only"
)

// How long a live capture runs before a hint is given, so a quiet first
// moment does not raise one.
var (
	hintNoPacketsAfter = 5 * time.Second
	hintOutboundAfter  = 10 * time.Second
)

func (e *Engine) hintLocked() string {
	if !e.live || !e.running || e.srcKind == "sim" || e.startWall.IsZero() {
		return ""
	}
	age := time.Since(e.startWall)
	switch {
	case e.received.Load() == 0 && e.st.Packets == 0:
		if age >= hintNoPacketsAfter {
			return HintNoPackets
		}
	case e.srcKind == "raw" && age >= hintOutboundAfter && e.fromHost >= 20 && e.toHost*20 < e.fromHost:
		// Replies roughly match what is sent (TCP acknowledges data), so
		// fewer than 1 packet in 20 coming back means they are filtered.
		// Multicast and broadcast from other devices still get through
		// and are ignored here.
		return HintOutboundOnly
	}
	return ""
}

func topCounters(m map[string]*stats.Counter, n int, total uint64) []Item {
	out := make([]Item, 0, len(m))
	for k, c := range m {
		out = append(out, Item{Name: k, Value: float64(c.Bytes), Count: c.Packets, Extra: fmt.Sprint(c.Flows)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Value != out[j].Value {
			return out[i].Value > out[j].Value
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > n {
		rest := Item{Name: "Other"}
		for _, it := range out[n-1:] {
			rest.Value += it.Value
			rest.Count += it.Count
		}
		out = append(out[:n-1], rest)
	}
	return out
}

func (e *Engine) nameFor(a netip.Addr) string {
	if n, ok := e.dns[a]; ok {
		return n.name
	}
	return ""
}

func (e *Engine) scope(a netip.Addr) string {
	if e.local[a] {
		return "this host"
	}
	return netutil.Classify(a).String()
}

// ---- Packets ----

// PacketPage is a batch of packet-list rows.
type PacketPage struct {
	Epoch  uint64  `json:"epoch"`
	Rows   [][]any `json:"rows"` // [seq, time, src, dst, proto, len, info, class]
	Next   uint64  `json:"next"`
	Oldest uint64  `json:"oldest"`
	Total  uint64  `json:"total"`
	Error  string  `json:"error"`
	Gap    bool    `json:"gap"` // more matches existed than were returned
}

func (e *Engine) compiled(expr string) (*filter.Filter, error) {
	if e.filtCache.expr == expr && (e.filtCache.f != nil || e.filtCache.err != nil || expr == "") {
		return e.filtCache.f, e.filtCache.err
	}
	f, err := filter.Compile(expr)
	e.filtCache.expr, e.filtCache.f, e.filtCache.err = expr, f, err
	return f, err
}

func (e *Engine) oldestLocked() uint64 {
	if e.nextSeq == 0 {
		return 1
	}
	n := uint64(len(e.ring))
	if e.nextSeq <= n {
		return 1
	}
	return e.nextSeq - n + 1
}

// Packets returns rows with seq > after that match expr, at most limit.
// after == 0 returns the newest limit matches.
func (e *Engine) Packets(after uint64, expr string, limit int) PacketPage {
	if limit <= 0 || limit > 20000 {
		limit = 5000
	}
	e.mu.Lock() // filter cache is mutated
	defer e.mu.Unlock()
	pg := PacketPage{Epoch: e.epoch, Next: e.nextSeq, Oldest: e.oldestLocked(), Total: e.nextSeq, Rows: [][]any{}}
	f, err := e.compiled(expr)
	if err != nil {
		pg.Error = err.Error()
		pg.Next = after
		return pg
	}
	oldest := pg.Oldest
	n := uint64(len(e.ring))
	var hits []rec
	if after == 0 {
		for seq := e.nextSeq; seq >= oldest && seq > 0; seq-- {
			r := e.ring[(seq-1)%n]
			if r.p != nil && f.Match(r.p, r.host) {
				hits = append(hits, r)
				if len(hits) == limit {
					pg.Gap = seq > oldest
					break
				}
			}
		}
		for i, j := 0, len(hits)-1; i < j; i, j = i+1, j-1 {
			hits[i], hits[j] = hits[j], hits[i]
		}
	} else {
		for seq := max(after+1, oldest); seq <= e.nextSeq; seq++ {
			r := e.ring[(seq-1)%n]
			if r.p != nil && f.Match(r.p, r.host) {
				hits = append(hits, r)
			}
		}
		if len(hits) > limit {
			hits = hits[len(hits)-limit:]
			pg.Gap = true
		}
	}
	for _, r := range hits {
		pg.Rows = append(pg.Rows, e.row(r))
	}
	return pg
}

func (e *Engine) row(r rec) []any {
	p := r.p
	t := p.TS.Sub(e.firstTS).Seconds()
	return []any{p.Seq, t, p.SrcString(), p.DstString(), p.Proto(), p.WireLen, p.Info, rowClass(p)}
}

func rowClass(p *decode.Packet) string {
	switch {
	case p.Malformed:
		return "bad"
	case p.Cred != nil && p.Cred.Secret:
		return "cred"
	case p.IsTCP() && p.TCPFlags&decode.RST != 0:
		return "rst"
	case p.IsTCP() && p.TCPFlags&(decode.SYN|decode.FIN) != 0 && p.PayLen <= 0:
		return "syn"
	}
	switch p.Proto() {
	case "DNS", "mDNS", "LLMNR", "NBNS":
		return "dns"
	case "TLS", "QUIC":
		return "tls"
	case "HTTP":
		return "http"
	case "ARP":
		return "arp"
	case "ICMP", "ICMPv6":
		return "icmp"
	case "SSH":
		return "ssh"
	}
	if p.IsUDP() {
		return "udp"
	}
	return "tcp"
}

// PacketDetail is the decoded tree and raw bytes of one packet.
type PacketDetail struct {
	Seq    uint64         `json:"seq"`
	Layers []decode.Layer `json:"layers"`
	Hex    string         `json:"hex"`
	FlowID uint64         `json:"flowId"`
	Host   string         `json:"host"`
}

// PacketDetail dissects one packet still in the buffer.
func (e *Engine) PacketDetail(seq uint64) (*PacketDetail, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if seq == 0 || seq > e.nextSeq || seq < e.oldestLocked() {
		return nil, errors.New("packet is no longer in the buffer")
	}
	r := e.ring[(seq-1)%uint64(len(e.ring))]
	if r.p == nil {
		return nil, errors.New("packet not found")
	}
	return &PacketDetail{Seq: seq, Layers: decode.Dissect(r.p), Hex: hex.EncodeToString(r.p.Data), FlowID: r.flowID, Host: r.host}, nil
}

// ---- Connections ----

// ConnRow is one connection for the connections table.
type ConnRow struct {
	ID        uint64   `json:"id"`
	Transport string   `json:"transport"`
	App       string   `json:"app"`
	Client    string   `json:"client"`
	Server    string   `json:"server"`
	Host      string   `json:"host"`
	State     string   `json:"state"`
	Active    bool     `json:"active"`
	PktsOut   uint64   `json:"pktsOut"`
	PktsIn    uint64   `json:"pktsIn"`
	BytesOut  uint64   `json:"bytesOut"`
	BytesIn   uint64   `json:"bytesIn"`
	Duration  float64  `json:"duration"`
	Idle      float64  `json:"idle"`
	FirstSeen int64    `json:"firstSeen"`
	Process   string   `json:"process"`
	PID       uint32   `json:"pid"`
	TLS       string   `json:"tls"`
	JA3       string   `json:"ja3"`
	Tags      []string `json:"tags"`
	Scope     string   `json:"scope"`
}

// ConnPage is the result of Connections.
type ConnPage struct {
	Rows   []ConnRow `json:"rows"`
	Active int       `json:"active"`
	Total  uint64    `json:"total"`
	Shown  int       `json:"shown"`
}

// Connections returns flows matching a free-text query, newest activity first.
func (e *Engine) Connections(query string, includeClosed bool, limit int) ConnPage {
	if limit <= 0 {
		limit = 3000
	}
	q := strings.ToLower(strings.TrimSpace(query))
	e.mu.Lock() // late process attribution writes to flows
	defer e.mu.Unlock()
	now := e.nowLocked()
	var rows []ConnRow
	add := func(f *flow.Flow, active bool) {
		if !active && !includeClosed {
			return
		}
		if f.Process == "" && e.proc != nil && active {
			e.attribute(f)
		}
		r := ConnRow{
			ID: f.ID, Transport: f.Transport, App: f.App, Client: f.Client.String(), Server: f.Server.String(),
			Host: f.Host, State: f.State.String(), Active: active && !f.Done(),
			PktsOut: f.PktsC2S, PktsIn: f.PktsS2C, BytesOut: f.BytesC2S, BytesIn: f.BytesS2C,
			Duration: f.LastSeen.Sub(f.FirstSeen).Seconds(), Idle: now.Sub(f.LastSeen).Seconds(),
			FirstSeen: f.FirstSeen.UnixMilli(), Process: f.Process, PID: f.PID, TLS: f.TLSVersion, JA3: f.JA3,
			Tags: f.Tags, Scope: netutil.Classify(f.Server.Addr()).String(),
		}
		if f.Transport != "TCP" && f.Transport != "UDP" {
			r.Client, r.Server = f.Client.Addr().String(), f.Server.Addr().String()
		}
		if !active {
			r.State = "EXPIRED"
			if f.Done() {
				r.State = f.State.String()
			}
		}
		if q != "" {
			hay := strings.ToLower(strings.Join([]string{r.Transport, r.App, r.Client, r.Server, r.Host, r.State, r.Process, strings.Join(r.Tags, " ")}, " "))
			if !strings.Contains(hay, q) {
				return
			}
		}
		rows = append(rows, r)
	}
	e.flows.Each(func(f *flow.Flow) { add(f, true) })
	e.flows.History(func(f *flow.Flow) { add(f, false) })
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Active != rows[j].Active {
			return rows[i].Active
		}
		return rows[i].Idle < rows[j].Idle
	})
	pg := ConnPage{Active: e.flows.Len(), Total: e.flows.Created, Shown: len(rows)}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	pg.Rows = rows
	if pg.Rows == nil {
		pg.Rows = []ConnRow{}
	}
	return pg
}

// Alerts returns all alerts, newest first.
func (e *Engine) Alerts() []detect.Alert {
	e.mu.RLock()
	defer e.mu.RUnlock()
	a := e.det.Alerts()
	if a == nil {
		a = []detect.Alert{}
	}
	return a
}

// ---- Export ----

// SavePcap writes the buffered packets to a pcap file.
func (e *Engine) SavePcap(path string) (int, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.nextSeq == 0 {
		return 0, errors.New("no packets captured yet")
	}
	f, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := uint64(len(e.ring))
	var w *capture.PcapWriter
	var lt decode.LinkType
	count := 0
	for seq := e.oldestLocked(); seq <= e.nextSeq; seq++ {
		r := e.ring[(seq-1)%n]
		if r.p == nil {
			continue
		}
		if w == nil {
			lt = r.p.LinkType
			if w, err = capture.NewPcapWriter(f, lt); err != nil {
				return 0, err
			}
		}
		if r.p.LinkType != lt {
			continue // classic pcap holds a single link type
		}
		if err := w.Write(r.p.TS, r.p.Data, r.p.WireLen); err != nil {
			return count, err
		}
		count++
	}
	if w != nil {
		if err := w.Flush(); err != nil {
			return count, err
		}
	}
	return count, f.Sync()
}

// ExportAlerts writes alerts as JSON.
func (e *Engine) ExportAlerts(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(e.Alerts())
}

// ExportConnections writes connections as CSV.
func (e *Engine) ExportConnections(w io.Writer) error {
	pg := e.Connections("", true, 1<<30)
	cw := csv.NewWriter(w)
	cw.Write([]string{"id", "transport", "app", "client", "server", "host", "state", "packets_out", "packets_in", "bytes_out", "bytes_in", "duration_s", "first_seen", "process", "pid", "tls", "ja3", "tags"})
	for _, r := range pg.Rows {
		cw.Write([]string{
			fmt.Sprint(r.ID), r.Transport, r.App, r.Client, r.Server, r.Host, r.State,
			fmt.Sprint(r.PktsOut), fmt.Sprint(r.PktsIn), fmt.Sprint(r.BytesOut), fmt.Sprint(r.BytesIn),
			fmt.Sprintf("%.3f", r.Duration), time.UnixMilli(r.FirstSeen).UTC().Format(time.RFC3339Nano),
			r.Process, fmt.Sprint(r.PID), r.TLS, r.JA3, strings.Join(r.Tags, ";"),
		})
	}
	cw.Flush()
	return cw.Error()
}
