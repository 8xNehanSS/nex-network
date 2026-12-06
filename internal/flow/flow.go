// Package flow tracks bidirectional connections (flows) and TCP state.
package flow

import (
	"net/netip"
	"sort"
	"time"

	"nexnetwork/internal/decode"
)

// State is a simplified connection state.
type State uint8

const (
	StateNew State = iota
	StateSynSent
	StateSynReceived
	StateEstablished
	StateClosing
	StateClosed
	StateReset
	StateActive // connectionless flow with recent traffic
)

func (s State) String() string {
	return [...]string{"NEW", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "CLOSING", "CLOSED", "RESET", "ACTIVE"}[s]
}

// Key identifies a flow independent of direction: A is the lower endpoint.
type Key struct {
	Proto uint8
	A, B  netip.AddrPort
}

// Flow is one tracked connection.
type Flow struct {
	ID        uint64
	Key       Key
	Proto     uint8
	Transport string
	Client    netip.AddrPort
	Server    netip.AddrPort
	App       string
	Host      string
	HostFrom  string // sni, http, dns
	State     State
	FirstSeen time.Time
	LastSeen  time.Time
	ClosedAt  time.Time

	PktsC2S, PktsS2C   uint64
	BytesC2S, BytesS2C uint64
	PayC2S, PayS2C     uint64

	ISNClient, ISNServer  uint32
	haveISNC, haveISNS    bool
	SawSYN, SawSYNACK     bool
	HandshakeDone         bool
	finClient, finServer  bool
	SynRetries            int
	appConfident          bool
	TLSVersion, JA3, ALPN string
	CredUser              string
	Process               string
	PID                   uint32
	Tags                  []string
	TLSBuf                []byte // ClientHello reassembly buffer
	TLSNeed               int    // bytes needed to complete the buffered record
	LastClientPayloadAt   time.Time
}

// TotalBytes returns bytes in both directions.
func (f *Flow) TotalBytes() uint64 { return f.BytesC2S + f.BytesS2C }

// Tag adds a label once.
func (f *Flow) Tag(t string) {
	for _, x := range f.Tags {
		if x == t {
			return
		}
	}
	f.Tags = append(f.Tags, t)
}

// HasTag reports whether a label is present.
func (f *Flow) HasTag(t string) bool {
	for _, x := range f.Tags {
		if x == t {
			return true
		}
	}
	return false
}

// Done reports whether the flow has finished (closed or reset).
func (f *Flow) Done() bool { return f.State == StateClosed || f.State == StateReset }

// RelSeq returns relative sequence/ack numbers for a TCP packet in this flow.
func (f *Flow) RelSeq(p *decode.Packet, fromClient bool) (uint32, uint32) {
	if fromClient {
		return p.TCPSeq - f.ISNClient, p.TCPAck - f.ISNServer
	}
	return p.TCPSeq - f.ISNServer, p.TCPAck - f.ISNClient
}

// Timeouts control flow expiry.
type Timeouts struct {
	TCPIdle     time.Duration
	TCPClosed   time.Duration
	TCPHalfOpen time.Duration
	UDPIdle     time.Duration
	OtherIdle   time.Duration
}

// DefaultTimeouts are sensible desktop defaults.
var DefaultTimeouts = Timeouts{
	TCPIdle:     5 * time.Minute,
	TCPClosed:   15 * time.Second,
	TCPHalfOpen: 30 * time.Second,
	UDPIdle:     60 * time.Second,
	OtherIdle:   30 * time.Second,
}

// Table holds active flows and a ring of recently finished ones.
type Table struct {
	flows    map[Key]*Flow
	history  []*Flow
	histNext int
	histCap  int
	nextID   uint64
	Timeouts Timeouts
	MaxFlows int
	Created  uint64
}

// NewTable creates a flow table.
func NewTable(histCap int) *Table {
	return &Table{flows: make(map[Key]*Flow), histCap: histCap, Timeouts: DefaultTimeouts, MaxFlows: 200000}
}

// KeyFor returns the flow key for a packet and whether the packet travels A→B.
func KeyFor(p *decode.Packet) (Key, bool, bool) {
	if !p.Src.IsValid() || !p.Dst.IsValid() || p.Fragment && p.L4Off < 0 {
		return Key{}, false, false
	}
	sp, dp := p.SrcPort, p.DstPort
	switch p.Transport {
	case "TCP", "UDP":
	case "ICMP", "ICMPv6":
		sp, dp = 0, 0
		echo := p.ICMPType == 8 || p.ICMPType == 0 || p.ICMPType == 128 || p.ICMPType == 129
		if echo && p.L4Off >= 0 && p.L4Off+8 <= len(p.Data) {
			id := uint16(p.Data[p.L4Off+4])<<8 | uint16(p.Data[p.L4Off+5])
			sp, dp = id, id
		}
	default:
		sp, dp = 0, 0
	}
	s := netip.AddrPortFrom(p.Src, sp)
	d := netip.AddrPortFrom(p.Dst, dp)
	k := Key{Proto: p.IPProto}
	if s.Compare(d) <= 0 {
		k.A, k.B = s, d
		return k, true, true
	}
	k.A, k.B = d, s
	return k, false, true
}

func serverScore(port uint16, tcp bool) int {
	m := decode.UDPServices
	if tcp {
		m = decode.TCPServices
	}
	if _, ok := m[port]; ok {
		return 3
	}
	if port < 1024 {
		return 2
	}
	if port < 49152 {
		return 1
	}
	return 0
}

// srcIsClient guesses the initiator for a flow first seen mid-stream.
func srcIsClient(p *decode.Packet) bool {
	switch p.Transport {
	case "TCP":
		if p.TCPFlags&decode.SYN != 0 {
			return p.TCPFlags&decode.ACK == 0
		}
	case "ICMP":
		return p.ICMPType != 0
	case "ICMPv6":
		return p.ICMPType != 129
	}
	if p.Transport == "TCP" || p.Transport == "UDP" {
		tcp := p.Transport == "TCP"
		ss, ds := serverScore(p.SrcPort, tcp), serverScore(p.DstPort, tcp)
		if ss != ds {
			return ds > ss
		}
		if p.SrcPort != p.DstPort {
			return p.SrcPort > p.DstPort
		}
	}
	return true
}

// Update records the packet and returns its flow, whether it came from the client
// and whether the flow is new. Returns nil for packets without a flow (ARP etc.).
func (t *Table) Update(p *decode.Packet) (*Flow, bool, bool) {
	k, _, ok := KeyFor(p)
	if !ok {
		return nil, false, false
	}
	f := t.flows[k]
	isNew := false
	if f != nil && f.Done() && p.Transport == "TCP" && p.TCPFlags&decode.SYN != 0 && p.TCPFlags&decode.ACK == 0 && p.TS.Sub(f.ClosedAt) > time.Second {
		// Port reuse after the previous connection finished: start a new flow.
		t.retire(f)
		f = nil
	}
	if f == nil {
		if len(t.flows) >= t.MaxFlows {
			t.evictOldest(t.MaxFlows / 10)
		}
		t.nextID++
		t.Created++
		f = &Flow{ID: t.nextID, Key: k, Proto: p.IPProto, Transport: p.Transport, FirstSeen: p.TS}
		sp, dp := p.SrcPort, p.DstPort
		if p.Transport != "TCP" && p.Transport != "UDP" {
			sp, dp = 0, 0
		}
		src, dst := netip.AddrPortFrom(p.Src, sp), netip.AddrPortFrom(p.Dst, dp)
		if srcIsClient(p) {
			f.Client, f.Server = src, dst
		} else {
			f.Client, f.Server = dst, src
		}
		if p.Transport == "TCP" || p.Transport == "UDP" {
			tcp := p.Transport == "TCP"
			m := decode.UDPServices
			if tcp {
				m = decode.TCPServices
			}
			f.App = m[f.Server.Port()]
		}
		if p.Transport != "TCP" {
			f.State = StateActive
		}
		t.flows[k] = f
		isNew = true
	}
	fromClient := p.Src == f.Client.Addr() && (p.Transport != "TCP" && p.Transport != "UDP" || p.SrcPort == f.Client.Port())
	if f.Client.Addr() == f.Server.Addr() && p.Transport != "TCP" && p.Transport != "UDP" {
		fromClient = true
	}
	f.LastSeen = p.TS
	pl := uint64(max(p.PayLen, 0))
	if fromClient {
		f.PktsC2S++
		f.BytesC2S += uint64(p.WireLen)
		f.PayC2S += pl
		if pl > 0 {
			f.LastClientPayloadAt = p.TS
		}
	} else {
		f.PktsS2C++
		f.BytesS2C += uint64(p.WireLen)
		f.PayS2C += pl
	}
	if p.Transport == "TCP" {
		t.tcpState(f, p, fromClient)
	} else if f.State != StateActive {
		f.State = StateActive
	}
	if p.App != "" {
		confident := p.TLS != nil || p.HTTP != nil || p.DNS != nil || p.Banner != "" || p.Cred != nil
		if f.App == "" || confident && !f.appConfident {
			f.App = p.App
			f.appConfident = confident
		}
	}
	if p.TLS != nil {
		if p.TLS.SNI != "" {
			f.Host, f.HostFrom = p.TLS.SNI, "sni"
		}
		if p.TLS.ClientHello && p.TLS.JA3 != "" {
			f.JA3 = p.TLS.JA3
		}
		if p.TLS.ServerHello && p.TLS.Version != 0 {
			f.TLSVersion = decode.TLSVersionName(p.TLS.Version)
		}
		if len(p.TLS.ALPN) > 0 {
			f.ALPN = p.TLS.ALPN[0]
		}
	}
	if p.HTTP != nil && p.HTTP.Host != "" && f.HostFrom != "sni" {
		f.Host, f.HostFrom = p.HTTP.Host, "http"
	}
	if p.Cred != nil && p.Cred.User != "" {
		f.CredUser = p.Cred.User
	}
	return f, fromClient, isNew
}

func (t *Table) tcpState(f *Flow, p *decode.Packet, fromClient bool) {
	fl := p.TCPFlags
	switch {
	case fl&decode.RST != 0:
		if f.State != StateReset {
			f.State = StateReset
			f.ClosedAt = p.TS
		}
	case fl&decode.SYN != 0 && fl&decode.ACK == 0:
		if f.SawSYN {
			f.SynRetries++
		}
		f.SawSYN = true
		if fromClient {
			f.ISNClient, f.haveISNC = p.TCPSeq, true
		}
		if f.State == StateNew || f.State == StateSynSent {
			f.State = StateSynSent
		}
	case fl&decode.SYN != 0 && fl&decode.ACK != 0:
		f.SawSYNACK = true
		if !fromClient {
			f.ISNServer, f.haveISNS = p.TCPSeq, true
		}
		if f.State == StateNew || f.State == StateSynSent {
			f.State = StateSynReceived
		}
	case fl&decode.FIN != 0:
		if fromClient {
			f.finClient = true
		} else {
			f.finServer = true
		}
		if f.State != StateReset {
			f.State = StateClosing
			if f.finClient && f.finServer {
				f.State = StateClosed
				f.ClosedAt = p.TS
			}
		}
	case fl&decode.ACK != 0:
		switch f.State {
		case StateSynReceived:
			if fromClient {
				f.State = StateEstablished
				f.HandshakeDone = true
			}
		case StateNew:
			if f.PktsC2S > 0 && f.PktsS2C > 0 {
				f.State = StateEstablished
			}
		case StateSynSent:
			// mid-handshake capture start or simultaneous open
		}
	}
	if fromClient && !f.haveISNC {
		f.ISNClient, f.haveISNC = p.TCPSeq-1, true
	}
	if !fromClient && !f.haveISNS {
		f.ISNServer, f.haveISNS = p.TCPSeq-1, true
	}
	if f.State == StateNew && f.PktsC2S > 0 && f.PktsS2C > 0 {
		f.State = StateEstablished
	}
}

// Expire retires idle or finished flows and returns them.
func (t *Table) Expire(now time.Time) []*Flow {
	var out []*Flow
	to := t.Timeouts
	for k, f := range t.flows {
		idle := now.Sub(f.LastSeen)
		var limit time.Duration
		switch {
		case f.Done():
			if now.Sub(f.ClosedAt) > to.TCPClosed {
				limit = 0
			} else {
				continue
			}
		case f.Transport == "TCP" && (f.State == StateSynSent || f.State == StateSynReceived):
			limit = to.TCPHalfOpen
		case f.Transport == "TCP":
			limit = to.TCPIdle
		case f.Transport == "UDP":
			limit = to.UDPIdle
		default:
			limit = to.OtherIdle
		}
		if idle >= limit {
			delete(t.flows, k)
			t.pushHistory(f)
			out = append(out, f)
		}
	}
	return out
}

func (t *Table) retire(f *Flow) {
	delete(t.flows, f.Key)
	t.pushHistory(f)
}

func (t *Table) pushHistory(f *Flow) {
	f.TLSBuf = nil
	if t.histCap <= 0 {
		return
	}
	if len(t.history) < t.histCap {
		t.history = append(t.history, f)
		return
	}
	t.history[t.histNext] = f
	t.histNext = (t.histNext + 1) % t.histCap
}

func (t *Table) evictOldest(n int) {
	all := make([]*Flow, 0, len(t.flows))
	for _, f := range t.flows {
		all = append(all, f)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].LastSeen.Before(all[j].LastSeen) })
	for i := 0; i < n && i < len(all); i++ {
		t.retire(all[i])
	}
}

// Len returns the number of active flows.
func (t *Table) Len() int { return len(t.flows) }

// Each calls fn for every active flow.
func (t *Table) Each(fn func(*Flow)) {
	for _, f := range t.flows {
		fn(f)
	}
}

// History calls fn for every retired flow in the ring.
func (t *Table) History(fn func(*Flow)) {
	for _, f := range t.history {
		fn(f)
	}
}

// Get returns an active flow by key.
func (t *Table) Get(k Key) *Flow { return t.flows[k] }

// Reset clears all state.
func (t *Table) Reset() {
	t.flows = make(map[Key]*Flow)
	t.history = nil
	t.histNext = 0
	t.Created = 0
}
