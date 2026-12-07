// Package engine ties capture, decoding, flow tracking, detection and
// statistics together and serves thread-safe snapshots to the UI.
package engine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nexnetwork/internal/capture"
	"nexnetwork/internal/decode"
	"nexnetwork/internal/detect"
	"nexnetwork/internal/filter"
	"nexnetwork/internal/flow"
	"nexnetwork/internal/netutil"
	"nexnetwork/internal/procmap"
	"nexnetwork/internal/stats"
)

// Config sizes the engine.
type Config struct {
	BufferPackets int // packets kept for the packet list and pcap export
	HistoryFlows  int // finished connections kept for the connections view
	QueueLen      int // capture → processing queue
}

// DefaultConfig is used when fields are zero.
var DefaultConfig = Config{BufferPackets: 100_000, HistoryFlows: 5000, QueueLen: 65536}

type rec struct {
	p      *decode.Packet
	host   string
	flowID uint64
}

type dnsName struct {
	name string
	ts   time.Time
}

// Engine is safe for concurrent use.
type Engine struct {
	cfg Config

	mu        sync.RWMutex
	ring      []rec
	nextSeq   uint64
	epoch     uint64 // bumped whenever collected data is reset
	firstTS   time.Time
	lastTS    time.Time
	lastTick  time.Time
	flows     *flow.Table
	det       *detect.Engine
	st        *stats.Stats
	dns       map[netip.Addr]dnsName
	local     map[netip.Addr]bool
	live      bool
	linkType  decode.LinkType
	srcName   string
	srcKind   string
	startWall time.Time
	running   bool
	finished  bool
	lastErr   string
	src       capture.Source
	cancel    context.CancelFunc
	done      chan struct{}
	proc      *procmap.Mapper
	filtCache struct {
		expr string
		f    *filter.Filter
		err  error
	}

	// Packets sent from, and unicast to, this computer's own addresses;
	// multicast and broadcast from other devices count in neither.
	fromHost, toHost uint64

	received atomic.Uint64
	dropped  atomic.Uint64
	runID    atomic.Uint64
}

// New creates an idle engine.
func New(cfg Config) *Engine {
	if cfg.BufferPackets <= 0 {
		cfg.BufferPackets = DefaultConfig.BufferPackets
	}
	if cfg.HistoryFlows <= 0 {
		cfg.HistoryFlows = DefaultConfig.HistoryFlows
	}
	if cfg.QueueLen <= 0 {
		cfg.QueueLen = DefaultConfig.QueueLen
	}
	e := &Engine{
		cfg:   cfg,
		ring:  make([]rec, cfg.BufferPackets),
		flows: flow.NewTable(cfg.HistoryFlows),
		det:   detect.New(detect.DefaultConfig()),
		st:    stats.New(),
		dns:   map[netip.Addr]dnsName{},
		local: map[netip.Addr]bool{},
	}
	e.det.IsLocal = func(a netip.Addr) bool { return e.local[a] || netutil.IsInternal(a) }
	return e
}

// Prepare resets state for a new capture without starting a source. Used by
// Start and by tests that feed frames with Ingest.
func (e *Engine) Prepare(live bool, lt decode.LinkType, local []netip.Addr, name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resetLocked()
	e.live, e.linkType, e.srcName = live, lt, name
	for _, a := range local {
		e.local[a.Unmap()] = true
	}
	e.startWall = time.Now()
}

func (e *Engine) resetLocked() {
	e.epoch++
	for i := range e.ring {
		e.ring[i] = rec{}
	}
	e.nextSeq = 0
	e.firstTS, e.lastTS, e.lastTick = time.Time{}, time.Time{}, time.Time{}
	e.flows.Reset()
	e.det.Clear()
	e.st.Reset()
	e.dns = map[netip.Addr]dnsName{}
	e.local = map[netip.Addr]bool{}
	e.finished = false
	e.fromHost, e.toHost = 0, 0
	e.lastErr = ""
	e.received.Store(0)
	e.dropped.Store(0)
}

// Start begins capturing from src, replacing any running capture.
func (e *Engine) Start(src capture.Source, kind string) {
	e.Stop()
	// Bump the run ID first so a previous run that is still draining can no
	// longer touch state once it has been reset.
	run := e.runID.Add(1)
	e.Prepare(src.Live(), src.LinkType(), src.LocalAddrs(), src.Name())
	ctx, cancel := context.WithCancel(context.Background())
	frames := make(chan capture.Frame, e.cfg.QueueLen)
	done := make(chan struct{})

	e.mu.Lock()
	e.src, e.srcKind, e.cancel, e.done, e.running = src, kind, cancel, done, true
	if src.Live() && kind != "sim" {
		e.proc = procmap.New()
		go e.proc.Run(ctx, 2*time.Second)
	} else {
		e.proc = nil
	}
	e.mu.Unlock()

	emit := func(f capture.Frame) {
		e.received.Add(1)
		if src.Live() {
			select {
			case frames <- f:
			default:
				e.dropped.Add(1)
			}
			return
		}
		select {
		case frames <- f:
		case <-ctx.Done():
		}
	}
	go func() {
		err := src.Run(ctx, emit)
		if err != nil && !errors.Is(err, context.Canceled) {
			e.mu.Lock()
			if e.runID.Load() == run {
				e.lastErr = err.Error()
			}
			e.mu.Unlock()
		}
		close(frames)
	}()
	go e.process(ctx, frames, done, run)
	if src.Live() {
		go e.ticker(ctx)
	}
}

func (e *Engine) process(ctx context.Context, frames <-chan capture.Frame, done chan struct{}, run uint64) {
	defer close(done)
	batch := make([]capture.Frame, 0, 512)
	for f := range frames {
		batch = append(batch[:0], f)
	drain:
		for len(batch) < cap(batch) {
			select {
			case g, ok := <-frames:
				if !ok {
					break drain
				}
				batch = append(batch, g)
			default:
				break drain
			}
		}
		e.mu.Lock()
		if e.runID.Load() == run {
			for _, f := range batch {
				e.ingestLocked(f)
			}
		}
		e.mu.Unlock()
	}
	e.mu.Lock()
	if e.runID.Load() == run {
		if !e.live && !e.lastTS.IsZero() {
			e.tickLocked(e.lastTS.Add(6 * time.Second))
		}
		e.running = false
		e.finished = ctx.Err() == nil
	}
	e.mu.Unlock()
}

func (e *Engine) ticker(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			e.mu.Lock()
			e.tickLocked(now)
			e.mu.Unlock()
		}
	}
}

// Stop ends the current capture and waits for processing to drain.
func (e *Engine) Stop() {
	e.mu.Lock()
	cancel, done := e.cancel, e.done
	e.cancel, e.done = nil, nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
	e.mu.Lock()
	e.running = false
	e.mu.Unlock()
}

// Ingest processes one frame synchronously (tests and tools).
func (e *Engine) Ingest(f capture.Frame) {
	e.mu.Lock()
	e.ingestLocked(f)
	e.mu.Unlock()
}

// Flush runs a final evaluation tick after synchronous ingestion.
func (e *Engine) Flush() {
	e.mu.Lock()
	if !e.lastTS.IsZero() {
		e.tickLocked(e.lastTS.Add(6 * time.Second))
	}
	e.mu.Unlock()
}

// Clear drops all collected data but keeps capturing.
func (e *Engine) Clear() {
	e.mu.Lock()
	defer e.mu.Unlock()
	local := e.local
	e.resetLocked()
	e.local = local
}

func (e *Engine) ingestLocked(f capture.Frame) {
	lt := e.linkType
	if f.LinkSet {
		lt = f.Link
	}
	p := decode.Decode(f.Data, lt, f.TS, f.WireLen)
	e.nextSeq++
	p.Seq = e.nextSeq
	if e.firstTS.IsZero() {
		e.firstTS = p.TS
	}
	if p.TS.After(e.lastTS) {
		e.lastTS = p.TS
	}

	fl, fromClient, isNew := e.flows.Update(p)
	if fl != nil {
		e.reassembleTLS(p, fl, fromClient)
		if p.IsTCP() && p.InfoIsSummary {
			rs, ra := fl.RelSeq(p, fromClient)
			p.Info = decode.TCPSummary(p, rs, ra)
			if p.App != "" {
				p.Info = p.App + " data · " + p.Info
			}
		}
		if fl.Host == "" {
			if n, ok := e.dns[fl.Server.Addr()]; ok {
				fl.Host, fl.HostFrom = n.name, "dns"
			}
		}
		if isNew && e.proc != nil {
			e.attribute(fl)
		}
	}
	if m := p.DNS; m != nil && (p.App == "DNS" || p.App == "mDNS" || p.App == "LLMNR") {
		if m.Response && m.RCode == 0 && len(m.Questions) > 0 {
			q := strings.TrimSuffix(m.Questions[0].Name, ".")
			for _, a := range m.Answers {
				if a.Addr.IsValid() {
					if len(e.dns) > 200_000 {
						e.dns = map[netip.Addr]dnsName{}
					}
					e.dns[a.Addr.Unmap()] = dnsName{q, p.TS}
				}
			}
		} else if !m.Response && p.App == "DNS" {
			for _, q := range m.Questions {
				e.st.AddQuery(q.Name, p.TS)
			}
		}
	}

	sp := stats.Packet{TS: p.TS, Len: p.WireLen, Src: p.Src, Dst: p.Dst, Transport: p.Transport, Service: p.App, Malformed: p.Malformed, NewFlow: isNew}
	if p.HasEth {
		sp.SrcMAC = decode.MACString(p.SrcMAC)
	}
	var host string
	var flowID uint64
	if fl != nil {
		host, flowID = fl.Host, fl.ID
		if fl.App != "" {
			sp.Service = fl.App
		}
		sp.Domain = fl.Host
		if fl.Transport == "TCP" || fl.Transport == "UDP" {
			sp.PortKey = fl.Transport + "/" + itoa(int(fl.Server.Port()))
		}
	}
	e.st.Add(sp, e.direction(p))
	if p.Src.IsValid() && p.Dst.IsValid() {
		if e.local[p.Src.Unmap()] {
			e.fromHost++
		} else if e.local[p.Dst.Unmap()] {
			e.toHost++
		}
	}
	e.det.Process(p, fl, fromClient, isNew)
	e.ring[(p.Seq-1)%uint64(len(e.ring))] = rec{p: p, host: host, flowID: flowID}

	if !e.live && p.TS.Sub(e.lastTick) >= time.Second {
		e.tickLocked(p.TS)
	}
}

// reassembleTLS joins a ClientHello split across TCP segments so the SNI and
// JA3 are recovered (modern ClientHellos with post-quantum key shares often
// exceed one segment).
func (e *Engine) reassembleTLS(p *decode.Packet, fl *flow.Flow, fromClient bool) {
	if !p.IsTCP() || !fromClient || p.PayLen <= 0 {
		return
	}
	pay := p.Payload()
	if fl.TLSBuf == nil {
		if p.TLS != nil && p.TLS.Incomplete && p.TLS.ClientHello && p.TLS.NeedBytes <= 32*1024 {
			fl.TLSBuf = append([]byte(nil), pay...)
			fl.TLSNeed = p.TLS.NeedBytes
		}
		return
	}
	fl.TLSBuf = append(fl.TLSBuf, pay...)
	if len(fl.TLSBuf) < fl.TLSNeed && len(fl.TLSBuf) < 32*1024 {
		return
	}
	t := decode.ParseTLS(fl.TLSBuf)
	fl.TLSBuf, fl.TLSNeed = nil, 0
	if t == nil || !t.ClientHello {
		return
	}
	p.TLS, p.App = t, "TLS"
	p.Info = t.Summary() + " [reassembled]"
	p.InfoIsSummary = false
	if t.SNI != "" {
		fl.Host, fl.HostFrom = t.SNI, "sni"
	}
	if t.JA3 != "" {
		fl.JA3 = t.JA3
	}
	if len(t.ALPN) > 0 {
		fl.ALPN = t.ALPN[0]
	}
}

func (e *Engine) attribute(fl *flow.Flow) {
	if fl.Transport != "TCP" && fl.Transport != "UDP" {
		return
	}
	var port uint16
	switch {
	case e.local[fl.Client.Addr()]:
		port = fl.Client.Port()
	case e.local[fl.Server.Addr()]:
		port = fl.Server.Port()
	default:
		return
	}
	if o, ok := e.proc.Lookup(fl.Proto, port); ok {
		fl.PID, fl.Process = o.PID, o.Name
	}
}

func (e *Engine) direction(p *decode.Packet) stats.Direction {
	if !p.Src.IsValid() || !p.Dst.IsValid() {
		return stats.DirLocal
	}
	if len(e.local) > 0 {
		s, d := e.local[p.Src.Unmap()], e.local[p.Dst.Unmap()]
		switch {
		case s && !d:
			return stats.DirOut
		case d && !s:
			return stats.DirIn
		case !s && !d && (p.Dst.IsMulticast() || netutil.Classify(p.Dst) == netutil.ScopeBroadcast):
			return stats.DirIn
		}
		return stats.DirLocal
	}
	si, di := netutil.IsInternal(p.Src), netutil.IsInternal(p.Dst)
	switch {
	case si && netutil.IsExternal(p.Dst):
		return stats.DirOut
	case di && netutil.IsExternal(p.Src):
		return stats.DirIn
	}
	return stats.DirLocal
}

func (e *Engine) tickLocked(now time.Time) {
	e.lastTick = now
	e.flows.Expire(now)
	e.det.Tick(now)
	if len(e.dns) > 50_000 {
		for a, n := range e.dns {
			if now.Sub(n.ts) > 30*time.Minute {
				delete(e.dns, a)
			}
		}
	}
}

// now is "current time" for snapshots: wall clock when live, capture time otherwise.
func (e *Engine) nowLocked() time.Time {
	if e.live {
		return time.Now()
	}
	if e.lastTS.IsZero() {
		return time.Now()
	}
	return e.lastTS.Add(time.Second)
}

// SetSimAttacks toggles attack injection when the simulator is running.
func (e *Engine) SetSimAttacks(on bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if s, ok := e.src.(*capture.Sim); ok {
		s.SetAttacks(on)
	}
}

// ---- Detection configuration ----

// DetectConfig returns the detection configuration.
func (e *Engine) DetectConfig() detect.Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.det.Config()
}

// SetDetectConfig replaces thresholds and enabled rules.
func (e *Engine) SetDetectConfig(c detect.Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.det.SetConfig(c)
}

// Rules lists rule metadata with enabled state.
func (e *Engine) Rules() []detect.RuleMeta {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.det.RulesView()
}

// SetBlocklist parses and installs a blocklist; returns unparseable lines.
func (e *Engine) SetBlocklist(text string) []string {
	bl, bad := detect.ParseBlocklist(text)
	e.mu.Lock()
	e.det.Blocklist = bl
	e.mu.Unlock()
	return bad
}

// Blocklist returns the raw blocklist text.
func (e *Engine) Blocklist() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.det.Blocklist.Raw
}

// SetAlertHook calls fn for every newly raised alert (not for repeats of
// an existing one). fn runs with the engine lock held and must not block.
func (e *Engine) SetAlertHook(fn func(detect.Alert)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if fn == nil {
		e.det.OnAlert = nil
		return
	}
	e.det.OnAlert = func(a *detect.Alert, isNew bool) {
		if isNew {
			c := *a
			c.Evidence = nil // the hook gets a snapshot that shares no state
			fn(c)
		}
	}
}

// AckAlert acknowledges one alert (0 = all).
func (e *Engine) AckAlert(id uint64) {
	e.mu.Lock()
	e.det.Ack(id)
	e.mu.Unlock()
}

// ClearAlerts removes all alerts.
func (e *Engine) ClearAlerts() {
	e.mu.Lock()
	e.det.Clear()
	e.mu.Unlock()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
