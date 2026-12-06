// Package stats aggregates live traffic statistics.
package stats

import (
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Direction of a packet relative to the monitored host or network.
type Direction uint8

const (
	DirLocal Direction = iota
	DirIn
	DirOut
)

// TimelineLen is the number of one-second buckets retained.
const TimelineLen = 600

type bucket struct {
	sec                           int64
	bytesIn, bytesOut, bytesLocal uint64
	pkts                          uint64
}

// HostStat accumulates per-address counters.
type HostStat struct {
	Addr      netip.Addr
	MAC       string
	Sent      uint64
	Recv      uint64
	PktsSent  uint64
	PktsRecv  uint64
	FirstSeen time.Time
	LastSeen  time.Time
	Flows     uint64
}

// Counter is a named byte/packet counter.
type Counter struct {
	Bytes, Packets, Flows uint64
	Last                  time.Time
}

// DomainStat counts lookups and traffic per domain.
type DomainStat struct {
	Queries, Flows, Bytes uint64
	Last                  time.Time
}

// Stats is not safe for concurrent use; the engine serialises access.
type Stats struct {
	Start, Last              time.Time
	Packets, Bytes           uint64
	BytesIn, BytesOut, Local uint64
	Malformed                uint64
	timeline                 [TimelineLen]bucket
	Protocols                map[string]*Counter // by service/application
	Transports               map[string]*Counter
	Hosts                    map[netip.Addr]*HostStat
	Ports                    map[string]*Counter // "TCP/443"
	Domains                  map[string]*DomainStat
	Sizes                    [7]uint64
	MaxHosts                 int
}

// SizeLabels names the packet size histogram buckets.
var SizeLabels = []string{"≤64", "65–128", "129–256", "257–512", "513–1024", "1025–1518", ">1518"}

// New creates an empty Stats.
func New() *Stats {
	s := &Stats{MaxHosts: 50000}
	s.Reset()
	return s
}

// Reset clears all counters.
func (s *Stats) Reset() {
	max := s.MaxHosts
	*s = Stats{MaxHosts: max}
	s.Protocols = map[string]*Counter{}
	s.Transports = map[string]*Counter{}
	s.Hosts = map[netip.Addr]*HostStat{}
	s.Ports = map[string]*Counter{}
	s.Domains = map[string]*DomainStat{}
}

func sizeBucket(n int) int {
	switch {
	case n <= 64:
		return 0
	case n <= 128:
		return 1
	case n <= 256:
		return 2
	case n <= 512:
		return 3
	case n <= 1024:
		return 4
	case n <= 1518:
		return 5
	}
	return 6
}

func (s *Stats) counter(m map[string]*Counter, k string) *Counter {
	c := m[k]
	if c == nil {
		c = &Counter{}
		m[k] = c
	}
	return c
}

// Packet describes what Add needs to know about a packet.
type Packet struct {
	TS        time.Time
	Len       int
	Src, Dst  netip.Addr
	SrcMAC    string
	Transport string
	Service   string // application or service name for the protocol mix
	PortKey   string // "TCP/443" for the server side, "" if none
	NewFlow   bool
	Domain    string // host name of the flow (SNI/HTTP/DNS)
	Malformed bool
}

// Add accounts one packet.
func (s *Stats) Add(p Packet, dir Direction) {
	if s.Start.IsZero() || p.TS.Before(s.Start) {
		s.Start = p.TS
	}
	if p.TS.After(s.Last) {
		s.Last = p.TS
	}
	n := uint64(p.Len)
	s.Packets++
	s.Bytes += n
	if p.Malformed {
		s.Malformed++
	}
	sec := p.TS.Unix()
	b := &s.timeline[uint64(sec)%TimelineLen]
	if b.sec != sec {
		*b = bucket{sec: sec}
	}
	b.pkts++
	switch dir {
	case DirIn:
		s.BytesIn += n
		b.bytesIn += n
	case DirOut:
		s.BytesOut += n
		b.bytesOut += n
	default:
		s.Local += n
		b.bytesLocal += n
	}
	s.Sizes[sizeBucket(p.Len)]++
	svc := p.Service
	if svc == "" {
		svc = p.Transport
	}
	if svc != "" {
		c := s.counter(s.Protocols, svc)
		c.Bytes += n
		c.Packets++
		c.Last = p.TS
		if p.NewFlow {
			c.Flows++
		}
	}
	if p.Transport != "" {
		c := s.counter(s.Transports, p.Transport)
		c.Bytes += n
		c.Packets++
	}
	if p.PortKey != "" {
		c := s.counter(s.Ports, p.PortKey)
		c.Bytes += n
		c.Packets++
		c.Last = p.TS
		if p.NewFlow {
			c.Flows++
		}
	}
	if p.Src.IsValid() {
		h := s.host(p.Src, p.TS)
		h.Sent += n
		h.PktsSent++
		if p.SrcMAC != "" {
			h.MAC = p.SrcMAC
		}
		if p.NewFlow {
			h.Flows++
		}
	}
	if p.Dst.IsValid() {
		h := s.host(p.Dst, p.TS)
		h.Recv += n
		h.PktsRecv++
		if p.NewFlow {
			h.Flows++ // a host takes part in a connection whichever side opens it
		}
	}
	if p.Domain != "" {
		d := s.domain(p.Domain, p.TS)
		d.Bytes += n
		if p.NewFlow {
			d.Flows++
		}
	}
}

func (s *Stats) host(a netip.Addr, ts time.Time) *HostStat {
	h := s.Hosts[a]
	if h == nil {
		if len(s.Hosts) >= s.MaxHosts {
			s.pruneHosts()
		}
		h = &HostStat{Addr: a, FirstSeen: ts}
		s.Hosts[a] = h
	}
	h.LastSeen = ts
	return h
}

func (s *Stats) pruneHosts() {
	all := make([]*HostStat, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		all = append(all, h)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Sent+all[i].Recv < all[j].Sent+all[j].Recv })
	for _, h := range all[:len(all)/2] {
		delete(s.Hosts, h.Addr)
	}
}

func (s *Stats) domain(name string, ts time.Time) *DomainStat {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	d := s.Domains[name]
	if d == nil {
		if len(s.Domains) > 20000 {
			for k := range s.Domains {
				delete(s.Domains, k)
				if len(s.Domains) < 15000 {
					break
				}
			}
		}
		d = &DomainStat{}
		s.Domains[name] = d
	}
	d.Last = ts
	return d
}

// AddQuery counts a DNS lookup.
func (s *Stats) AddQuery(name string, ts time.Time) {
	if name == "" || strings.HasSuffix(name, ".arpa") {
		return
	}
	s.domain(name, ts).Queries++
}

// Point is one second of the timeline (bits per second).
type Point struct {
	T     int64   `json:"t"`
	In    float64 `json:"in"`
	Out   float64 `json:"out"`
	Local float64 `json:"local"`
	Pkts  float64 `json:"pkts"`
}

// Timeline returns the last n seconds ending at now (exclusive of the current partial second).
func (s *Stats) Timeline(now time.Time, n int) []Point {
	if n > TimelineLen-1 {
		n = TimelineLen - 1
	}
	end := now.Unix()
	out := make([]Point, 0, n)
	for sec := end - int64(n); sec < end; sec++ {
		b := s.timeline[uint64(sec)%TimelineLen]
		p := Point{T: sec}
		if b.sec == sec {
			p.In, p.Out, p.Local = float64(b.bytesIn*8), float64(b.bytesOut*8), float64(b.bytesLocal*8)
			p.Pkts = float64(b.pkts)
		}
		out = append(out, p)
	}
	return out
}

// Rates returns averaged rates over the last `window` complete seconds.
func (s *Stats) Rates(now time.Time, window int) (pps, bpsIn, bpsOut, bpsLocal float64) {
	tl := s.Timeline(now, window)
	for _, p := range tl {
		pps += p.Pkts
		bpsIn += p.In
		bpsOut += p.Out
		bpsLocal += p.Local
	}
	w := float64(len(tl))
	if w == 0 {
		return
	}
	return pps / w, bpsIn / w, bpsOut / w, bpsLocal / w
}
