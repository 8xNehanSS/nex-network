// Package capture provides packet sources: Windows raw sockets, Npcap,
// pcap/pcapng file replay and a traffic simulator.
package capture

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"nexnetwork/internal/decode"
)

// Frame is one captured frame.
type Frame struct {
	Data    []byte
	TS      time.Time
	WireLen int
	Link    decode.LinkType // used when LinkSet is true (pcapng with mixed interfaces)
	LinkSet bool
}

// Source produces frames until its context is cancelled or input ends.
type Source interface {
	Name() string
	LinkType() decode.LinkType
	// Live reports whether timestamps follow the wall clock.
	Live() bool
	// LocalAddrs lists the capturing host's own addresses, if known.
	LocalAddrs() []netip.Addr
	// Run blocks while capturing, passing frames to emit.
	Run(ctx context.Context, emit func(Frame)) error
}

// Device describes a selectable capture source.
type Device struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"` // raw, npcap, sim
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Addrs       []string `json:"addrs"`
	Note        string   `json:"note"`
	Available   bool     `json:"available"`
	// Primary marks the interface that carries this computer's internet
	// traffic (the default route). Virtual adapters such as Mobile Hotspot
	// are often listed before it but see nothing.
	Primary bool `json:"primary"`
}

// Options tune live capture.
type Options struct {
	Promiscuous bool
	BPF         string // capture filter (Npcap only)
	SimAttacks  bool
}

// Errors returned by Open.
var (
	ErrNeedsAdmin  = errors.New("raw socket capture requires Administrator rights: use \"Restart as Administrator\" or install Npcap")
	ErrNoNpcap     = errors.New("Npcap is not installed (https://npcap.com)")
	ErrUnsupported = errors.New("live capture is not supported on this platform in this build; open a capture file or use the simulator")
)

// SimDeviceID selects the built-in traffic simulator.
const SimDeviceID = "sim"

// ListDevices returns every capture source available on this machine.
func ListDevices() []Device {
	devs := platformDevices()
	rankDevices(devs, defaultRouteAddr())
	devs = append(devs, Device{
		ID: SimDeviceID, Kind: "sim", Name: "Simulated network (demo)", Available: true,
		Description: "Synthetic home network with browsing, streaming and injected attacks",
	})
	return devs
}

// defaultRouteAddr returns the local IPv4 address this computer uses to
// reach the internet. Connecting a UDP socket only looks up the route;
// nothing is sent, and 192.0.2.1 is a documentation address (RFC 5737).
func defaultRouteAddr() netip.Addr {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(ua.IP); ok && !ip.Unmap().IsUnspecified() {
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}

// rankDevices marks the devices on the default route as Primary and orders
// the list: usable devices first, primary ones leading each group.
func rankDevices(devs []Device, primary netip.Addr) {
	if primary.IsValid() {
		p := primary.String()
		for i := range devs {
			d := &devs[i]
			if d.Kind == "raw" {
				// One raw device per address: only the routed one is primary.
				d.Primary = d.ID == "raw:"+p
				continue
			}
			for _, a := range d.Addrs {
				if a == p {
					d.Primary = true
				}
			}
		}
	}
	sort.SliceStable(devs, func(a, b int) bool {
		if devs[a].Available != devs[b].Available {
			return devs[a].Available
		}
		return devs[a].Primary && !devs[b].Primary
	})
}

// Open creates a source for a device ID returned by ListDevices.
func Open(id string, opts Options) (Source, error) {
	if id == SimDeviceID {
		return NewSim(time.Now().UnixNano(), opts.SimAttacks), nil
	}
	if strings.HasPrefix(id, "raw:") || strings.HasPrefix(id, "npcap:") {
		return openPlatform(id, opts)
	}
	return nil, errors.New("unknown capture device " + id)
}
