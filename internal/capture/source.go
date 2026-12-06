// Package capture provides packet sources: Windows raw sockets, Npcap,
// pcap/pcapng file replay and a traffic simulator.
package capture

import (
	"context"
	"errors"
	"net/netip"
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
	devs = append(devs, Device{
		ID: SimDeviceID, Kind: "sim", Name: "Simulated network (demo)", Available: true,
		Description: "Synthetic home network with browsing, streaming and injected attacks",
	})
	return devs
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
