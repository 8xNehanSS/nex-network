//go:build windows

package capture

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"golang.org/x/sys/windows"
)

// IsElevated reports whether the process runs with Administrator rights.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// NpcapAvailable reports whether Npcap can be loaded.
func NpcapAvailable() bool { return loadNpcap() == nil }

type ifaceInfo struct {
	name  string
	addrs []netip.Addr
	up    bool
	loop  bool
}

func systemInterfaces() []ifaceInfo {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []ifaceInfo
	for _, ifc := range ifs {
		info := ifaceInfo{name: ifc.Name, up: ifc.Flags&net.FlagUp != 0, loop: ifc.Flags&net.FlagLoopback != 0}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if pn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(pn.IP); ok {
					info.addrs = append(info.addrs, ip.Unmap())
				}
			}
		}
		out = append(out, info)
	}
	return out
}

// HostAddrs returns every address assigned to this machine.
func HostAddrs() []netip.Addr {
	var out []netip.Addr
	for _, i := range systemInterfaces() {
		out = append(out, i.addrs...)
	}
	return out
}

func addrStrings(a []netip.Addr) []string {
	s := make([]string, len(a))
	for i, x := range a {
		s[i] = x.String()
	}
	return s
}

func platformDevices() []Device {
	var devs []Device
	elevated := IsElevated()
	ifs := systemInterfaces()

	// Npcap devices first: they see Ethernet frames, ARP and IPv6.
	if nds, err := npcapDevices(); err == nil {
		for _, d := range nds {
			name := d.desc
			for _, i := range ifs {
				if overlaps(i.addrs, d.addrs) {
					name = i.name
				}
			}
			if d.loopback {
				name = "Loopback"
			}
			if name == "" {
				name = d.name
			}
			devs = append(devs, Device{
				ID: "npcap:" + d.name, Kind: "npcap", Name: name, Description: d.desc,
				Addrs: addrStrings(d.addrs), Available: true,
				Note: "Npcap: Ethernet frames, ARP and IPv6",
			})
		}
	}
	// Raw-socket devices: one per IPv4 address on an up, non-loopback interface.
	for _, i := range ifs {
		if !i.up || i.loop {
			continue
		}
		for _, a := range i.addrs {
			if !a.Is4() || a.IsLinkLocalUnicast() {
				continue
			}
			d := Device{
				ID: "raw:" + a.String(), Kind: "raw", Name: i.name, Addrs: addrStrings(i.addrs),
				Description: fmt.Sprintf("Raw socket on %s (IPv4)", a), Available: elevated,
				Note: "Raw socket: IPv4 only, no Ethernet/ARP",
			}
			if !elevated {
				d.Note = "Requires Administrator"
			}
			devs = append(devs, d)
		}
	}
	sort.SliceStable(devs, func(a, b int) bool {
		return devs[a].Available && !devs[b].Available
	})
	return devs
}

func overlaps(a, b []netip.Addr) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func openPlatform(id string, opts Options) (Source, error) {
	switch {
	case strings.HasPrefix(id, "raw:"):
		ip, err := netip.ParseAddr(strings.TrimPrefix(id, "raw:"))
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("bad raw device %q", id)
		}
		name := ip.String()
		var addrs []netip.Addr
		for _, i := range systemInterfaces() {
			for _, a := range i.addrs {
				if a == ip {
					name, addrs = i.name, i.addrs
				}
			}
		}
		src := &rawSource{name: name + " (raw socket)", ip: ip, addrs: addrs}
		fd, err := src.open() // fail fast (e.g. not elevated)
		if err != nil {
			return nil, err
		}
		windows.Closesocket(fd)
		return src, nil
	case strings.HasPrefix(id, "npcap:"):
		dev := strings.TrimPrefix(id, "npcap:")
		nds, err := npcapDevices()
		if err != nil {
			return nil, err
		}
		src := &npcapSource{dev: dev, display: dev, opts: opts}
		for _, d := range nds {
			if d.name == dev {
				src.addrs = d.addrs
				src.display = d.desc
				for _, i := range systemInterfaces() {
					if overlaps(i.addrs, d.addrs) {
						src.display = i.name
					}
				}
			}
		}
		if err := src.open(); err != nil {
			return nil, err
		}
		return src, nil
	}
	return nil, fmt.Errorf("unknown device %q", id)
}
