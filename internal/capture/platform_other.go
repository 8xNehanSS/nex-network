//go:build !windows

package capture

import (
	"net"
	"net/netip"
	"os"
)

// IsElevated reports whether the process runs as root.
func IsElevated() bool { return os.Geteuid() == 0 }

// NpcapAvailable is always false outside Windows.
func NpcapAvailable() bool { return false }

// HostAddrs returns every address assigned to this machine.
func HostAddrs() []netip.Addr {
	var out []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if pn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(pn.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

func platformDevices() []Device { return nil }

func openPlatform(id string, opts Options) (Source, error) { return nil, ErrUnsupported }
