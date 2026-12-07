package capture

import (
	"net/netip"
	"slices"
	"testing"
)

func ids(devs []Device) []string {
	out := make([]string, len(devs))
	for i, d := range devs {
		out[i] = d.ID
	}
	return out
}

// The layout that left live capture empty: the Mobile Hotspot adapter is
// listed before Wi-Fi, and the first usable device used to be picked.
func TestRankDevicesPutsDefaultRouteFirst(t *testing.T) {
	devs := []Device{
		{ID: "raw:192.168.137.1", Kind: "raw", Name: "Local Area Connection* 10", Addrs: []string{"192.168.137.1"}, Available: true},
		{ID: "raw:10.0.0.5", Kind: "raw", Name: "Wi-Fi", Addrs: []string{"10.0.0.5", "192.168.1.6"}, Available: true},
		{ID: "raw:192.168.1.6", Kind: "raw", Name: "Wi-Fi", Addrs: []string{"10.0.0.5", "192.168.1.6"}, Available: true},
		{ID: "raw:172.16.0.9", Kind: "raw", Name: "Ethernet", Addrs: []string{"172.16.0.9"}, Available: false},
	}
	rankDevices(devs, netip.MustParseAddr("192.168.1.6"))
	want := []string{"raw:192.168.1.6", "raw:192.168.137.1", "raw:10.0.0.5", "raw:172.16.0.9"}
	if got := ids(devs); !slices.Equal(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	for _, d := range devs {
		if d.Primary != (d.ID == "raw:192.168.1.6") {
			t.Errorf("%s primary = %v", d.ID, d.Primary)
		}
	}
}

func TestRankDevicesNpcapAndUnavailable(t *testing.T) {
	devs := []Device{
		{ID: "npcap:A", Kind: "npcap", Addrs: []string{"192.168.137.1"}, Available: true},
		{ID: "raw:192.168.1.6", Kind: "raw", Addrs: []string{"192.168.1.6"}, Available: false},
		{ID: "npcap:B", Kind: "npcap", Addrs: []string{"fe80::1", "192.168.1.6"}, Available: true},
	}
	rankDevices(devs, netip.MustParseAddr("192.168.1.6"))
	// Usable first; within usable, the default-route adapter leads. An
	// unusable primary stays behind every usable device.
	want := []string{"npcap:B", "npcap:A", "raw:192.168.1.6"}
	if got := ids(devs); !slices.Equal(got, want) {
		t.Fatalf("order = %v, want %v", got, want)
	}
	if !devs[0].Primary || devs[1].Primary || !devs[2].Primary {
		t.Errorf("primary flags = %v %v %v", devs[0].Primary, devs[1].Primary, devs[2].Primary)
	}

	// No default route (offline): order kept apart from availability.
	devs = []Device{{ID: "raw:a", Kind: "raw", Available: true}, {ID: "raw:b", Kind: "raw", Available: true}}
	rankDevices(devs, netip.Addr{})
	if got := ids(devs); !slices.Equal(got, []string{"raw:a", "raw:b"}) || devs[0].Primary || devs[1].Primary {
		t.Fatalf("offline order = %v", got)
	}
}

func TestDefaultRouteAddrIsLocal(t *testing.T) {
	a := defaultRouteAddr()
	if !a.IsValid() {
		t.Skip("no default route on this machine")
	}
	if !slices.Contains(HostAddrs(), a) {
		t.Fatalf("default-route address %s is not one of this machine's addresses %v", a, HostAddrs())
	}
}
