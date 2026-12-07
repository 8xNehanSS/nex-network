package engine

import (
	"net/netip"
	"testing"
	"time"

	"nexnetwork/internal/capture"
	"nexnetwork/internal/craft"
	"nexnetwork/internal/decode"
)

// liveEngine is an engine in the state Start leaves it in for a live source
// of this kind, fed by hand with Ingest.
func liveEngine(kind string, local ...netip.Addr) *Engine {
	e := New(Config{BufferPackets: 1000})
	e.Prepare(true, decode.LinkRaw, local, "Wi-Fi")
	e.mu.Lock()
	e.running, e.srcKind = true, kind
	e.mu.Unlock()
	return e
}

// runningFor pretends the capture started d ago.
func runningFor(e *Engine, d time.Duration) {
	e.mu.Lock()
	e.startWall = time.Now().Add(-d)
	e.mu.Unlock()
}

func sendUDP(e *Engine, src, dst netip.Addr, n int, size int) {
	for i := 0; i < n; i++ {
		pkt := craft.IPv4(src, dst, 17, 64, uint16(i), craft.UDP(src, dst, 50000, 443, make([]byte, size)))
		e.Ingest(capture.Frame{Data: pkt, TS: time.Now(), WireLen: len(pkt)})
	}
}

func TestHintNoPackets(t *testing.T) {
	e := liveEngine("raw", netip.MustParseAddr("192.168.1.20"))
	if h := e.Dashboard(60).Hint; h != "" {
		t.Fatalf("hint right after starting = %q, want none", h)
	}
	runningFor(e, 6*time.Second)
	if h := e.Dashboard(60).Hint; h != HintNoPackets {
		t.Fatalf("hint after 6s of silence = %q, want %q", h, HintNoPackets)
	}
	sendUDP(e, netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("192.168.1.1"), 1, 10)
	if h := e.Dashboard(60).Hint; h != "" {
		t.Fatalf("hint once a packet arrived = %q, want none", h)
	}

	// Npcap gets the same hint; the simulator and a stopped capture never do.
	np := liveEngine("npcap")
	runningFor(np, time.Minute)
	if h := np.Dashboard(60).Hint; h != HintNoPackets {
		t.Errorf("npcap hint = %q, want %q", h, HintNoPackets)
	}
	sim := liveEngine("sim")
	runningFor(sim, time.Minute)
	if h := sim.Dashboard(60).Hint; h != "" {
		t.Errorf("simulator hint = %q, want none", h)
	}
	np.mu.Lock()
	np.running = false
	np.mu.Unlock()
	if h := np.Dashboard(60).Hint; h != "" {
		t.Errorf("stopped capture hint = %q, want none", h)
	}
}

func TestHintOutboundOnly(t *testing.T) {
	host := netip.MustParseAddr("192.168.1.20")
	remote := netip.MustParseAddr("93.184.216.34")

	e := liveEngine("raw", host)
	sendUDP(e, host, remote, 40, 200)
	// The firewall lets multicast from other devices through (SSDP, mDNS);
	// it is not a reply and must not hide the hint, however large.
	sendUDP(e, netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("239.255.255.250"), 30, 1000)
	runningFor(e, 6*time.Second)
	if h := e.Dashboard(60).Hint; h != "" {
		t.Fatalf("hint after 6s = %q, want none yet", h)
	}
	runningFor(e, 11*time.Second)
	if h := e.Dashboard(60).Hint; h != HintOutboundOnly {
		t.Fatalf("hint with only outbound traffic = %q, want %q", h, HintOutboundOnly)
	}
	// Replies show up (for example once the firewall allows them).
	sendUDP(e, remote, host, 40, 400)
	if h := e.Dashboard(60).Hint; h != "" {
		t.Fatalf("hint with replies arriving = %q, want none", h)
	}

	// Npcap sees below the firewall, so the hint is for raw sockets only.
	np := liveEngine("npcap", host)
	sendUDP(np, host, remote, 40, 200)
	runningFor(np, time.Minute)
	if h := np.Dashboard(60).Hint; h != "" {
		t.Errorf("npcap outbound-only hint = %q, want none", h)
	}
}
