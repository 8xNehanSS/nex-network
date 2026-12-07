//go:build windows

package capture

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// TestRawSocketCapture captures live on the interface that carries the
// default route. It needs Administrator rights, so it is skipped otherwise;
// run it from an elevated prompt:
//
//	go test -run TestRawSocketCapture -v ./internal/capture
//
// It fails if this computer's own outbound packets are not seen, and logs
// whether replies arrive: Windows Firewall filters inbound packets before a
// raw socket receives them unless the program is allowed in.
func TestRawSocketCapture(t *testing.T) {
	if !IsElevated() {
		t.Skip("raw sockets need Administrator rights: run this test from an elevated prompt")
	}
	ip := defaultRouteAddr()
	if !ip.IsValid() {
		t.Skip("no default route")
	}
	src, err := Open("raw:"+ip.String(), Options{})
	if err != nil {
		t.Fatalf("open raw socket on %s: %v", ip, err)
	}
	probe := netip.MustParseAddr("192.0.2.1") // documentation address: nothing answers
	var frames, out, probes, in, other atomic.Int64

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- src.Run(ctx, func(f Frame) {
			frames.Add(1)
			if len(f.Data) < 20 || f.Data[0]>>4 != 4 {
				return
			}
			s := netip.AddrFrom4([4]byte(f.Data[12:16]))
			d := netip.AddrFrom4([4]byte(f.Data[16:20]))
			switch {
			case s == ip && d == probe:
				probes.Add(1)
				out.Add(1)
			case s == ip:
				out.Add(1)
			case d == ip:
				in.Add(1)
			default: // multicast or broadcast from other devices
				other.Add(1)
			}
		})
	}()

	// Give the socket a moment, then make traffic in both directions.
	time.Sleep(500 * time.Millisecond)
	for i := 0; i < 5; i++ {
		if c, err := net.Dial("udp4", probe.String()+":9"); err == nil {
			c.Write([]byte("nexnetwork raw socket test"))
			c.Close()
		}
		// A unique name so the answer cannot come from the DNS cache.
		lctx, lcancel := context.WithTimeout(ctx, time.Second)
		net.DefaultResolver.LookupHost(lctx, fmt.Sprintf("nex-%d.example.com", time.Now().UnixNano()))
		lcancel()
		time.Sleep(300 * time.Millisecond)
	}
	<-ctx.Done()
	if err := <-done; err != nil {
		t.Fatalf("capture stopped with an error: %v", err)
	}

	t.Logf("interface %s (%s): %d frames, %d outbound (%d test probes), %d inbound, %d multicast or broadcast",
		src.Name(), ip, frames.Load(), out.Load(), probes.Load(), in.Load(), other.Load())
	if probes.Load() == 0 {
		t.Fatalf("none of the 5 test packets to %s were captured: the raw socket is not seeing this interface's traffic", probe)
	}
	if in.Load() == 0 {
		t.Logf("no inbound packets were captured: Windows Firewall is most likely filtering them. " +
			"Allow NexNetwork through Windows Firewall or install Npcap to see replies.")
	}
}
