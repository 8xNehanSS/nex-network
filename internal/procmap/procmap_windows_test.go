//go:build windows

package procmap

import (
	"net"
	"os"
	"strings"
	"testing"
)

func TestFindsOwnListener(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	m := New()
	if err := m.Refresh(); err != nil {
		t.Fatal(err)
	}
	for proto, addr := range map[uint8]net.Addr{6: l.Addr(), 17: u.LocalAddr()} {
		var port int
		switch a := addr.(type) {
		case *net.TCPAddr:
			port = a.Port
		case *net.UDPAddr:
			port = a.Port
		}
		o, ok := m.Lookup(proto, uint16(port))
		if !ok || o.PID != uint32(os.Getpid()) {
			t.Fatalf("proto %d port %d: got %+v ok=%v, want pid %d", proto, port, o, ok, os.Getpid())
		}
		if !strings.HasSuffix(strings.ToLower(o.Name), ".exe") {
			t.Errorf("process name %q", o.Name)
		}
	}
}
