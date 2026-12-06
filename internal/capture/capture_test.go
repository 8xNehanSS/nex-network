package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nexnetwork/internal/decode"
)

func simFrames(t *testing.T, d time.Duration, attacks bool) []Frame {
	t.Helper()
	var out []Frame
	NewSim(42, attacks).RunVirtual(time.Unix(1_800_000_000, 0), d, func(f Frame) { out = append(out, f) })
	return out
}

func TestSimFramesDecodeCleanly(t *testing.T) {
	frames := simFrames(t, 270*time.Second, true) // one full attack cycle
	if len(frames) < 10000 {
		t.Fatalf("expected a busy network, got %d frames", len(frames))
	}
	seen := map[string]int{}
	var last time.Time
	for i, f := range frames {
		if f.TS.Before(last) {
			t.Fatalf("frame %d out of order", i)
		}
		last = f.TS
		p := decode.Decode(f.Data, decode.LinkEthernet, f.TS, f.WireLen)
		if p.Malformed {
			t.Fatalf("frame %d malformed: %s", i, p.Info)
		}
		seen[p.Proto()]++
	}
	for _, want := range []string{"DNS", "TLS", "QUIC", "ARP", "NTP", "SSDP", "mDNS", "HTTP", "SSH", "FTP", "Telnet", "SNMP", "DHCP", "ICMP", "TCP", "SMB2", "RDP"} {
		if seen[want] == 0 {
			t.Errorf("simulator produced no %s packets (saw %v)", want, seen)
		}
	}
}

func TestPcapRoundTrip(t *testing.T) {
	frames := simFrames(t, 20*time.Second, false)
	var buf bytes.Buffer
	w, err := NewPcapWriter(&buf, decode.LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range frames {
		if err := w.Write(f.TS, f.Data, f.WireLen); err != nil {
			t.Fatal(err)
		}
	}
	w.Flush()
	path := filepath.Join(t.TempDir(), "rt.pcap")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	src, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if src.LinkType() != decode.LinkEthernet || src.Live() {
		t.Fatalf("unexpected file source properties")
	}
	var got []Frame
	if err := src.Run(context.Background(), func(f Frame) { got = append(got, f) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(frames) {
		t.Fatalf("read %d frames, wrote %d", len(got), len(frames))
	}
	for i := range got {
		if !bytes.Equal(got[i].Data, frames[i].Data) || got[i].TS.UnixMicro() != frames[i].TS.UnixMicro() {
			t.Fatalf("frame %d differs after round trip", i)
		}
	}
}

func TestPcapNG(t *testing.T) {
	le := binary.LittleEndian
	block := func(typ uint32, body []byte) []byte {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		b := make([]byte, 8, 12+len(body))
		le.PutUint32(b, typ)
		le.PutUint32(b[4:], uint32(12+len(body)))
		b = append(b, body...)
		return le.AppendUint32(b, uint32(12+len(body)))
	}
	shb := []byte{0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	idb := []byte{1, 0, 0, 0, 0, 0, 4, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0} // Ethernet, if_tsresol=9 (ns)
	frame := simFrames(t, 2*time.Second, false)[0]
	ts := uint64(1_800_000_000_123456789)
	epb := make([]byte, 20)
	le.PutUint32(epb[4:], uint32(ts>>32))
	le.PutUint32(epb[8:], uint32(ts))
	le.PutUint32(epb[12:], uint32(len(frame.Data)))
	le.PutUint32(epb[16:], uint32(len(frame.Data)))
	epb = append(epb, frame.Data...)
	var file []byte
	file = append(file, block(0x0a0d0d0a, shb)...)
	file = append(file, block(1, idb)...)
	file = append(file, block(6, epb)...)
	path := filepath.Join(t.TempDir(), "x.pcapng")
	os.WriteFile(path, file, 0o600)
	src, err := OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []Frame
	if err := src.Run(context.Background(), func(f Frame) { got = append(got, f) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !bytes.Equal(got[0].Data, frame.Data) {
		t.Fatalf("pcapng: got %d frames", len(got))
	}
	if got[0].TS.UnixNano() != int64(ts) {
		t.Errorf("pcapng nanosecond timestamp: got %d want %d", got[0].TS.UnixNano(), ts)
	}
}

func TestOpenFileRejectsGarbage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "junk.pcap")
	os.WriteFile(path, []byte("hello world, definitely not a capture"), 0o600)
	if _, err := OpenFile(path); err == nil {
		t.Fatal("expected error for non-capture file")
	}
}
