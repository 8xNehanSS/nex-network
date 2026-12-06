//go:build windows

package capture

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"nexnetwork/internal/decode"
)

// Npcap is loaded dynamically from %SystemRoot%\System32\Npcap so the program
// builds without CGO and runs on machines without Npcap.

var (
	npcapOnce sync.Once
	npcapErr  error
	pcap      struct {
		findAllDevs, freeAllDevs, openLive, close, nextEx, datalink, geterr,
		compile, setFilter, freeCode, setBuff, stats *windows.LazyProc
	}
)

func loadNpcap() error {
	npcapOnce.Do(func() {
		sys, err := windows.GetSystemDirectory()
		if err != nil {
			npcapErr = err
			return
		}
		dir := filepath.Join(sys, "Npcap")
		path := filepath.Join(dir, "wpcap.dll")
		if _, err := os.Stat(path); err != nil {
			npcapErr = ErrNoNpcap
			return
		}
		// wpcap.dll depends on Packet.dll in the same directory.
		_ = windows.SetDllDirectory(dir)
		dll := windows.NewLazyDLL(path)
		if err := dll.Load(); err != nil {
			npcapErr = fmt.Errorf("loading Npcap: %w", err)
			return
		}
		pcap.findAllDevs = dll.NewProc("pcap_findalldevs")
		pcap.freeAllDevs = dll.NewProc("pcap_freealldevs")
		pcap.openLive = dll.NewProc("pcap_open_live")
		pcap.close = dll.NewProc("pcap_close")
		pcap.nextEx = dll.NewProc("pcap_next_ex")
		pcap.datalink = dll.NewProc("pcap_datalink")
		pcap.geterr = dll.NewProc("pcap_geterr")
		pcap.compile = dll.NewProc("pcap_compile")
		pcap.setFilter = dll.NewProc("pcap_setfilter")
		pcap.freeCode = dll.NewProc("pcap_freecode")
		pcap.setBuff = dll.NewProc("pcap_setbuff")
		pcap.stats = dll.NewProc("pcap_stats")
		for _, p := range []*windows.LazyProc{pcap.findAllDevs, pcap.openLive, pcap.nextEx, pcap.datalink, pcap.close} {
			if err := p.Find(); err != nil {
				npcapErr = fmt.Errorf("Npcap is missing %s", p.Name)
				return
			}
		}
	})
	return npcapErr
}

// C structures (64-bit layout).
type pcapIf struct {
	next        uintptr
	name        *byte
	description *byte
	addresses   uintptr
	flags       uint32
}

type pcapAddr struct {
	next      uintptr
	addr      uintptr
	netmask   uintptr
	broadaddr uintptr
	dstaddr   uintptr
}

type pcapPkthdr struct {
	sec    int32 // struct timeval uses 32-bit longs on Windows
	usec   int32
	caplen uint32
	len    uint32
}

type bpfProgram struct {
	len   uint32
	_     uint32
	insns uintptr
}

// cptr converts a C pointer obtained from Npcap into an unsafe.Pointer. The
// memory is owned by Npcap (not the Go heap), so this is safe.
func cptr(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

func sockaddrIP(p uintptr) (netip.Addr, bool) {
	if p == 0 {
		return netip.Addr{}, false
	}
	fam := *(*uint16)(cptr(p))
	switch fam {
	case windows.AF_INET:
		b := (*[8]byte)(cptr(p))
		return netip.AddrFrom4([4]byte(b[4:8])), true
	case windows.AF_INET6:
		b := (*[24]byte)(cptr(p))
		return netip.AddrFrom16([16]byte(b[8:24])), true
	}
	return netip.Addr{}, false
}

type npcapDev struct {
	name, desc string
	addrs      []netip.Addr
	loopback   bool
}

func npcapDevices() ([]npcapDev, error) {
	if err := loadNpcap(); err != nil {
		return nil, err
	}
	var all uintptr
	errbuf := make([]byte, 512)
	r, _, _ := pcap.findAllDevs.Call(uintptr(unsafe.Pointer(&all)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r) != 0 {
		return nil, errors.New("pcap_findalldevs: " + windows.BytePtrToString(&errbuf[0]))
	}
	defer pcap.freeAllDevs.Call(all)
	var out []npcapDev
	for p := all; p != 0; {
		d := (*pcapIf)(cptr(p))
		dev := npcapDev{name: windows.BytePtrToString(d.name), loopback: d.flags&1 != 0}
		if d.description != nil {
			dev.desc = windows.BytePtrToString(d.description)
		}
		for a := d.addresses; a != 0; {
			pa := (*pcapAddr)(cptr(a))
			if ip, ok := sockaddrIP(pa.addr); ok {
				dev.addrs = append(dev.addrs, ip)
			}
			a = pa.next
		}
		out = append(out, dev)
		p = d.next
	}
	return out, nil
}

type npcapSource struct {
	dev     string
	display string
	addrs   []netip.Addr
	opts    Options
	link    decode.LinkType
	handle  uintptr
}

func cstring(s string) *byte {
	b, _ := windows.BytePtrFromString(s)
	return b
}

func (n *npcapSource) Name() string              { return n.display }
func (n *npcapSource) LinkType() decode.LinkType { return n.link }
func (n *npcapSource) Live() bool                { return true }
func (n *npcapSource) LocalAddrs() []netip.Addr  { return n.addrs }

// open is called by openPlatform so errors surface before capture starts.
func (n *npcapSource) open() error {
	if err := loadNpcap(); err != nil {
		return err
	}
	errbuf := make([]byte, 512)
	promisc := uintptr(0)
	if n.opts.Promiscuous {
		promisc = 1
	}
	h, _, _ := pcap.openLive.Call(uintptr(unsafe.Pointer(cstring(n.dev))), 262144, promisc, 200, uintptr(unsafe.Pointer(&errbuf[0])))
	if h == 0 {
		return errors.New("pcap_open_live: " + windows.BytePtrToString(&errbuf[0]))
	}
	n.handle = h
	if pcap.setBuff.Find() == nil {
		pcap.setBuff.Call(h, 32<<20)
	}
	lt, _, _ := pcap.datalink.Call(h)
	n.link = decode.LinkType(uint32(lt))
	if n.opts.BPF != "" {
		var prog bpfProgram
		r, _, _ := pcap.compile.Call(h, uintptr(unsafe.Pointer(&prog)), uintptr(unsafe.Pointer(cstring(n.opts.BPF))), 1, 0xffffffff)
		if int32(r) != 0 {
			msg := n.lastError()
			pcap.close.Call(h)
			return fmt.Errorf("capture filter %q: %s", n.opts.BPF, msg)
		}
		r, _, _ = pcap.setFilter.Call(h, uintptr(unsafe.Pointer(&prog)))
		pcap.freeCode.Call(uintptr(unsafe.Pointer(&prog)))
		if int32(r) != 0 {
			msg := n.lastError()
			pcap.close.Call(h)
			return fmt.Errorf("pcap_setfilter: %s", msg)
		}
	}
	return nil
}

func (n *npcapSource) lastError() string {
	p, _, _ := pcap.geterr.Call(n.handle)
	if p == 0 {
		return "unknown error"
	}
	return windows.BytePtrToString((*byte)(cptr(p)))
}

func (n *npcapSource) Run(ctx context.Context, emit func(Frame)) error {
	if n.handle == 0 {
		if err := n.open(); err != nil {
			return err
		}
	}
	defer func() {
		pcap.close.Call(n.handle)
		n.handle = 0
	}()
	var hdr, data uintptr
	for ctx.Err() == nil {
		r, _, _ := pcap.nextEx.Call(n.handle, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
		switch int32(r) {
		case 1:
			h := (*pcapPkthdr)(cptr(hdr))
			if h.caplen == 0 || h.caplen > 262144 {
				continue
			}
			buf := make([]byte, h.caplen)
			copy(buf, unsafe.Slice((*byte)(cptr(data)), h.caplen))
			emit(Frame{Data: buf, TS: time.Unix(int64(h.sec), int64(h.usec)*1000), WireLen: int(h.len)})
		case 0:
			// read timeout: loop to check for cancellation
		case -2:
			return nil
		default:
			return errors.New("pcap_next_ex: " + n.lastError())
		}
	}
	return nil
}
