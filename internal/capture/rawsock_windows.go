//go:build windows

package capture

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"nexnetwork/internal/decode"
)

const (
	sioRcvAll = 0x98000001
	rcvAllOn  = 1
	rcvAllOff = 0
)

// rawSource captures IPv4 packets on one interface with a Winsock raw socket
// in SIO_RCVALL mode. It needs Administrator rights and sees IP (not Ethernet)
// frames, inbound and outbound.
type rawSource struct {
	name  string
	ip    netip.Addr
	addrs []netip.Addr
}

func (r *rawSource) Name() string              { return r.name }
func (r *rawSource) LinkType() decode.LinkType { return decode.LinkRaw }
func (r *rawSource) Live() bool                { return true }
func (r *rawSource) LocalAddrs() []netip.Addr  { return r.addrs }

func (r *rawSource) open() (windows.Handle, error) {
	var wsa windows.WSAData
	if err := windows.WSAStartup(0x0202, &wsa); err != nil {
		return windows.InvalidHandle, fmt.Errorf("WSAStartup: %w", err)
	}
	fd, err := windows.Socket(windows.AF_INET, windows.SOCK_RAW, windows.IPPROTO_IP)
	if err != nil {
		if errors.Is(err, windows.WSAEACCES) {
			return windows.InvalidHandle, ErrNeedsAdmin
		}
		return windows.InvalidHandle, fmt.Errorf("raw socket: %w", err)
	}
	fail := func(what string, err error) (windows.Handle, error) {
		windows.Closesocket(fd)
		if errors.Is(err, windows.WSAEACCES) {
			return windows.InvalidHandle, ErrNeedsAdmin
		}
		return windows.InvalidHandle, fmt.Errorf("%s: %w", what, err)
	}
	if err := windows.Bind(fd, &windows.SockaddrInet4{Addr: r.ip.As4()}); err != nil {
		return fail("bind to "+r.ip.String(), err)
	}
	if err := windows.SetsockoptInt(fd, windows.IPPROTO_IP, windows.IP_HDRINCL, 1); err != nil {
		return fail("IP_HDRINCL", err)
	}
	// Large kernel buffer to ride out bursts; short timeout so Stop is responsive.
	_ = windows.SetsockoptInt(fd, windows.SOL_SOCKET, windows.SO_RCVBUF, 64<<20)
	if err := windows.SetsockoptInt(fd, windows.SOL_SOCKET, windows.SO_RCVTIMEO, 250); err != nil {
		return fail("SO_RCVTIMEO", err)
	}
	in := uint32(rcvAllOn)
	var ret uint32
	if err := windows.WSAIoctl(fd, sioRcvAll, (*byte)(unsafe.Pointer(&in)), 4, nil, 0, &ret, nil, 0); err != nil {
		return fail("SIO_RCVALL", err)
	}
	return fd, nil
}

func (r *rawSource) Run(ctx context.Context, emit func(Frame)) error {
	fd, err := r.open()
	if err != nil {
		return err
	}
	defer func() {
		off := uint32(rcvAllOff)
		var ret uint32
		windows.WSAIoctl(fd, sioRcvAll, (*byte)(unsafe.Pointer(&off)), 4, nil, 0, &ret, nil, 0)
		windows.Closesocket(fd)
	}()
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		var n, flags uint32
		wb := windows.WSABuf{Len: uint32(len(buf)), Buf: &buf[0]}
		if err := windows.WSARecv(fd, &wb, 1, &n, &flags, nil, nil); err != nil {
			if errors.Is(err, windows.WSAETIMEDOUT) || errors.Is(err, windows.WSAEMSGSIZE) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("receive: %w", err)
		}
		if n == 0 {
			continue
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		emit(Frame{Data: data, TS: time.Now(), WireLen: int(n)})
	}
	return nil
}
