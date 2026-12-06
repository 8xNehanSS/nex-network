//go:build windows

package procmap

import (
	"encoding/binary"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcp  = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdp  = iphlpapi.NewProc("GetExtendedUdpTable")
	errInsufficientBufN = uintptr(windows.ERROR_INSUFFICIENT_BUFFER)
)

const (
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
)

func fetch(proc *windows.LazyProc, af uint32, class uintptr) ([]byte, error) {
	size := uint32(64 * 1024)
	for i := 0; i < 4; i++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), class, 0)
		switch r {
		case 0:
			return buf[:size], nil
		case errInsufficientBufN:
			size += 16 * 1024
			continue
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, errors.New("socket table keeps growing")
}

// port fields are DWORDs holding the port in network byte order in the low 16 bits.
func portOf(dw uint32) uint16 { return uint16(dw&0xff)<<8 | uint16(dw>>8&0xff) }

func snapshot() (map[key]uint32, map[uint32]string, error) {
	owners := map[key]uint32{}
	le := binary.LittleEndian
	type table struct {
		proc            *windows.LazyProc
		af              uint32
		class           uintptr
		proto           uint8
		rowSize, portAt int
		pidAt           int
	}
	tables := []table{
		{procGetExtendedTcp, windows.AF_INET, tcpTableOwnerPIDAll, 6, 24, 8, 20},
		{procGetExtendedTcp, windows.AF_INET6, tcpTableOwnerPIDAll, 6, 56, 20, 52},
		{procGetExtendedUdp, windows.AF_INET, udpTableOwnerPID, 17, 12, 4, 8},
		{procGetExtendedUdp, windows.AF_INET6, udpTableOwnerPID, 17, 28, 20, 24},
	}
	var firstErr error
	for _, t := range tables {
		buf, err := fetch(t.proc, t.af, t.class)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if len(buf) < 4 {
			continue
		}
		n := int(le.Uint32(buf))
		for i := 0; i < n; i++ {
			off := 4 + i*t.rowSize
			if off+t.rowSize > len(buf) {
				break
			}
			row := buf[off : off+t.rowSize]
			owners[key{t.proto, portOf(le.Uint32(row[t.portAt:]))}] = le.Uint32(row[t.pidAt:])
		}
	}
	names := map[uint32]string{0: "System Idle", 4: "System"}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err == nil {
		defer windows.CloseHandle(snap)
		var pe windows.ProcessEntry32
		pe.Size = uint32(unsafe.Sizeof(pe))
		for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
			names[pe.ProcessID] = windows.UTF16ToString(pe.ExeFile[:])
		}
	}
	if len(owners) == 0 && firstErr != nil {
		return nil, nil, firstErr
	}
	return owners, names, nil
}
