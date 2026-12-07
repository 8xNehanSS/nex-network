//go:build windows

package main

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	procSetDpiAwarenessCtx  = user32.NewProc("SetProcessDpiAwarenessContext")
	procCreateIconFromResEx = user32.NewProc("CreateIconFromResourceEx")
	procEnumWindows         = user32.NewProc("EnumWindows")
	procGetWindowThreadPID  = user32.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible     = user32.NewProc("IsWindowVisible")
	procGetSystemMetrics    = user32.NewProc("GetSystemMetrics")
	procSendMessage         = user32.NewProc("SendMessageW")
	dpiPerMonitorAwareV2    = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4
	enumWindowsCallbackOnce uintptr
	iconTargetWindows       []uintptr
)

const (
	wmSetIcon    = 0x0080
	iconSmall    = 0
	iconBig      = 1
	smCxIcon     = 11
	smCxSmIcon   = 49
	lrDefaultClr = 0
)

// setDPIAware opts into per-monitor DPI scaling so text stays sharp on
// scaled displays. It must run before any window is created.
func setDPIAware() {
	if procSetDpiAwarenessCtx.Find() == nil {
		procSetDpiAwarenessCtx.Call(dpiPerMonitorAwareV2)
	}
}

// setWindowIcon gives this process's visible top-level windows the app
// icon (title bar, taskbar and Alt+Tab).
func setWindowIcon(png []byte) {
	if len(png) == 0 || procCreateIconFromResEx.Find() != nil {
		return
	}
	mk := func(metric uintptr) uintptr {
		sz, _, _ := procGetSystemMetrics.Call(metric)
		h, _, _ := procCreateIconFromResEx.Call(uintptr(unsafe.Pointer(&png[0])), uintptr(len(png)), 1, 0x00030000, sz, sz, lrDefaultClr)
		return h
	}
	big, small := mk(smCxIcon), mk(smCxSmIcon)
	if big == 0 && small == 0 {
		return
	}
	if enumWindowsCallbackOnce == 0 {
		enumWindowsCallbackOnce = windows.NewCallback(func(hwnd, _ uintptr) uintptr {
			var pid uint32
			procGetWindowThreadPID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			if pid == uint32(os.Getpid()) {
				if vis, _, _ := procIsWindowVisible.Call(hwnd); vis != 0 {
					iconTargetWindows = append(iconTargetWindows, hwnd)
				}
			}
			return 1
		})
	}
	iconTargetWindows = iconTargetWindows[:0]
	procEnumWindows.Call(enumWindowsCallbackOnce, 0)
	for _, w := range iconTargetWindows {
		if big != 0 {
			procSendMessage.Call(w, wmSetIcon, iconBig, big)
		}
		if small != 0 {
			procSendMessage.Call(w, wmSetIcon, iconSmall, small)
		}
	}
}
