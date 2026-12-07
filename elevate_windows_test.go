//go:build windows

package main

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestHelperSleep is not a real test: TestWaitForExit runs the test binary
// again with NEX_HELPER_SLEEP set, to get a short-lived child process.
func TestHelperSleep(t *testing.T) {
	if os.Getenv("NEX_HELPER_SLEEP") == "" {
		t.Skip("helper process only")
	}
	time.Sleep(400 * time.Millisecond)
}

func TestWaitForExit(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperSleep$")
	cmd.Env = append(os.Environ(), "NEX_HELPER_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })

	// Too short a wait reports the process as still running.
	if waitForExit(cmd.Process.Pid, 10*time.Millisecond) {
		t.Fatal("reported exit while the child was still sleeping")
	}
	start := time.Now()
	if !waitForExit(cmd.Process.Pid, 10*time.Second) {
		t.Fatal("child did not exit within 10s")
	}
	if waited := time.Since(start); waited > 5*time.Second {
		t.Fatalf("waited %v for a 400ms child", waited)
	}

	// Nothing to wait for: no ID, a process that is gone, or ourselves.
	for _, pid := range []int{0, -1, os.Getpid()} {
		if !waitForExit(pid, time.Second) {
			t.Errorf("waitForExit(%d) should return at once", pid)
		}
	}
}
