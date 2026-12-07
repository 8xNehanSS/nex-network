//go:build !windows

package main

import (
	"errors"
	"time"
)

func relaunchElevated([]string) error {
	return errors.New("restart NexNetwork with sudo to capture live traffic")
}

func waitForExit(int, time.Duration) bool { return true }
