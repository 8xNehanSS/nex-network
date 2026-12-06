//go:build !windows

package main

import "errors"

func relaunchElevated() error {
	return errors.New("restart NexNetwork with sudo to capture live traffic")
}
