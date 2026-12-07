package main

import (
	"path/filepath"
	"strconv"
	"strings"
)

// Command-line flags used when NexNetwork restarts itself as Administrator.
const (
	flagAfter = "after" // wait for this process ID to exit before opening the window
	flagStart = "start" // "live": start capturing as soon as the window is ready
)

// relaunchArgs builds the arguments for the elevated instance: the current
// arguments without any earlier relaunch flags, followed by the ID of this
// process (so the new window opens once this one has closed) and the
// capture to resume.
func relaunchArgs(args []string, pid int, start string) []string {
	out := make([]string, 0, len(args)+2)
	for i := 0; i < len(args); i++ {
		name, hasValue := flagName(args[i])
		if name == flagAfter || name == flagStart {
			if !hasValue && i+1 < len(args) {
				i++ // skip the separate value
			}
			continue
		}
		out = append(out, args[i])
	}
	out = append(out, "--"+flagAfter+"="+strconv.Itoa(pid))
	if start != "" {
		out = append(out, "--"+flagStart+"="+start)
	}
	return out
}

// flagName returns the name of a -flag or --flag argument and whether it
// carries its value after "=".
func flagName(arg string) (string, bool) {
	if !strings.HasPrefix(arg, "-") {
		return "", false
	}
	name := strings.TrimLeft(arg, "-")
	name, _, hasValue := strings.Cut(name, "=")
	return name, hasValue
}

// webviewDataPath picks the WebView2 user data folder. An elevated instance
// gets a folder of its own: WebView2 cannot share one between elevated and
// standard processes, and the instance being replaced may still hold the
// default folder while the elevated one starts, which leaves its window blank.
// "" keeps the WebView2 default (%APPDATA%\NexNetwork.exe).
func webviewDataPath(cfgDir string, elevated bool) string {
	if !elevated || cfgDir == "" {
		return ""
	}
	return filepath.Join(cfgDir, "WebView2-admin")
}
