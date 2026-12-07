package main

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestRelaunchArgs(t *testing.T) {
	cases := []struct {
		in    []string
		start string
		want  []string
	}{
		{nil, "live", []string{"--after=42", "--start=live"}},
		{[]string{"-web", "x"}, "", []string{"-web", "x", "--after=42"}},
		// Earlier relaunch flags are replaced, in every spelling.
		{[]string{"--after=7", "--start=live"}, "live", []string{"--after=42", "--start=live"}},
		{[]string{"--after", "7", "-start", "live", "--other"}, "live", []string{"--other", "--after=42", "--start=live"}},
		{[]string{"--keep", "--after"}, "", []string{"--keep", "--after=42"}},
	}
	for _, c := range cases {
		if got := relaunchArgs(c.in, 42, c.start); !reflect.DeepEqual(got, c.want) {
			t.Errorf("relaunchArgs(%q, %q) = %q, want %q", c.in, c.start, got, c.want)
		}
	}
}

func TestWebviewDataPath(t *testing.T) {
	if p := webviewDataPath(`C:\cfg`, false); p != "" {
		t.Errorf("standard user should keep the default folder, got %q", p)
	}
	if p := webviewDataPath("", true); p != "" {
		t.Errorf("no config folder should keep the default, got %q", p)
	}
	if p, want := webviewDataPath(`C:\cfg`, true), filepath.Join(`C:\cfg`, "WebView2-admin"); p != want {
		t.Errorf("elevated folder = %q, want %q", p, want)
	}
}

func TestAutoStartIsTakenOnce(t *testing.T) {
	a := &App{}
	a.setAutoStart("live")
	if got := a.TakeAutoStart(); got != "live" {
		t.Fatalf("first take = %q, want live", got)
	}
	if got := a.TakeAutoStart(); got != "" {
		t.Fatalf("second take = %q, want nothing", got)
	}
}
