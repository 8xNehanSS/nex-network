package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"nexnetwork/internal/capture"
	"nexnetwork/internal/engine"
)

func newTestApp(t *testing.T) *App {
	t.Helper()
	a := &App{eng: engine.New(engine.Config{BufferPackets: 50_000}), cfgDir: t.TempDir(), exportDir: t.TempDir()}
	t.Cleanup(a.eng.Stop)
	return a
}

// call invokes a bound method exactly as the frontend does: JSON-array
// arguments in, JSON result out.
func call(t *testing.T, a *App, out any, name string, args ...any) error {
	t.Helper()
	if args == nil {
		args = []any{}
	}
	in, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, err := callMethod(a, name, bytes.NewReader(in))
	if err != nil {
		return err
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("%s result does not encode as JSON: %v", name, err)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("%s result %s: %v", name, b, err)
		}
	}
	return nil
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestBoundAPIEndToEnd(t *testing.T) {
	a := newTestApp(t)

	var env Environment
	must(t, call(t, a, &env, "GetEnvironment"))
	if env.Version != Version || env.Dialogs {
		t.Errorf("environment %+v", env)
	}
	var devs []capture.Device
	must(t, call(t, a, &devs, "ListDevices"))
	if len(devs) == 0 || devs[len(devs)-1].ID != capture.SimDeviceID {
		t.Fatalf("devices %+v", devs)
	}

	must(t, call(t, a, nil, "StartCapture", "sim", CaptureOptions{SimAttacks: true}))
	var d engine.Dashboard
	waitFor(t, "simulated traffic", 20*time.Second, func() bool {
		must(t, call(t, a, &d, "Dashboard", 60))
		return d.Running && d.Packets > 400 && d.ActiveFlows > 0
	})
	if d.SourceKind != "sim" || len(d.Timeline) != 60 {
		t.Errorf("dashboard source %q timeline %d", d.SourceKind, len(d.Timeline))
	}

	var pg engine.PacketPage
	must(t, call(t, a, &pg, "Packets", 0, "", 200))
	if len(pg.Rows) == 0 || pg.Error != "" {
		t.Fatalf("packets page %+v", pg)
	}
	seq := uint64(pg.Rows[0][0].(float64))
	var det engine.PacketDetail
	must(t, call(t, a, &det, "PacketDetail", seq))
	if len(det.Layers) < 2 || det.Hex == "" {
		t.Errorf("detail %+v", det)
	}
	if err := call(t, a, nil, "PacketDetail", 0); err == nil {
		t.Error("PacketDetail(0) succeeded")
	}
	must(t, call(t, a, &pg, "Packets", 0, "tcp and", 10))
	if pg.Error == "" {
		t.Error("bad filter accepted")
	}
	var msg string
	must(t, call(t, a, &msg, "ValidateFilter", "udp port 53 or tls.sni contains example"))
	if msg != "" {
		t.Errorf("valid filter rejected: %s", msg)
	}

	var cp engine.ConnPage
	must(t, call(t, a, &cp, "Connections", "", true, 50))
	if len(cp.Rows) == 0 {
		t.Error("no connections")
	}
	must(t, call(t, a, nil, "Alerts"))
	must(t, call(t, a, nil, "SetSimAttacks", false))

	// Exports land in the export folder when no dialog is available.
	var ex ExportResult
	must(t, call(t, a, &ex, "ExportPcap"))
	if ex.Count == 0 || filepath.Dir(ex.Path) != a.exportDir {
		t.Fatalf("pcap export %+v", ex)
	}
	for _, m := range []string{"ExportAlerts", "ExportConnections"} {
		var r ExportResult
		must(t, call(t, a, &r, m))
		if st, err := os.Stat(r.Path); err != nil || st.Size() == 0 {
			t.Errorf("%s wrote %+v: %v", m, r, err)
		}
	}

	must(t, call(t, a, nil, "StopCapture"))
	must(t, call(t, a, &d, "Dashboard", 60))
	if d.Running {
		t.Error("still running after StopCapture")
	}

	// The exported capture replays through the file source.
	if err := call(t, a, nil, "OpenCaptureFile", "", false); err == nil {
		t.Error("OpenCaptureFile without a path or dialog succeeded")
	}
	var opened string
	must(t, call(t, a, &opened, "OpenCaptureFile", ex.Path, false))
	waitFor(t, "replay to finish", 20*time.Second, func() bool {
		must(t, call(t, a, &d, "Dashboard", 60))
		return d.Finished
	})
	if opened != ex.Path || d.Live || d.Packets != uint64(ex.Count) {
		t.Errorf("replayed %d of %d packets from %q (live=%v)", d.Packets, ex.Count, opened, d.Live)
	}

	must(t, call(t, a, nil, "ClearData"))
	must(t, call(t, a, &d, "Dashboard", 60))
	if d.Packets != 0 {
		t.Errorf("%d packets after ClearData", d.Packets)
	}

	if err := call(t, a, nil, "NoSuchMethod"); err == nil {
		t.Error("unknown method accepted")
	}
	if err := call(t, a, nil, "Packets", 0); err == nil {
		t.Error("wrong argument count accepted")
	}
}

func TestRulesPersist(t *testing.T) {
	a := newTestApp(t)
	var st RulesState
	must(t, call(t, a, &st, "GetRules"))
	if len(st.Rules) != 19 || len(st.Thresholds) == 0 || st.Config.Values["portscan.ports"] != 15 {
		t.Fatalf("rules state: %d rules, %d thresholds, %v", len(st.Rules), len(st.Thresholds), st.Config.Values)
	}

	cfg := st.Config
	cfg.Values["portscan.ports"] = 30
	cfg.Disabled["dga"] = true
	var res SaveResult
	must(t, call(t, a, &res, "SaveRules", cfg, "# lab\n203.0.113.0/24\nexample.test\nnot a host!\n"))
	if res.Entries != 2 || len(res.Invalid) != 1 || res.Invalid[0] != "not a host!" {
		t.Errorf("save result %+v", res)
	}

	bad := st.Config
	bad.Values["portscan.ports"] = 0
	if err := call(t, a, nil, "SaveRules", bad, ""); err == nil || !strings.Contains(err.Error(), "between") {
		t.Errorf("out-of-range threshold accepted: %v", err)
	}

	// A fresh app reading the same folder picks the settings up.
	b := &App{eng: engine.New(engine.Config{BufferPackets: 1000}), cfgDir: a.cfgDir}
	b.loadSettings()
	must(t, call(t, b, &st, "GetRules"))
	if st.Config.Values["portscan.ports"] != 30 || !st.Config.Disabled["dga"] || st.Entries != 2 {
		t.Errorf("reloaded %v disabled %v entries %d", st.Config.Values["portscan.ports"], st.Config.Disabled, st.Entries)
	}
}

func TestInterfaceFallback(t *testing.T) {
	built := fstest.MapFS{
		"frontend/dist/.gitkeep":   {},
		"frontend/dist/index.html": {Data: []byte("<html>built</html>")},
	}
	dist, err := interfaceFS(built)
	must(t, err)
	if b, _ := fs.ReadFile(dist, "index.html"); string(b) != "<html>built</html>" {
		t.Errorf("built interface: got %q", b)
	}

	dist, err = interfaceFS(fstest.MapFS{"frontend/dist/.gitkeep": {}})
	must(t, err)
	b, err := fs.ReadFile(dist, "index.html")
	if err != nil || !strings.Contains(string(b), "has not been built") || !strings.Contains(string(b), "</head>") {
		t.Errorf("placeholder only: got %q, %v", b, err)
	}
}

func TestWebHandlerGuards(t *testing.T) {
	a := newTestApp(t)
	dist := fstest.MapFS{
		"index.html": {Data: []byte("<html><head><title>x</title></head><body></body></html>")},
		"style.css":  {Data: []byte("body{}")},
	}
	h, token, err := newWebHandler(a, dist)
	must(t, err)

	do := func(method, path, host, tok, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = host
		if tok != "" {
			r.Header.Set("X-Nex-Token", tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := do("GET", "/", "127.0.0.1:8787", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), token) {
		t.Errorf("index: %d, token injected=%v", w.Code, strings.Contains(w.Body.String(), token))
	}
	if w := do("GET", "/style.css", "localhost:8787", "", ""); w.Code != 200 {
		t.Errorf("static file: %d", w.Code)
	}
	if w := do("POST", "/api/Dashboard", "127.0.0.1:8787", "", "[60]"); w.Code != http.StatusForbidden {
		t.Errorf("missing token: %d", w.Code)
	}
	if w := do("POST", "/api/Dashboard", "127.0.0.1:8787", "wrong", "[60]"); w.Code != http.StatusForbidden {
		t.Errorf("wrong token: %d", w.Code)
	}
	if w := do("POST", "/api/Dashboard", "attacker.example:8787", token, "[60]"); w.Code != http.StatusForbidden {
		t.Errorf("foreign Host header: %d", w.Code)
	}
	if w := do("GET", "/api/Dashboard", "127.0.0.1:8787", token, ""); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET on API: %d", w.Code)
	}
	w := do("POST", "/api/Dashboard", "[::1]:8787", token, "[60]")
	var resp struct {
		Result engine.Dashboard `json:"result"`
		Error  string           `json:"error"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Error != "" || len(resp.Result.Timeline) != 60 {
		t.Errorf("authorised call: %d %s", w.Code, w.Body.String())
	}
	w = do("POST", "/api/PacketDetail", "127.0.0.1:8787", token, "[1]")
	if json.Unmarshal(w.Body.Bytes(), &resp) != nil || resp.Error == "" {
		t.Errorf("errors are not reported: %s", w.Body.String())
	}
}
