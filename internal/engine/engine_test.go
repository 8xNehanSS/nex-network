package engine

import (
	"bytes"
	"context"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"nexnetwork/internal/capture"
	"nexnetwork/internal/decode"
)

var epoch = time.Unix(1_800_000_000, 0)

func runSim(t *testing.T, d time.Duration, attacks bool, setup func(*Engine)) *Engine {
	t.Helper()
	e := New(Config{BufferPackets: 400_000})
	e.Prepare(false, decode.LinkEthernet, nil, "sim-test")
	if setup != nil {
		setup(e)
	}
	capture.NewSim(7, attacks).RunVirtual(epoch, d, e.Ingest)
	e.Flush()
	return e
}

func rulesFired(e *Engine) map[string]int {
	m := map[string]int{}
	for _, a := range e.Alerts() {
		m[a.Rule]++
	}
	return m
}

// One full attack cycle must trigger every network-observable rule.
func TestAttackScenariosTriggerRules(t *testing.T) {
	e := runSim(t, 290*time.Second, true, func(e *Engine) {
		if bad := e.SetBlocklist("# test\nsync-cdn.example\n203.0.113.0/24\n"); len(bad) != 0 {
			t.Fatalf("blocklist rejected %v", bad)
		}
	})
	got := rulesFired(e)
	want := []string{
		"port-scan", "host-sweep", "stealth-scan", "syn-flood", "icmp-flood", "icmp-large", "brute-force",
		"cleartext-creds", "insecure-proto", "suspicious-port", "dns-tunnel", "dga", "beaconing",
		"exfiltration", "arp-spoof", "blocklist", "proto-mismatch", "weak-tls", "inbound-exposed",
	}
	for _, r := range want {
		if got[r] == 0 {
			t.Errorf("rule %s did not fire", r)
		}
	}
	// Floods from spoofed sources must aggregate, not bury the analyst.
	for r, n := range got {
		if n > 25 {
			t.Errorf("rule %s raised %d separate alerts in one attack cycle", r, n)
		}
	}
	if t.Failed() {
		var names []string
		for k, v := range got {
			names = append(names, k+"="+itoa(v))
		}
		sort.Strings(names)
		t.Logf("fired: %s", strings.Join(names, " "))
	}
	// Spot-check alert content.
	for _, a := range e.Alerts() {
		switch a.Rule {
		case "cleartext-creds":
			for _, ev := range a.Evidence {
				if strings.Contains(ev, "Summer2026") || strings.Contains(a.Description, "Summer2026") {
					t.Errorf("password leaked into alert: %+v", a)
				}
			}
		case "beaconing":
			if !strings.Contains(a.Dst, "203.0.113.66:8443") {
				t.Errorf("beacon alert has wrong destination %q", a.Dst)
			}
		case "arp-spoof":
			if a.Src == "74:da:88:1c:02:01" {
				t.Errorf("legitimate gateway MAC flagged as spoofer: %s", a.Title)
			}
		}
	}
}

// Normal background traffic alone must not raise medium or higher alerts.
func TestNoFalsePositivesOnNormalTraffic(t *testing.T) {
	e := runSim(t, 6*time.Minute, false, nil)
	for _, a := range e.Alerts() {
		if a.Severity >= 2 {
			t.Errorf("false positive: [%s] %s: %s", a.SevName, a.Rule, a.Title)
		}
	}
	if e.Dashboard(120).Packets < 50_000 {
		t.Errorf("expected substantial background traffic")
	}
}

func TestDashboardAndViews(t *testing.T) {
	e := runSim(t, 90*time.Second, true, nil)
	d := e.Dashboard(60)
	if d.Packets == 0 || d.Bytes == 0 || len(d.Timeline) != 60 || len(d.Protocols) == 0 || len(d.TopHosts) == 0 {
		t.Fatalf("dashboard incomplete: packets=%d timeline=%d protos=%d hosts=%d", d.Packets, len(d.Timeline), len(d.Protocols), len(d.TopHosts))
	}
	if d.BytesIn == 0 || d.BytesOut == 0 || d.BytesLocal == 0 {
		t.Errorf("direction split missing: in=%d out=%d local=%d", d.BytesIn, d.BytesOut, d.BytesLocal)
	}
	if len(d.TopDomains) == 0 || d.TopDomains[0].Name == "" {
		t.Errorf("no domains attributed")
	}
	var pkts float64
	for _, p := range d.Timeline {
		pkts += p.Pkts
	}
	if pkts == 0 {
		t.Errorf("timeline is empty")
	}

	// Packet list: newest page, incremental page, filters.
	pg := e.Packets(0, "", 100)
	if len(pg.Rows) != 100 || pg.Error != "" || !pg.Gap {
		t.Fatalf("first page: rows=%d err=%q gap=%v", len(pg.Rows), pg.Error, pg.Gap)
	}
	if last := pg.Rows[99][0].(uint64); last != pg.Next {
		t.Errorf("newest row seq %d != next %d", last, pg.Next)
	}
	tlsPage := e.Packets(0, "tls.sni == github", 50)
	if len(tlsPage.Rows) == 0 {
		t.Errorf("SNI filter matched nothing")
	}
	for _, r := range tlsPage.Rows {
		if r[4] != "TLS" {
			t.Errorf("SNI filter returned %v", r[4])
		}
	}
	if bad := e.Packets(0, "port ((", 10); bad.Error == "" {
		t.Errorf("expected filter error")
	}
	// Relative TCP sequence numbers in info.
	syn := e.Packets(0, "syn and not ack and dport 443", 1)
	if len(syn.Rows) != 1 || !strings.Contains(syn.Rows[0][6].(string), "Seq=0") {
		t.Errorf("SYN should show relative Seq=0: %v", syn.Rows)
	}

	det, err := e.PacketDetail(tlsPage.Rows[0][0].(uint64))
	if err != nil || len(det.Layers) < 4 || det.Hex == "" {
		t.Fatalf("detail: %v %+v", err, det)
	}
	found := false
	for _, l := range det.Layers {
		for _, f := range l.Fields {
			if f.Name == "Server Name (SNI)" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("TLS layer lacks SNI field")
	}

	cp := e.Connections("", true, 100)
	if len(cp.Rows) == 0 || cp.Total == 0 {
		t.Fatalf("no connections")
	}
	gh := e.Connections("github.com", true, 100)
	for _, r := range gh.Rows {
		if r.Host != "github.com" && !strings.Contains(r.Host, "github") {
			t.Errorf("connection search returned host %q", r.Host)
		}
	}

	var csvBuf, jsonBuf bytes.Buffer
	if err := e.ExportConnections(&csvBuf); err != nil || !strings.HasPrefix(csvBuf.String(), "id,transport") {
		t.Errorf("csv export: %v", err)
	}
	if err := e.ExportAlerts(&jsonBuf); err != nil || !strings.Contains(jsonBuf.String(), "\"rule\"") {
		t.Errorf("alert export: %v", err)
	}
	path := filepath.Join(t.TempDir(), "out.pcap")
	n, err := e.SavePcap(path)
	if err != nil || uint64(n) != d.Packets {
		t.Fatalf("save pcap: n=%d err=%v (packets=%d)", n, err, d.Packets)
	}

	// Replaying the export through a fresh engine reproduces the totals.
	src, err := capture.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e2 := New(Config{BufferPackets: 400_000})
	e2.Start(src, "file")
	deadline := time.Now().Add(20 * time.Second)
	for {
		d2 := e2.Dashboard(60)
		if d2.Finished || time.Now().After(deadline) {
			if d2.Packets != d.Packets || d2.Bytes != d.Bytes {
				t.Errorf("replay totals differ: %d/%d vs %d/%d", d2.Packets, d2.Bytes, d.Packets, d.Bytes)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestLiveSimulatorStartStop(t *testing.T) {
	e := New(Config{})
	src, err := capture.Open(capture.SimDeviceID, capture.Options{SimAttacks: true})
	if err != nil {
		t.Fatal(err)
	}
	e.Start(src, "sim")
	time.Sleep(1500 * time.Millisecond)
	d := e.Dashboard(10)
	if !d.Running || d.Packets == 0 {
		t.Fatalf("simulator produced nothing: %+v", d.Packets)
	}
	e.Stop()
	if e.Dashboard(10).Running {
		t.Errorf("still running after Stop")
	}
	e.Clear()
	if e.Dashboard(10).Packets != 0 {
		t.Errorf("Clear left packets")
	}
	_ = context.Background()
}
