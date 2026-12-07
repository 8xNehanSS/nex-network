package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"nexnetwork/internal/capture"
	"nexnetwork/internal/detect"
	"nexnetwork/internal/engine"
)

type sent struct {
	title, body string
	alertID     uint64
}

type fakeNotifier struct {
	mu    sync.Mutex
	inits int
	msgs  []sent
}

func (f *fakeNotifier) Init() error { f.mu.Lock(); f.inits++; f.mu.Unlock(); return nil }
func (f *fakeNotifier) Send(id, title, body string, alertID uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, sent{title, body, alertID})
	return nil
}
func (f *fakeNotifier) snapshot() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.msgs...)
}

func fastPacing(t *testing.T) {
	c, g := notifyCollect, notifyGap
	notifyCollect, notifyGap = 50*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { notifyCollect, notifyGap = c, g })
}

func notifyApp(t *testing.T, n Notifier) *App {
	a := &App{eng: engine.New(engine.Config{BufferPackets: 5000}), cfgDir: t.TempDir(), alertCh: make(chan detect.Alert, 64), notifier: n}
	a.eng.SetAlertHook(a.queueAlert)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(a.eng.Stop)
	a.startup(ctx)
	return a
}

func TestNotificationsAreOptInAndPaced(t *testing.T) {
	fastPacing(t)
	fn := &fakeNotifier{}
	a := notifyApp(t, fn)

	a.queueAlert(detect.Alert{ID: 1, Severity: detect.Critical, Title: "ignored while off"})
	time.Sleep(150 * time.Millisecond)
	if len(fn.snapshot()) != 0 || fn.inits != 0 {
		t.Fatal("notified or registered before the user opted in")
	}

	st, err := a.SetNotifications(true)
	if err != nil || !st.Enabled || !st.Available {
		t.Fatalf("enable: %+v %v", st, err)
	}
	a.queueAlert(detect.Alert{ID: 2, Severity: detect.Medium, Title: "medium is not notified"})
	a.queueAlert(detect.Alert{ID: 3, Severity: detect.High, Title: "Brute-force login on 10.0.0.5:22", Category: "Credential Access"})
	waitFor(t, "first notification", 2*time.Second, func() bool { return len(fn.snapshot()) == 1 })
	if m := fn.snapshot()[0]; m.alertID != 3 || m.title != "Brute-force login on 10.0.0.5:22" || !strings.Contains(m.body, "High severity, credential access") {
		t.Errorf("single alert message %+v", m)
	}

	// A burst inside the gap becomes one summary that opens the worst alert.
	for i, sev := range []detect.Severity{detect.High, detect.Critical, detect.High, detect.High} {
		a.queueAlert(detect.Alert{ID: uint64(10 + i), Severity: sev, Title: "burst"})
	}
	time.Sleep(150 * time.Millisecond)
	if n := len(fn.snapshot()); n != 1 {
		t.Fatalf("%d messages before the gap elapsed", n)
	}
	waitFor(t, "summary notification", 2*time.Second, func() bool { return len(fn.snapshot()) == 2 })
	m := fn.snapshot()[1]
	if m.alertID != 11 || m.title != "4 new alerts, highest critical" || !strings.Contains(m.body, "and 1 more") {
		t.Errorf("summary %+v", m)
	}

	if _, err := a.SetNotifications(false); err != nil {
		t.Fatal(err)
	}
	a.queueAlert(detect.Alert{ID: 20, Severity: detect.Critical, Title: "after off"})
	time.Sleep(500 * time.Millisecond)
	if len(fn.snapshot()) != 2 || fn.inits != 1 {
		t.Errorf("messages %d inits %d after turning off", len(fn.snapshot()), fn.inits)
	}
}

func TestNotificationsUnavailableInWebMode(t *testing.T) {
	a := notifyApp(t, nil)
	if st, err := a.SetNotifications(true); err == nil || st.Enabled || st.Available {
		t.Errorf("web mode accepted notifications: %+v %v", st, err)
	}
}

// Alerts raised by the detection engine reach the notifier.
func TestEngineAlertsReachNotifier(t *testing.T) {
	fastPacing(t)
	fn := &fakeNotifier{}
	a := notifyApp(t, fn)
	if _, err := a.SetNotifications(true); err != nil {
		t.Fatal(err)
	}
	a.eng.Prepare(false, 1, nil, "test")
	capture.NewSim(3, true).RunVirtual(time.Unix(1_800_000_000, 0), 60*time.Second, a.eng.Ingest)
	a.eng.Flush()
	waitFor(t, "a notification from simulated attacks", 3*time.Second, func() bool { return len(fn.snapshot()) > 0 })
}
