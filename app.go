package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"nexnetwork/internal/capture"
	"nexnetwork/internal/detect"
	"nexnetwork/internal/engine"
	"nexnetwork/internal/filter"
)

// Version is the application version shown in the UI. build.ps1 sets it
// from the git tag (go build -ldflags "-X main.Version=1.2.0"); a plain
// go build leaves "dev".
var Version = "dev"

// App is bound to the frontend. Every exported method is callable from
// JavaScript as window.go.main.App.<Method>.
type App struct {
	ctx context.Context
	eng *engine.Engine

	// dialogs and notifier are nil in web mode, where native file dialogs
	// and operating-system notifications are unavailable.
	dialogs  Dialogs
	notifier Notifier
	quit     func()
	alertCh  chan detect.Alert

	mu          sync.Mutex
	cfgDir      string
	exportDir   string
	notifyOn    bool // the user's choice, persisted
	notifyReady bool // registered with the notification system
	autoStart   string
}

// Dialogs abstracts native file dialogs so the app also runs headless.
type Dialogs interface {
	Open(title string, filters []FileFilter) (string, error)
	Save(title, defaultName string, filters []FileFilter) (string, error)
}

// FileFilter is a file-type entry for dialogs.
type FileFilter struct {
	Name    string
	Pattern string
}

// NewApp creates the application state.
func NewApp() *App {
	a := &App{eng: engine.New(engine.Config{}), alertCh: make(chan detect.Alert, 64)}
	a.eng.SetAlertHook(a.queueAlert)
	if dir, err := os.UserConfigDir(); err == nil {
		a.cfgDir = filepath.Join(dir, "NexNetwork")
	}
	if home, err := os.UserHomeDir(); err == nil {
		a.exportDir = filepath.Join(home, "Documents", "NexNetwork")
	}
	a.loadSettings()
	return a
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	go a.notifyLoop(ctx)
	a.mu.Lock()
	want := a.notifyOn && a.notifier != nil
	a.mu.Unlock()
	if want {
		go func() {
			if err := a.initNotifier(); err != nil {
				log.Printf("notifications: %v", err)
			}
		}()
	}
}

func (a *App) shutdown(context.Context) { a.eng.Stop() }

// ---- Environment and sources ----

// Environment describes what this machine can capture.
type Environment struct {
	Version   string   `json:"version"`
	OS        string   `json:"os"`
	Elevated  bool     `json:"elevated"`
	Npcap     bool     `json:"npcap"`
	HostAddrs []string `json:"hostAddrs"`
	Dialogs   bool     `json:"dialogs"`
	ConfigDir string   `json:"configDir"`
	ExportDir string   `json:"exportDir"`
}

// GetEnvironment reports privileges and capture capabilities.
func (a *App) GetEnvironment() Environment {
	env := Environment{
		Version: Version, OS: runtime.GOOS, Elevated: capture.IsElevated(), Npcap: capture.NpcapAvailable(),
		Dialogs: a.dialogs != nil, ConfigDir: a.cfgDir, ExportDir: a.exportDir, HostAddrs: []string{},
	}
	for _, ad := range capture.HostAddrs() {
		env.HostAddrs = append(env.HostAddrs, ad.String())
	}
	return env
}

// setAutoStart records what to start once the interface is ready ("live"),
// as asked for on the command line.
func (a *App) setAutoStart(what string) {
	a.mu.Lock()
	a.autoStart = what
	a.mu.Unlock()
}

// TakeAutoStart returns the start request once, so reloading the page does
// not start another capture.
func (a *App) TakeAutoStart() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.autoStart
	a.autoStart = ""
	return s
}

// ListDevices returns the selectable capture sources.
func (a *App) ListDevices() []capture.Device { return capture.ListDevices() }

// CaptureOptions are chosen in the source picker.
type CaptureOptions struct {
	Promiscuous bool   `json:"promiscuous"`
	BPF         string `json:"bpf"`
	SimAttacks  bool   `json:"simAttacks"`
}

// StartCapture starts capturing from a device returned by ListDevices.
func (a *App) StartCapture(id string, opts CaptureOptions) error {
	src, err := capture.Open(id, capture.Options{Promiscuous: opts.Promiscuous, BPF: strings.TrimSpace(opts.BPF), SimAttacks: opts.SimAttacks})
	if err != nil {
		return err
	}
	kind, _, _ := strings.Cut(id, ":")
	a.eng.Start(src, kind)
	return nil
}

// OpenCaptureFile replays a pcap or pcapng file. With an empty path a file
// dialog is shown; the chosen path is returned ("" when cancelled).
func (a *App) OpenCaptureFile(path string, realtime bool) (string, error) {
	if path == "" {
		if a.dialogs == nil {
			return "", errors.New("enter the full path of a .pcap or .pcapng file")
		}
		p, err := a.dialogs.Open("Open capture file", []FileFilter{
			{"Capture files (*.pcap, *.pcapng, *.cap)", "*.pcap;*.pcapng;*.cap"},
			{"All files (*.*)", "*.*"},
		})
		if err != nil || p == "" {
			return "", err
		}
		path = p
	}
	src, err := capture.OpenFile(path)
	if err != nil {
		return "", err
	}
	src.Realtime = realtime
	a.eng.Start(src, "file")
	return path, nil
}

// StopCapture stops the running capture and keeps its data.
func (a *App) StopCapture() { a.eng.Stop() }

// ClearData stops any capture and discards all captured data.
func (a *App) ClearData() { a.eng.Clear() }

// SetSimAttacks toggles attack injection in the simulator.
func (a *App) SetSimAttacks(on bool) { a.eng.SetSimAttacks(on) }

// ---- Views ----

// Dashboard returns the live overview; window is the trace length in seconds.
func (a *App) Dashboard(window int) engine.Dashboard { return a.eng.Dashboard(window) }

// Packets returns packet-list rows after a sequence number.
func (a *App) Packets(after uint64, filter string, limit int) engine.PacketPage {
	return a.eng.Packets(after, filter, limit)
}

// PacketDetail dissects one packet.
func (a *App) PacketDetail(seq uint64) (*engine.PacketDetail, error) { return a.eng.PacketDetail(seq) }

// ValidateFilter returns "" for a valid display filter, else the error.
func (a *App) ValidateFilter(expr string) string {
	if _, err := filter.Compile(expr); err != nil {
		return err.Error()
	}
	return ""
}

// Connections lists tracked connections.
func (a *App) Connections(query string, includeClosed bool, limit int) engine.ConnPage {
	return a.eng.Connections(query, includeClosed, limit)
}

// Alerts lists alerts, newest first.
func (a *App) Alerts() []detect.Alert { return a.eng.Alerts() }

// AckAlert acknowledges one alert, or all when id is 0.
func (a *App) AckAlert(id uint64) { a.eng.AckAlert(id) }

// ClearAlerts removes every alert.
func (a *App) ClearAlerts() { a.eng.ClearAlerts() }

// ---- Rules ----

// RulesState is everything the rules editor shows.
type RulesState struct {
	Rules      []detect.RuleMeta     `json:"rules"`
	Thresholds []detect.ThresholdDef `json:"thresholds"`
	Config     detect.Config         `json:"config"`
	Defaults   detect.Config         `json:"defaults"`
	Blocklist  string                `json:"blocklist"`
	Entries    int                   `json:"entries"`
}

// GetRules returns rules, thresholds and the blocklist.
func (a *App) GetRules() RulesState {
	bl, _ := detect.ParseBlocklist(a.eng.Blocklist())
	return RulesState{
		Rules: a.eng.Rules(), Thresholds: detect.Thresholds, Config: a.eng.DetectConfig(),
		Defaults: detect.DefaultConfig(), Blocklist: a.eng.Blocklist(), Entries: bl.Len(),
	}
}

// SaveResult reports blocklist lines that could not be parsed.
type SaveResult struct {
	Invalid []string `json:"invalid"`
	Entries int      `json:"entries"`
}

// SaveRules applies and persists thresholds, enabled rules and the blocklist.
func (a *App) SaveRules(cfg detect.Config, blocklist string) (SaveResult, error) {
	for _, t := range detect.Thresholds {
		v, ok := cfg.Values[t.Key]
		if !ok {
			continue
		}
		if v < t.Min || v > t.Max {
			return SaveResult{}, fmt.Errorf("%s must be between %g and %g", strings.ToLower(t.Label), t.Min, t.Max)
		}
	}
	a.eng.SetDetectConfig(cfg)
	bad := a.eng.SetBlocklist(blocklist)
	bl, _ := detect.ParseBlocklist(blocklist)
	res := SaveResult{Invalid: bad, Entries: bl.Len()}
	if res.Invalid == nil {
		res.Invalid = []string{}
	}
	return res, a.saveSettings()
}

type settings struct {
	Detect    detect.Config `json:"detect"`
	Blocklist string        `json:"blocklist"`
	Notify    bool          `json:"notify"`
}

func (a *App) settingsPath() string {
	if a.cfgDir == "" {
		return ""
	}
	return filepath.Join(a.cfgDir, "settings.json")
}

func (a *App) loadSettings() {
	p := a.settingsPath()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var s settings
	if json.Unmarshal(b, &s) != nil {
		return
	}
	a.eng.SetDetectConfig(s.Detect)
	a.eng.SetBlocklist(s.Blocklist)
	a.mu.Lock()
	a.notifyOn = s.Notify
	a.mu.Unlock()
}

func (a *App) saveSettings() error {
	p := a.settingsPath()
	if p == "" {
		return errors.New("no configuration folder is available to save settings")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(a.cfgDir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(settings{Detect: a.eng.DetectConfig(), Blocklist: a.eng.Blocklist(), Notify: a.notifyOn}, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ---- Export ----

// ExportResult says where an export was written. Path is "" when cancelled.
type ExportResult struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
}

func (a *App) savePath(title, name string, f FileFilter) (string, error) {
	if a.dialogs != nil {
		return a.dialogs.Save(title, name, []FileFilter{f})
	}
	if a.exportDir == "" {
		return "", errors.New("no folder is available for exports")
	}
	if err := os.MkdirAll(a.exportDir, 0o755); err != nil {
		return "", err
	}
	return filepath.Join(a.exportDir, name), nil
}

func stamp() string { return time.Now().Format("2006-01-02_150405") }

// ExportPcap saves the packet buffer as a pcap file.
func (a *App) ExportPcap() (ExportResult, error) {
	p, err := a.savePath("Save packets", "capture_"+stamp()+".pcap", FileFilter{"pcap capture (*.pcap)", "*.pcap"})
	if err != nil || p == "" {
		return ExportResult{}, err
	}
	n, err := a.eng.SavePcap(p)
	return ExportResult{Path: p, Count: n}, err
}

// ExportAlerts saves alerts as JSON.
func (a *App) ExportAlerts() (ExportResult, error) {
	p, err := a.savePath("Save alerts", "alerts_"+stamp()+".json", FileFilter{"JSON (*.json)", "*.json"})
	if err != nil || p == "" {
		return ExportResult{}, err
	}
	return ExportResult{Path: p, Count: len(a.eng.Alerts())}, writeFile(p, a.eng.ExportAlerts)
}

// ExportConnections saves connections as CSV.
func (a *App) ExportConnections() (ExportResult, error) {
	p, err := a.savePath("Save connections", "connections_"+stamp()+".csv", FileFilter{"CSV (*.csv)", "*.csv"})
	if err != nil || p == "" {
		return ExportResult{}, err
	}
	n := a.eng.Connections("", true, 1<<30).Shown
	return ExportResult{Path: p, Count: n}, writeFile(p, a.eng.ExportConnections)
}

func writeFile(path string, fn func(w io.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ---- Privileges ----

// RestartElevated relaunches the app as Administrator and closes this
// instance. The new window opens once this one has gone and starts a live
// capture straight away, since that is what elevation is for.
func (a *App) RestartElevated() error {
	if err := relaunchElevated(relaunchArgs(os.Args[1:], os.Getpid(), "live")); err != nil {
		return err
	}
	if a.quit != nil {
		go func() {
			time.Sleep(150 * time.Millisecond)
			a.quit()
		}()
	}
	return nil
}
