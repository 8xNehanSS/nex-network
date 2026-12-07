// NexNetwork is a desktop network traffic analyser: it captures packets,
// identifies protocols, tracks connections, detects suspicious behaviour
// and shows live statistics.
package main

import (
	"context"
	"embed"
	"flag"
	"io/fs"
	"log"
	"os"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"nexnetwork/internal/capture"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var appIcon []byte

func main() {
	web := flag.String("web", "", "serve the interface over HTTP at this address (for example 127.0.0.1:8787) instead of opening a window")
	after := flag.Int(flagAfter, 0, "wait for this process to exit before opening the window (used when restarting as Administrator)")
	start := flag.String(flagStart, "", `start capturing when the window opens: "live" picks the best network interface`)
	flag.Parse()

	dist, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatal(err)
	}
	app := NewApp()
	app.setAutoStart(*start)

	if *web != "" {
		if err := serveWeb(app, dist, *web); err != nil {
			log.Fatal(err)
		}
		return
	}

	// Restarted as Administrator: let the previous window close first so the
	// two never show at once.
	waitForExit(*after, 10*time.Second)

	app.dialogs = wailsDialogs{app}
	app.notifier = wailsNotifier{app}
	setDPIAware()
	err = wails.Run(&options.App{
		Title:            "NexNetwork",
		Width:            1440,
		Height:           900,
		MinWidth:         1024,
		MinHeight:        640,
		BackgroundColour: &options.RGBA{R: 14, G: 21, B: 31, A: 255},
		AssetServer:      &assetserver.Options{Assets: dist},
		OnStartup: func(ctx context.Context) {
			app.startup(ctx)
			app.quit = func() { wruntime.Quit(ctx) }
		},
		OnDomReady: func(context.Context) { setWindowIcon(appIcon) },
		OnShutdown: app.shutdown,
		Bind:       []interface{}{app},
		Windows: &windows.Options{
			WebviewUserDataPath: webviewDataPath(app.cfgDir, capture.IsElevated()),
			Theme:               windows.Dark,
			CustomTheme: &windows.ThemeSettings{
				DarkModeTitleBar:           windows.RGB(14, 21, 31),
				DarkModeTitleBarInactive:   windows.RGB(14, 21, 31),
				DarkModeTitleText:          windows.RGB(230, 237, 245),
				DarkModeTitleTextInactive:  windows.RGB(139, 155, 176),
				DarkModeBorder:             windows.RGB(36, 48, 66),
				DarkModeBorderInactive:     windows.RGB(36, 48, 66),
				LightModeTitleBar:          windows.RGB(14, 21, 31),
				LightModeTitleBarInactive:  windows.RGB(14, 21, 31),
				LightModeTitleText:         windows.RGB(230, 237, 245),
				LightModeTitleTextInactive: windows.RGB(139, 155, 176),
				LightModeBorder:            windows.RGB(36, 48, 66),
				LightModeBorderInactive:    windows.RGB(36, 48, 66),
			},
		},
	})
	if err != nil {
		log.Println(err)
		os.Exit(1)
	}
}

// wailsDialogs shows native file dialogs through the Wails runtime.
type wailsDialogs struct{ a *App }

func toWails(fs []FileFilter) []wruntime.FileFilter {
	out := make([]wruntime.FileFilter, len(fs))
	for i, f := range fs {
		out[i] = wruntime.FileFilter{DisplayName: f.Name, Pattern: f.Pattern}
	}
	return out
}

func (d wailsDialogs) Open(title string, filters []FileFilter) (string, error) {
	return wruntime.OpenFileDialog(d.a.ctx, wruntime.OpenDialogOptions{Title: title, Filters: toWails(filters)})
}

func (d wailsDialogs) Save(title, name string, filters []FileFilter) (string, error) {
	opts := wruntime.SaveDialogOptions{Title: title, DefaultFilename: name, Filters: toWails(filters)}
	if d.a.exportDir != "" && os.MkdirAll(d.a.exportDir, 0o755) == nil {
		opts.DefaultDirectory = d.a.exportDir
	}
	return wruntime.SaveFileDialog(d.a.ctx, opts)
}

// wailsNotifier shows Windows toast notifications. Clicking one brings the
// window forward and opens the alert.
type wailsNotifier struct{ a *App }

func (n wailsNotifier) Init() error {
	if err := wruntime.InitializeNotifications(n.a.ctx); err != nil {
		return err
	}
	wruntime.OnNotificationResponse(n.a.ctx, func(r wruntime.NotificationResult) {
		if r.Error != nil {
			return
		}
		wruntime.WindowUnminimise(n.a.ctx)
		wruntime.WindowShow(n.a.ctx)
		wruntime.EventsEmit(n.a.ctx, "open-alert", r.Response.UserInfo["alert"])
	})
	return nil
}

func (n wailsNotifier) Send(id, title, body string, alertID uint64) error {
	return wruntime.SendNotification(n.a.ctx, wruntime.NotificationOptions{
		ID: id, Title: title, Body: body, Data: map[string]interface{}{"alert": alertID},
	})
}
