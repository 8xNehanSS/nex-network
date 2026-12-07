package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"nexnetwork/internal/detect"
)

// Notifier shows operating-system notifications.
type Notifier interface {
	// Init registers the app with the notification system. It is called
	// once, only after the user turns notifications on.
	Init() error
	Send(id, title, body string, alertID uint64) error
}

// Notification pacing: wait briefly so a burst becomes one message, and
// never show more than one message per notifyGap.
var (
	notifyCollect = 2 * time.Second
	notifyGap     = 10 * time.Second
)

// NotificationState is shown in the rules view.
type NotificationState struct {
	Enabled   bool `json:"enabled"`
	Available bool `json:"available"`
}

func (a *App) notifyEnabled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.notifyOn && a.notifyReady
}

// GetNotifications reports whether alert notifications are on.
func (a *App) GetNotifications() NotificationState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return NotificationState{Enabled: a.notifyOn, Available: a.notifier != nil}
}

// SetNotifications turns desktop notifications for high and critical
// alerts on or off and remembers the choice.
func (a *App) SetNotifications(on bool) (NotificationState, error) {
	if on {
		if a.notifier == nil {
			return a.GetNotifications(), errors.New("notifications are available in the desktop app")
		}
		if err := a.initNotifier(); err != nil {
			return a.GetNotifications(), fmt.Errorf("Windows did not accept the notification registration: %w", err)
		}
	}
	a.mu.Lock()
	a.notifyOn = on
	a.mu.Unlock()
	return a.GetNotifications(), a.saveSettings()
}

func (a *App) initNotifier() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.notifyReady {
		return nil
	}
	if err := a.notifier.Init(); err != nil {
		return err
	}
	a.notifyReady = true
	return nil
}

// queueAlert is the engine hook. It runs under the engine lock, so it only
// hands the alert over and never blocks.
func (a *App) queueAlert(al detect.Alert) {
	select {
	case a.alertCh <- al:
	default:
	}
}

// notifyLoop batches serious alerts into paced notifications.
func (a *App) notifyLoop(ctx context.Context) {
	var pending []detect.Alert
	var timer <-chan time.Time
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case al := <-a.alertCh:
			if al.Severity < detect.High || !a.notifyEnabled() {
				continue
			}
			pending = append(pending, al)
			if timer == nil {
				wait := notifyCollect
				if d := time.Until(last.Add(notifyGap)); d > wait {
					wait = d
				}
				timer = time.After(wait)
			}
		case <-timer:
			timer = nil
			if len(pending) > 0 && a.notifyEnabled() {
				id, title, body, alertID := composeNotification(pending)
				if err := a.notifier.Send(id, title, body, alertID); err != nil {
					log.Printf("notification: %v", err)
				}
				last = time.Now()
			}
			pending = nil
		}
	}
}

func sevLabel(s detect.Severity) string {
	n := s.String()
	return strings.ToUpper(n[:1]) + n[1:]
}

// composeNotification turns one or more alerts into a single message. The
// alert ID it returns is the one a click opens: the most severe, newest.
func composeNotification(alerts []detect.Alert) (id, title, body string, alertID uint64) {
	top := alerts[0]
	for _, a := range alerts[1:] {
		if a.Severity >= top.Severity {
			top = a
		}
	}
	id = fmt.Sprintf("nex-alert-%d", top.ID)
	if len(alerts) == 1 {
		return id, top.Title, fmt.Sprintf("%s severity, %s. Open NexNetwork to see the evidence.", sevLabel(top.Severity), strings.ToLower(top.Category)), top.ID
	}
	title = fmt.Sprintf("%d new alerts, highest %s", len(alerts), strings.ToLower(sevLabel(top.Severity)))
	var lines []string
	for i, a := range alerts {
		if i == 3 {
			lines = append(lines, fmt.Sprintf("and %d more", len(alerts)-3))
			break
		}
		lines = append(lines, a.Title)
	}
	return id, title, strings.Join(lines, "\n"), top.ID
}
