// Package procmap maps local TCP/UDP ports to the owning process so
// connections can be attributed to programs.
package procmap

import (
	"context"
	"sync"
	"time"
)

// Owner is the process owning a socket.
type Owner struct {
	PID  uint32
	Name string
}

type key struct {
	proto uint8
	port  uint16
}

// Mapper keeps a periodically refreshed port→process table.
type Mapper struct {
	mu      sync.RWMutex
	owners  map[key]uint32
	names   map[uint32]string
	updated time.Time
	err     error
}

// New creates an empty mapper.
func New() *Mapper { return &Mapper{owners: map[key]uint32{}, names: map[uint32]string{}} }

// Lookup returns the process owning a local port (proto 6 = TCP, 17 = UDP).
func (m *Mapper) Lookup(proto uint8, port uint16) (Owner, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	pid, ok := m.owners[key{proto, port}]
	if !ok {
		return Owner{}, false
	}
	return Owner{PID: pid, Name: m.names[pid]}, true
}

// Refresh reloads the socket and process tables.
func (m *Mapper) Refresh() error {
	owners, names, err := snapshot()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
	if err != nil {
		return err
	}
	// Keep stale entries briefly so short-lived connections still resolve.
	for k, pid := range m.owners {
		if _, ok := owners[k]; !ok && time.Since(m.updated) < 10*time.Second {
			owners[k] = pid
			if names[pid] == "" {
				names[pid] = m.names[pid]
			}
		}
	}
	m.owners, m.names, m.updated = owners, names, time.Now()
	return nil
}

// Run refreshes every interval until ctx is cancelled.
func (m *Mapper) Run(ctx context.Context, every time.Duration) {
	m.Refresh()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Refresh()
		}
	}
}
