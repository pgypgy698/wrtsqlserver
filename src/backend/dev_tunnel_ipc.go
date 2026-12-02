package main

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"opernwrtdocker/backend/internal/devtunnel"
)

type tunnelManager struct {
	dir string
	ipc tunnelIPC
	// The gate orders revisions, heartbeats and edits independently of app.mu and is cancellable.
	gate     chan struct{}
	boot     string
	revision int64
	ready    bool
	cancel   context.CancelFunc
	done     chan struct{}
	stopOnce sync.Once
}

// newTunnelManager starts a browser-independent lease controller. It does not touch disk on startup.
func newTunnelManager(dataDir string, ipc tunnelIPC, interval time.Duration) *tunnelManager {
	ctx, cancel := context.WithCancel(context.Background())
	m := &tunnelManager{dir: filepath.Join(dataDir, "dev-tunnels"), ipc: ipc, gate: make(chan struct{}, 1), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(m.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if m.lock(ctx) == nil {
				if m.ready {
					_, _ = m.call(ctx, devtunnel.Request{Action: "heartbeat"})
				} else {
					_, _ = m.session(ctx)
				}
				m.unlock()
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return m
}

// close stops lease renewal; the runner independently revokes all access on lease expiry.
func (m *tunnelManager) close() { m.stopOnce.Do(func() { m.cancel(); <-m.done }) }
func (m *tunnelManager) lock(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case m.gate <- struct{}{}:
		return nil
	}
}
func (m *tunnelManager) unlock() { <-m.gate }

// call sends a single request. Ambiguous outcomes invalidate the session rather than replay a mutation.
func (m *tunnelManager) call(ctx context.Context, q devtunnel.Request) (devtunnel.Status, error) {
	var zero devtunnel.Status
	id, err := randomToken()
	if err != nil {
		return zero, errTunnelIPC
	}
	m.revision = max(m.revision+1, time.Now().UnixNano())
	q.Boot = m.boot
	q.Revision = m.revision
	q.RequestID = id
	timeout := 2 * time.Second
	if q.Action == "open" || q.Action == "probe" {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	s, err := m.ipc(ctx, q)
	if err != nil {
		var rejected tunnelRejection
		if !errors.As(err, &rejected) || rejected == 409 || rejected == 503 || q.Action == "heartbeat" {
			m.ready = false
		}
		return zero, err
	}
	if s.Boot != "" && s.Boot != m.boot {
		m.ready = false
		return zero, errTunnelIPC
	}
	return s, nil
}

// session resets a new epoch exactly once, then renews its lease. Recovery never enables or opens.
func (m *tunnelManager) session(ctx context.Context) (devtunnel.Status, error) {
	if m.ready {
		return m.call(ctx, devtunnel.Request{Action: "status"})
	}
	boot, err := randomToken()
	if err != nil {
		return devtunnel.Status{}, errTunnelIPC
	}
	m.boot = boot
	s, err := m.call(ctx, devtunnel.Request{Action: "reset"})
	if err != nil {
		return s, err
	}
	if s.Enabled {
		return devtunnel.Status{}, errTunnelIPC
	}
	s, err = m.call(ctx, devtunnel.Request{Action: "heartbeat"})
	m.ready = err == nil && !s.Enabled
	if err == nil && !m.ready {
		return devtunnel.Status{}, errTunnelIPC
	}
	return s, err
}
