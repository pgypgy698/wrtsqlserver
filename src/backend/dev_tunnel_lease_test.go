package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"opernwrtdocker/backend/internal/devtunnel"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestDevTunnelDraftOverLeaseSocket connects the authenticated API, actual lease controller and HTTP transport
// to a temporary Unix peer. Reject stale epochs/revisions and excess probe fields at the wire boundary. No VPS.
func TestDevTunnelDraftOverLeaseSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "dt-lease-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	const target = "192.168.50.2:8080"
	var boot string
	var last int64
	ids := map[string]bool{}
	leased := false
	probes := 0
	var mu sync.Mutex
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var q devtunnel.Request
		if r.URL.Path != "/control" || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&q) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		if len(q.Boot) != 64 || len(q.RequestID) != 64 || q.Revision <= 0 || ids[q.RequestID] || q.Revision <= last {
			http.Error(w, "stale", 409)
			return
		}
		ids[q.RequestID] = true
		last = q.Revision
		switch q.Action {
		case "reset":
			if q.Boot == boot {
				http.Error(w, "duplicate", 409)
				return
			}
			boot = q.Boot
			leased = false
		case "heartbeat":
			if q.Boot != boot {
				http.Error(w, "boot", 409)
				return
			}
			leased = true
		case "status", "probe":
			if !leased || q.Boot != boot {
				http.Error(w, "lease", 403)
				return
			}
			if q.Action == "probe" {
				if len(q.ProjectID) != 64 || q.Target != target || q.Server != "" || q.Token != "" || q.CAPem != "" || q.Domain != "" || q.DurationSeconds != 0 {
					http.Error(w, "unexpected probe metadata", 400)
					return
				}
				probes++
			}
		default:
			http.Error(w, "not admitted", 403)
			return
		}
		_ = json.NewEncoder(w).Encode(devtunnel.Status{Boot: boot, Revision: last, Isolated: true, Targets: []string{target}, Projects: map[string]devtunnel.ProjectStatus{}})
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	store, err := newStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	app, err := newAppWithTunnelIPC(store, "test-password-long", "127.0.0.1:8080", "", 32, unixTunnelIPC(socket))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	cookie, csrf := loginTest(t, app)
	draft := tunnelPost(t, app, cookie, csrf, "save-project", tunnelProject{Name: "target only", Target: target, DurationMinutes: 1}, 200)
	v := tunnelPost(t, app, cookie, csrf, "probe", map[string]string{"id": draft.Projects[0].ID}, 200)
	if v.Enabled || !v.Isolated || !v.RunnerAvailable || v.Projects[0].State != "closed" {
		t.Fatal("unexpected probe state")
	}
	tunnelPost(t, app, cookie, csrf, "enable", struct{}{}, 409)
	app.Close()
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if probes != 1 {
		t.Fatal("wrong number of couriered probes", probes)
	}
}
