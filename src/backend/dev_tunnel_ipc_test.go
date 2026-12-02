package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"opernwrtdocker/backend/internal/devtunnel"
)

// TestDevTunnelUnixWire exercises the real HTTP codec on a temporary local socket, never a live runner.
func TestDevTunnelUnixWire(t *testing.T) {
	dir, err := os.MkdirTemp("", "dt-wire-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan devtunnel.Request, 3)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/control" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(400)
			return
		}
		var q devtunnel.Request
		if json.NewDecoder(r.Body).Decode(&q) != nil {
			w.WriteHeader(400)
			return
		}
		requests <- q
		switch q.Action {
		case "status":
			_, _ = w.Write([]byte(`{"enabled":false,"isolated":false,"targets":[],"projects":{}}`))
		case "disable":
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			w.WriteHeader(403)
		}
	})}
	go func() { _ = srv.Serve(listener) }()
	defer srv.Close()
	ipc := unixTunnelIPC(path)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q := devtunnel.Request{Action: "status", Boot: "test-boot", Revision: 123, RequestID: "request-1"}
	s, err := ipc(ctx, q)
	if err != nil || s.Enabled || s.Projects == nil {
		t.Fatal("status failed", err)
	}
	if got := <-requests; got != q {
		t.Fatal("wire contract changed")
	}
	q.Action = "disable"
	if _, err = ipc(ctx, q); !errors.Is(err, errTunnelIPC) {
		t.Fatal("incomplete shutdown response accepted")
	}
	q.Action = "probe"
	if _, err = ipc(ctx, q); err != tunnelRejection(403) {
		t.Fatal("runner denial lost")
	}
}

// TestDevTunnelPrivateStoreFailure ensures missing keys or a corrupt store cannot silently become empty drafts.
func TestDevTunnelPrivateStoreFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dev-tunnels")
	cfg := tunnelConfig{Server: "relay.test:7000", Token: "synthetic-token"}
	if _, err := loadTunnelConfig(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created directory")
	}
	if err := saveTunnelConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadTunnelConfig(dir)
	if err != nil || loaded.Token != cfg.Token {
		t.Fatal("read back failed", err)
	}
	if err := os.Remove(filepath.Join(dir, "store.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTunnelConfig(dir); err == nil {
		t.Fatal("lost key ignored")
	}
	if err := saveTunnelConfig(dir, cfg); err == nil {
		t.Fatal("lost key overwritten")
	}
	unsafe := filepath.Join(t.TempDir(), "symlink")
	if err := os.Symlink(dir, unsafe); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTunnelConfig(unsafe); err == nil {
		t.Fatal("traversed symlinked store")
	}
}
