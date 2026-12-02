package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// This server understands only RESP2 PING with a payload; it replies with the received
// bytes, not a canned success response. Redis monitor and SOCKS DB relay are independent.
func continuityRedis(c net.Conn) {
	limited := &io.LimitedReader{R: c, N: 8192}
	r := bufio.NewReader(limited)
	nodes := 128
	for {
		q, err := readRedisRESP(r, limited, 0, &nodes)
		if err != nil || q.kind != '*' || len(q.items) != 2 || q.items[0].kind != '$' || string(q.items[0].text) != "PING" || q.items[1].kind != '$' || q.items[1].null {
			return
		}
		if err := writeAll(c, []byte(redisBulk(string(q.items[1].text)))); err != nil {
			return
		}
	}
}

func continuityApp(t *testing.T, data, redis string) (*App, *fakeTunnelIPC) {
	t.Helper()
	t.Setenv("REDIS_ADDR", redis)
	for _, key := range []string{"ONLINE_UPDATE_SOCKET", "UPDATE_PUBLIC_KEY_FILE", "UPDATE_STAGING_DIR", "RELAY_NETWORK_MODE"} {
		t.Setenv(key, "")
	}
	store, err := newStore(data)
	if err != nil {
		t.Fatal(err)
	}
	ipc := new(fakeTunnelIPC)
	app, err := newAppWithTunnelIPC(store, "test-password-long", "127.0.0.1:8080", "", 4, ipc.invoke)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	return app, ipc
}

// The dangling stopped generation has no socket and is absent from cfg. Any call to
// reconcile, even a no-op for the real mapping, necessarily evicts this canary.
func continuityCanary(app *App) *Runtime {
	app.mu.Lock()
	defer app.mu.Unlock()
	canary := newRuntime(Mapping{ID: "reconcile-canary"}, Proxy{}, app.slots, &app.active, nil)
	app.runtimes[canary.mapping.ID] = canary
	return canary
}

func continuityBytes(t *testing.T, c net.Conn, marker string) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := writeAll(c, []byte(marker)); err != nil {
		t.Fatalf("%s write: %v", marker, err)
	}
	out := make([]byte, len(marker))
	if _, err := io.ReadFull(c, out); err != nil || string(out) != marker {
		t.Fatalf("%s echo: %q, %v", marker, out, err)
	}
}

func continuityFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func continuityConfig(t *testing.T, proxy Proxy) Config {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return Config{Proxies: []Proxy{proxy}, Mappings: []Mapping{{ID: "db", Name: "legacy db", ProxyID: proxy.ID,
		Enabled: true, ListenHost: "127.0.0.1", ListenPort: port, TargetHost: "database.invalid", TargetPort: 5432,
		AllowedCIDRs: []string{"127.0.0.1/32"}, MaxConnections: 1}}}
}

func TestTunnelMappingAndRedisContinuity(t *testing.T) {
	proxy, _ := fakeSOCKS(t, "fixture-user", "fixture-secret")
	addr, accepts := fakeRedis(t, continuityRedis)
	data := t.TempDir()
	store, err := newStore(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(continuityConfig(t, proxy)); err != nil {
		t.Fatal(err)
	}
	config, key := continuityFile(t, data, "config.enc"), continuityFile(t, data, "secret.key")
	app, ipc := continuityApp(t, data, addr)
	cookie, csrf := loginTest(t, app)
	rt := app.runtimes["db"]
	if rt == nil || rt.view().Status != "running" {
		t.Fatal("persisted mapping not listening")
	}
	listener, db := rt.listener, connectRuntime(t, rt)
	redis, err := app.redis.connect(context.Background()) // One production connection, including its real timeout.
	if err != nil {
		t.Fatal(err)
	}
	defer redis.Close()
	canary := continuityCanary(app)
	step := 0
	check := func(action string) {
		t.Helper()
		step++
		marker := fmt.Sprintf("%02d:%s", step, action)
		continuityBytes(t, db, "db\x00"+marker)
		reply, err := redis.command("PING", "redis\x00"+marker)
		if err != nil || reply.kind != '$' || string(reply.text) != "redis\x00"+marker || accepts.Load() != 1 {
			t.Fatalf("%s Redis connection or echo changed: %v", marker, err)
		}
		app.mu.Lock()
		intact := app.runtimes["db"] == rt && rt.listener == listener && rt.view().ActiveConnections == 1 && app.active.Load() == 1 && app.runtimes[canary.mapping.ID] == canary
		app.mu.Unlock()
		if !intact || !bytes.Equal(config, continuityFile(t, data, "config.enc")) || !bytes.Equal(key, continuityFile(t, data, "secret.key")) {
			t.Fatalf("%s: mapping reconciled or storage changed", marker)
		}
	}
	post := func(action string, body any) tunnelView {
		t.Helper()
		v := tunnelPost(t, app, cookie, csrf, action, body, 200)
		check(action)
		return v
	}
	check("baseline")
	post("save-server", map[string]string{"server": "192.0.2.14:7000", "token": "fixture-token"})
	post("cert-generate", struct{}{})
	v := post("save-project", tunnelProject{Name: "fixture", Domain: "project.invalid", Target: draftTarget, DurationMinutes: 5})
	if len(v.Projects) != 1 || v.Projects[0].ID == "" {
		t.Fatal("missing project")
	}
	id := map[string]string{"id": v.Projects[0].ID}
	if !post("enable", struct{}{}).Enabled {
		t.Fatal("not enabled")
	}
	for _, action := range []string{"open", "close", "open", "disable"} {
		var body any = id
		if action == "disable" {
			body = struct{}{}
		}
		v := post(action, body)
		if len(v.Projects) != 1 || v.Enabled != (action != "disable") || (v.Projects[0].State == "open") != (action == "open") || (action != "open" && v.Projects[0].State != "closed") {
			t.Fatalf("%s: runner snapshot did not acknowledge transition", action)
		}
	}
	ipc.mu.Lock()
	defer ipc.mu.Unlock()
	var calls []string
	for _, q := range ipc.calls {
		if slices.Contains([]string{"enable", "open", "close", "disable"}, q.Action) {
			calls = append(calls, q.Action)
		}
	}
	if !slices.Equal(calls, []string{"enable", "open", "close", "open", "disable"}) {
		t.Fatal(calls)
	}
}
