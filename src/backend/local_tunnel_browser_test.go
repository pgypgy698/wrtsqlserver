//go:build tunnel_ui_acceptance && darwin

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"opernwrtdocker/backend/internal/devtunnel"
)

const (
	logicalServer = "192.0.2.1:7000"
	logicalTarget = "192.0.2.2:8080"
	domain        = "fixture.test"
	marker        = "local-browser-target-response"
)

type browserEvidence struct {
	probe, enabled, opened, closed atomic.Bool
	done                           chan struct{}
}

// From src/backend: GOPROXY=off GOSUMDB=off go test -v -count=1 -tags=tunnel_ui_acceptance -run '^TestLocalTunnelBrowser$' .
// Open the printed temporary URL. Log in with local-browser-fixture-only. Create a domainless A, copy it to B
// with domain fixture.test, and probe B while disabled. Set relay 192.0.2.1:7000 / fixture-token-only, enable,
// open B, close B, then disable. The fixture independently checks the real vhost before and after closure.
func TestLocalTunnelBrowser(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "tunnel-ui-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	buildBrowserFixture(t, ctx, dir)
	api, control, edge, target := browserListener(t), browserListener(t), browserListener(t), browserListener(t)
	var connections atomic.Int32
	site := serveBrowserTarget(target, &connections)
	defer site.Close()
	targetAddr, controlAddr := target.Addr().String(), control.Addr().String()
	sock := startBrowserRunner(t, ctx, dir, targetAddr, controlAddr)
	hostCheck := browserHostCheck(ctx, edge.Addr().String())
	evidence := browserEvidence{done: make(chan struct{}, 1)}
	ipc := evidence.transport(t, unixTunnelIPC(sock), controlAddr, targetAddr, &connections, hostCheck)
	app := newBrowserFixtureApp(t, dir, api, ipc)
	defer app.Close()
	startBrowserRelay(t, ctx, dir, app, control, edge, hostCheck)
	web := serveBrowserUI(api, app)
	defer web.Close()
	t.Logf("LOCAL_UI http://%s/#local-tunnel-acceptance", api.Addr())
	evidence.await(t, ctx, app)
}

// buildBrowserFixture prepares pinned offline frp binaries, a tagged runner, and static Vue assets in dir.
func buildBrowserFixture(t *testing.T, ctx context.Context, dir string) {
	t.Helper()
	buildEnv := append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "GOENV=off")
	run := func(wd, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = wd
		cmd.Env = buildEnv
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("%s: %v: %s", name, e, b)
		}
		return strings.TrimSpace(string(b))
	}
	cache := run(".", "go", "env", "GOMODCACHE")
	mod := filepath.Join(cache, "github.com/fatedier/frp@v0.65.0")
	run(mod, "go", "build", "-mod=readonly", "-o", dir+"/", "./cmd/frpc", "./cmd/frps")
	for _, name := range []string{"frpc", "frps"} {
		if run(dir, filepath.Join(dir, name), "--version") != "0.65.0" {
			t.Fatal("unexpected frp version")
		}
	}
	run(".", "go", "test", "-c", "-tags=tunnel_ui_acceptance", "-o", filepath.Join(dir, "runner.test"), "./internal/devtunnel")
	// Do not load a Vite configuration, dotenv files or public directory. No dev server, proxy or mocks.
	js := `import {build} from 'vite';import vue from '@vitejs/plugin-vue';await build({configFile:false,envFile:false,envDir:false,publicDir:false,cacheDir:process.argv[1]+'/cache',plugins:[vue()],build:{outDir:process.argv[1]+'/web'}})`
	run("../frontend", "node", "--input-type=module", "-e", js, dir)
}

// browserListener reserves an ephemeral IPv4 loopback port until the caller releases it.
func browserListener(t *testing.T) net.Listener {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// serveBrowserTarget counts actual connections and serves a marker only for the named fixture route.
func serveBrowserTarget(target net.Listener, connections *atomic.Int32) *http.Server {
	site := http.Server{ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			connections.Add(1)
		}
	}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != domain || r.URL.Path != "/acceptance" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, marker)
	})}
	go site.Serve(target)
	return &site
}

// startBrowserChild launches a temporary binary without production environment and reaps it at teardown.
func startBrowserChild(t *testing.T, ctx context.Context, dir, name string, args, extra []string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, name), args...)
	cmd.Dir = dir
	cmd.Env = append([]string{"LANG=C"}, extra...)
	if name == "runner.test" {
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
	}
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
}

// waitForBrowserCondition bounds polling for socket readiness, TCP acceptance, and vhost closure.
func waitForBrowserCondition(ok func() bool) bool {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return false
}

// startBrowserRunner starts the isolated runner with exact fixture endpoints and returns its live socket.
func startBrowserRunner(t *testing.T, ctx context.Context, dir, targetAddr, controlAddr string) string {
	t.Helper()
	sock := filepath.Join(dir, "control.sock")
	startBrowserChild(t, ctx, dir, "runner.test", []string{"-test.run=^TestLocalBrowserRunner$"}, []string{"TUNNEL_UI_TMP=" + dir, "TUNNEL_UI_TARGET=" + targetAddr, "TUNNEL_UI_CONTROL=" + controlAddr})
	if !waitForBrowserCondition(func() bool {
		c, e := net.DialTimeout("unix", sock, 100*time.Millisecond)
		if e != nil {
			return false
		}
		c.Close()
		return true
	}) {
		t.Fatal("no runner socket")
	}
	return sock
}

// newBrowserFixtureApp opens a fresh store and constructs the authenticated app without unrelated integrations.
func newBrowserFixtureApp(t *testing.T, dir string, api net.Listener, ipc tunnelIPC) *App {
	t.Helper()
	store, e := newStore(filepath.Join(dir, "data"))
	if e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"RELAY_NETWORK_MODE", "REDIS_ADDR", "UPDATE_PUBLIC_KEY_FILE", "UPDATE_STAGING_DIR", "ONLINE_UPDATE_SOCKET"} {
		t.Setenv(k, "")
	}
	app, e := newAppWithTunnelIPC(store, "local-browser-fixture-only", api.Addr().String(), filepath.Join(dir, "web"), 32, ipc)
	if e != nil {
		t.Fatal(e)
	}
	return app
}

// browserHostCheck returns a direct, non-redirecting HTTP check against the reserved vhost address.
func browserHostCheck(ctx context.Context, edgeAddr string) func() (int, string) {
	cl := http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func() (int, string) {
		rq, _ := http.NewRequestWithContext(ctx, "GET", "http://"+edgeAddr+"/acceptance", nil)
		rq.Host = domain
		res, e := cl.Do(rq)
		if e != nil {
			return 0, ""
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
		return res.StatusCode, string(b)
	}
}

// transport maps only fixed TEST-NET aliases to loopback and observes genuine runner replies.
func (f *browserEvidence) transport(t *testing.T, realIPC tunnelIPC, controlAddr, targetAddr string, connections *atomic.Int32, hostCheck func() (int, string)) tunnelIPC {
	return func(cx context.Context, q devtunnel.Request) (devtunnel.Status, error) {
		if q.Server != "" {
			if q.Server != logicalServer {
				return devtunnel.Status{}, errTunnelIPC
			}
			q.Server = controlAddr
		}
		if q.Target != "" {
			if q.Target != logicalTarget {
				return devtunnel.Status{}, errTunnelIPC
			}
			q.Target = targetAddr
		}
		before := connections.Load()
		s, e := realIPC(cx, q)
		if e != nil {
			return s, e
		}
		for i, v := range s.Targets {
			if v != targetAddr {
				return devtunnel.Status{}, errTunnelIPC
			}
			s.Targets[i] = logicalTarget
		}
		f.observe(t, q.Action, s, before, connections, hostCheck)
		return s, nil
	}
}

// observe records the probe, registration, closure and final disable evidence for subsequent assertions.
func (f *browserEvidence) observe(t *testing.T, action string, s devtunnel.Status, before int32, connections *atomic.Int32, hostCheck func() (int, string)) {
	switch action {
	case "probe":
		if waitForBrowserCondition(func() bool { return connections.Load() > before }) {
			f.probe.Store(true)
			t.Log("real target accepted probe")
		}
	case "enable":
		f.enabled.Store(s.Enabled)
	case "open":
		code, body := hostCheck()
		if code == 200 && body == marker {
			f.opened.Store(true)
			t.Log("real frps Host fixture.test: 200 + expected target body")
		}
	case "close":
		if waitForBrowserCondition(func() bool { code, _ := hostCheck(); return code == 404 }) {
			f.closed.Store(true)
			t.Log("after close, same real Host returns 404")
		}
	case "disable":
		if !s.Enabled && len(s.Projects) == 0 {
			select {
			case f.done <- struct{}{}:
			default:
			}
		}
	}
}

// startBrowserRelay prepares the fixture TLS identity and starts frps with only the reserved loopback ports.
func startBrowserRelay(t *testing.T, ctx context.Context, dir string, app *App, control, edge net.Listener, hostCheck func() (int, string)) {
	t.Helper()
	certDir, e := app.devTunnels.certDir(true)
	if e != nil {
		t.Fatal(e)
	}
	if e = tunnelGenerateCerts(certDir); e != nil {
		t.Fatal(e)
	}
	p, e := tunnelUsablePKI(certDir)
	if e != nil {
		t.Fatal(e)
	}
	write := func(name, value string) {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	write("leaf.crt", p.Leaf)
	write("leaf.key", p.LeafKey)
	write("frps.toml", fmt.Sprintf("bindAddr=\"127.0.0.1\"\nbindPort=%d\nproxyBindAddr=\"127.0.0.1\"\nvhostHTTPPort=%d\ntransport.tls.force=true\ntransport.tls.certFile=\"leaf.crt\"\ntransport.tls.keyFile=\"leaf.key\"\nauth.method=\"token\"\nauth.token=\"fixture-token-only\"\n", control.Addr().(*net.TCPAddr).Port, edge.Addr().(*net.TCPAddr).Port))
	control.Close()
	edge.Close()
	startBrowserChild(t, ctx, dir, "frps", []string{"-c", "frps.toml"}, nil)
	if !waitForBrowserCondition(func() bool { code, _ := hostCheck(); return code == 404 }) {
		t.Fatal("real vhost did not initially return 404")
	}
}

// serveBrowserUI exposes read-only bootstrap, authentication and tunnel UI; blocks export and unrelated mutations.
func serveBrowserUI(api net.Listener, app *App) *http.Server {
	web := http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != api.Addr().String() || strings.Contains(r.URL.Path, "cert-export") || r.Method != "GET" && r.URL.Path != "/api/login" && r.URL.Path != "/api/logout" && !strings.HasPrefix(r.URL.Path, "/api/dev-tunnels/") {
			http.NotFound(w, r)
			return
		}
		app.ServeHTTP(w, r)
	})}
	go web.Serve(api)
	return &web
}

// await checks persisted projects and traffic evidence after the UI disables all tunnels.
func (f *browserEvidence) await(t *testing.T, ctx context.Context, app *App) {
	t.Helper()
	select {
	case <-f.done:
	case <-ctx.Done():
		t.Fatal("UI acceptance timed out")
	}
	c, e := loadTunnelConfig(app.devTunnels.dir)
	if e != nil || len(c.Projects) != 2 || c.Projects[0].ID == c.Projects[1].ID || c.Projects[0].Domain != "" || c.Projects[1].Domain != domain || !f.probe.Load() || !f.enabled.Load() || !f.opened.Load() || !f.closed.Load() {
		t.Fatal("incomplete draft/copy/probe/enable/Host/close/disable sequence")
	}
	t.Log("two distinct persisted projects; confirmed disabled")
	// Allow the UI's final readback and fixture-only logout to finish before teardown.
	time.Sleep(8 * time.Second)
}
