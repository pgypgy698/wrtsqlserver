package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"opernwrtdocker/backend/internal/devtunnel"
)

const draftTarget = "192.168.50.2:8080"
const tunnelTestBase = "/api/dev-tunnels"

func TestRedactTunnelDisplay(t *testing.T) {
	if got := redactTunnelDomain("ddns.njing.top"); got != "d**s.nj**g.top" {
		t.Fatal(got)
	}
	if got := redactTunnelServer("106.14.168.217:17001"); got != "106.***.***.217:17001" {
		t.Fatal(got)
	}
	if redactTunnelDomain("") != "" || redactTunnelServer("") != "" {
		t.Fatal("empty inputs must stay empty")
	}
}

type fakeTunnelIPC struct {
	mu          sync.Mutex
	calls       []devtunnel.Request
	unavailable bool
	holdDisable bool
	s           devtunnel.Status
}

// invoke accepts only bounded requests and records synthetic calls; no dial, subprocess or host target is used.
func (f *fakeTunnelIPC) invoke(ctx context.Context, q devtunnel.Request) (devtunnel.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, q)
	if _, ok := ctx.Deadline(); !ok || f.unavailable {
		return devtunnel.Status{}, errTunnelIPC
	}
	switch q.Action {
	case "reset":
		f.s = devtunnel.Status{Boot: q.Boot, Isolated: true, Targets: []string{draftTarget}, Projects: map[string]devtunnel.ProjectStatus{}}
	case "enable":
		f.s.Enabled = true
	case "disable":
		if !f.holdDisable {
			f.s.Enabled = false
			clear(f.s.Projects)
		}
	case "open":
		f.s.Projects[q.ProjectID] = devtunnel.ProjectStatus{State: "open", ExpiresAt: time.Now().Unix() + q.DurationSeconds}
	case "close":
		delete(f.s.Projects, q.ProjectID)
	}
	return f.s, nil
}

func tunnelTestApp(t *testing.T) (*App, *fakeTunnelIPC, *http.Cookie, string) {
	t.Helper()
	store, err := newStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := new(fakeTunnelIPC)
	app, err := newAppWithTunnelIPC(store, "test-password-long", "127.0.0.1:8080", "", 32, f.invoke)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	cookie, csrf := loginTest(t, app)
	return app, f, cookie, csrf
}

func tunnelPost(t *testing.T, app *App, c *http.Cookie, csrf, action string, body any, want int) tunnelView {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	res := requestAPI(app, "POST", tunnelTestBase+"/"+action, string(b), c, csrf)
	if res.Code != want {
		t.Fatalf("%s: got %d, want %d: %s", action, res.Code, want, res.Body.String())
	}
	var view tunnelView
	if want == 200 && json.Unmarshal(res.Body.Bytes(), &view) != nil {
		t.Fatalf("%s invalid snapshot", action)
	}
	return view
}

func TestDevTunnelLegacyStorageAndAuth(t *testing.T) {
	app, f, cookie, csrf := tunnelTestApp(t)
	if err := app.store.Save(app.cfg); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(app.store.directory, "config.enc")
	before, err := os.ReadFile(legacy)
	if err != nil {
		t.Fatal(err)
	}
	dir := app.devTunnels.dir
	if r := requestAPI(app, "GET", tunnelTestBase, "", nil, ""); r.Code != 401 {
		t.Fatal(r.Code)
	}
	if r := requestAPI(app, "GET", tunnelTestBase, "", cookie, ""); r.Code != 200 || strings.Contains(r.Body.String(), "null") {
		t.Fatal(r.Code, r.Body.String())
	}
	tunnelPost(t, app, cookie, "", "save-server", map[string]string{}, 403)
	tunnelPost(t, app, cookie, csrf, "enable", map[string]string{"unknown": "x"}, 400)
	if _, err = os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy read created tunnel store: %v", err)
	}
	token := "synthetic-test-token-42"
	v := tunnelPost(t, app, cookie, csrf, "save-server", map[string]string{"server": "192.168.50.1:7000", "token": token}, 200)
	if !v.TokenSet || v.Enabled {
		t.Fatal("unexpected saved state")
	}
	p := tunnelProject{Name: "draft", Target: draftTarget, DurationMinutes: 30}
	v = tunnelPost(t, app, cookie, csrf, "save-project", p, 200)
	p.ID = v.Projects[0].ID
	if p.ID == "" || v.Projects[0].State != "closed" {
		t.Fatal("invalid project state")
	}
	p.Name = "new"
	tunnelPost(t, app, cookie, csrf, "save-project", p, 200)
	copy := p
	copy.ID = ""
	copy.Name = "copy"
	v = tunnelPost(t, app, cookie, csrf, "save-project", copy, 200)
	if len(v.Projects) != 2 {
		t.Fatal("missing draft")
	}
	tunnelPost(t, app, cookie, csrf, "delete-project", map[string]string{"id": v.Projects[1].ID}, 200)
	if b, _ := os.ReadFile(legacy); !bytes.Equal(b, before) {
		t.Fatal("legacy config changed")
	}
	encrypted, err := os.ReadFile(filepath.Join(dir, "store.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, []byte(token)) || bytes.Contains(encrypted, []byte(draftTarget)) {
		t.Fatal("plaintext in store")
	}
	key, err := os.ReadFile(filepath.Join(dir, "store.key"))
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := os.ReadFile(filepath.Join(app.store.directory, "secret.key"))
	if err != nil || bytes.Equal(oldKey, key) {
		t.Fatal("key separation failed")
	}
	for _, n := range []string{"store.enc", "store.key"} {
		info, err := os.Stat(filepath.Join(dir, n))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("private mode", err)
		}
	}
	cfg, err := loadTunnelConfig(dir)
	if err != nil || len(cfg.Projects) != 1 || cfg.Token != token {
		t.Fatal("tunnel store reload failed", err)
	}
	cipher, err := tunnelCipher(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cipher.Open(nil, encrypted[:cipher.NonceSize()], encrypted[cipher.NonceSize():], []byte("opernwrtdocker-v1")); err == nil {
		t.Fatal("AAD not independent")
	}
	r := requestAPI(app, "GET", tunnelTestBase, "", cookie, "")
	if strings.Contains(r.Body.String(), token) || strings.Contains(r.Body.String(), `"token":`) {
		t.Fatal("token exposed")
	}
	f.mu.Lock()
	f.unavailable = true
	f.mu.Unlock()
	r = requestAPI(app, "GET", tunnelTestBase, "", cookie, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"state":"unknown"`) || !strings.Contains(r.Body.String(), `"runnerAvailable":false`) {
		t.Fatal(r.Code, r.Body.String())
	}
	tunnelPost(t, app, cookie, csrf, "save-project", p, 409)
	tunnelPost(t, app, cookie, csrf, "delete-project", map[string]string{"id": p.ID}, 409)
	tunnelPost(t, app, cookie, csrf, "disable", struct{}{}, 503)
}

func TestDevTunnelRunnerActionsAndRecovery(t *testing.T) {
	app, f, cookie, csrf := tunnelTestApp(t)
	none := struct{}{}
	v := tunnelPost(t, app, cookie, csrf, "save-server", map[string]string{"server": "8.8.8.8:7000", "token": "test-fixture"}, 200)
	if v.Server != "8.***.***.8:7000" || strings.Contains(fmt.Sprint(v), "8.8.8.8:7000") {
		t.Fatalf("server not redacted: %#v", v.Server)
	}
	tunnelPost(t, app, cookie, csrf, "cert-generate", none, 200)
	p := tunnelProject{Name: "web", Target: "192.168.50.3:8080", Domain: "project.example", DurationMinutes: 30}
	v = tunnelPost(t, app, cookie, csrf, "save-project", p, 200)
	if v.Projects[0].Domain != "pr****t.example" || strings.Contains(fmt.Sprint(v.Projects[0]), "project.example") {
		t.Fatalf("domain not redacted: %#v", v.Projects[0].Domain)
	}
	p.ID = v.Projects[0].ID
	id := map[string]string{"id": p.ID}
	tunnelPost(t, app, cookie, csrf, "open", id, 403)
	tunnelPost(t, app, cookie, csrf, "enable", none, 200)
	tunnelPost(t, app, cookie, csrf, "probe", id, 403)
	tunnelPost(t, app, cookie, csrf, "open", id, 403)
	// Empty domain on update must keep the stored plaintext domain for later opens.
	keep := tunnelProject{ID: p.ID, Name: "web", Target: draftTarget, Domain: "", DurationMinutes: 30}
	v = tunnelPost(t, app, cookie, csrf, "save-project", keep, 200)
	if v.Projects[0].Domain != "pr****t.example" {
		t.Fatal("empty domain cleared stored domain")
	}
	p.Target = draftTarget
	p.Domain = "project.example"
	tunnelPost(t, app, cookie, csrf, "probe", id, 200)
	v = tunnelPost(t, app, cookie, csrf, "open", id, 200)
	if v.Projects[0].ExpiresAt <= time.Now().Unix() || v.Projects[0].State != "open" {
		t.Fatal("missing open acknowledgement")
	}
	tunnelPost(t, app, cookie, csrf, "save-project", p, 409)
	tunnelPost(t, app, cookie, csrf, "delete-project", id, 409)
	tunnelPost(t, app, cookie, csrf, "save-server", map[string]string{"server": "other.example:7000"}, 409)
	tunnelPost(t, app, cookie, csrf, "close", id, 200)
	tunnelPost(t, app, cookie, csrf, "open", id, 200)
	f.mu.Lock()
	f.holdDisable = true
	f.mu.Unlock()
	tunnelPost(t, app, cookie, csrf, "disable", none, 503)
	f.mu.Lock()
	f.holdDisable = false
	f.mu.Unlock()
	v = tunnelPost(t, app, cookie, csrf, "disable", none, 200)
	if v.Enabled || v.Projects[0].State != "closed" {
		t.Fatal("did not confirm global shutdown")
	}
	f.mu.Lock()
	f.unavailable = true
	f.mu.Unlock()
	tunnelPost(t, app, cookie, csrf, "open", id, 503)
	f.mu.Lock()
	f.unavailable = false
	f.mu.Unlock()
	r := requestAPI(app, "GET", tunnelTestBase, "", cookie, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"enabled":false`) {
		t.Fatal("recovery did not leave runner disabled")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := map[string]bool{}
	var rev int64
	counts := map[string]int{}
	boots := map[string]bool{}
	for _, q := range f.calls {
		if q.Revision <= rev || q.RequestID == "" || seen[q.RequestID] || q.Boot == "" {
			t.Fatal("non-monotonic or duplicate runner request")
		}
		seen[q.RequestID] = true
		rev = q.Revision
		counts[q.Action]++
		if q.Action == "reset" {
			if boots[q.Boot] {
				t.Fatal("reused reset epoch")
			}
			boots[q.Boot] = true
		}
		if q.Action == "probe" && (q.ProjectID != p.ID || q.Target != draftTarget || q.Server != "" || q.Domain != "" || q.DurationSeconds != 0) {
			t.Fatal("probe must carry only the approved target and project ID")
		}
		if q.Action == "open" {
			if q.Target != draftTarget || q.ProjectID != p.ID || q.Server != "8.8.8.8:7000" || q.Domain != p.Domain || q.DurationSeconds != 1800 || q.Token != "test-fixture" || !strings.Contains(q.CAPem, "BEGIN CERTIFICATE") {
				t.Fatal("incomplete or unapproved runner request")
			}
		} else if q.Token != "" || q.CAPem != "" {
			t.Fatal("credentials attached to unrelated action")
		}
	}
	if counts["open"] != 2 || counts["probe"] != 1 || counts["enable"] != 1 || counts["reset"] != 2 {
		t.Fatal(counts)
	}
}

// A draft with a target alone can probe, but cannot enable or open. Verify nothing else reaches the runner.
func TestDevTunnelDisabledDraftProbe(t *testing.T) {
	app, f, cookie, csrf := tunnelTestApp(t)
	none := struct{}{}
	tunnelPost(t, app, cookie, csrf, "enable", none, 409)
	tunnelPost(t, app, cookie, csrf, "save-server", map[string]string{"server": "relay.example:7000"}, 400)
	p := tunnelProject{Name: "target only", Target: draftTarget, DurationMinutes: 1440}
	v := tunnelPost(t, app, cookie, csrf, "save-project", p, 200)
	id := map[string]string{"id": v.Projects[0].ID}
	v = tunnelPost(t, app, cookie, csrf, "probe", id, 200)
	if v.Enabled || v.Server != "" || v.TokenSet || v.CertExpiresAt != "" || v.Projects[0].Domain != "" || v.Projects[0].State != "closed" {
		t.Fatal("probe mutated the draft or required a relay")
	}
	tunnelPost(t, app, cookie, csrf, "open", id, 409)
	f.mu.Lock()
	f.s.Isolated = false
	f.mu.Unlock()
	tunnelPost(t, app, cookie, csrf, "probe", id, 403)
	f.mu.Lock()
	f.s.Isolated = true
	f.s.Targets = nil
	f.mu.Unlock()
	tunnelPost(t, app, cookie, csrf, "probe", id, 403)
	p.DurationMinutes = 1441
	tunnelPost(t, app, cookie, csrf, "save-project", p, 400)
	f.mu.Lock()
	defer f.mu.Unlock()
	probes := 0
	for _, q := range f.calls {
		switch q.Action {
		case "enable", "open":
			t.Fatalf("unexpected %s", q.Action)
		case "probe":
			probes++
			if q.Target != draftTarget || q.ProjectID != id["id"] || q.Server != "" || q.Token != "" || q.CAPem != "" || q.Domain != "" || q.DurationSeconds != 0 {
				t.Fatal("probe included relay or unrelated data")
			}
		}
	}
	if probes != 1 {
		t.Fatal("unauthorized probe dispatched", probes)
	}
}

func TestDevTunnelValidationAndExport(t *testing.T) {
	for _, addr := range []string{"8.8.8.8:0", "01.2.3.4:10", "a..b:123", "x:065", "udp://x:80", "x:65536", "a.com/path:123", "[fe80::1%lo0]:80"} {
		if tunnelEndpoint(addr) {
			t.Fatal("invalid endpoint accepted", addr)
		}
	}
	for _, domain := range []string{"*.host.test", "127.0.0.1", "test", "-app.test", "host.test.", "http://host.test", "a.test:42"} {
		if tunnelDomain(domain) {
			t.Fatal("invalid domain accepted", domain)
		}
	}
	if tunnelEndpoint("localhost:8080") {
		t.Fatal("DNS accepted as target")
	}
	app, _, cookie, csrf := tunnelTestApp(t)
	tunnelPost(t, app, cookie, csrf, "cert-generate", struct{}{}, 200)
	tunnelPost(t, app, cookie, csrf, "cert-export", map[string]bool{"confirm": true}, 403)
	for _, fixture := range []struct {
		url, remote      string
		confirm, forward bool
		code             int
	}{{"https://relay.test", "192.0.2.1:1234", true, false, 200}, {"https://relay.test", "127.0.0.1:42", false, false, 403}, {"http://localhost", "127.0.0.1:42", true, false, 200}, {"http://relay.test", "127.0.0.1:42", true, false, 403}, {"http://localhost", "127.0.0.1:42", true, true, 403}} {
		body := "{\"confirm\":false}"
		if fixture.confirm {
			body = "{\"confirm\":true}"
		}
		r := httptest.NewRequest("POST", fixture.url+tunnelTestBase+"/cert-export", strings.NewReader(body))
		r.AddCookie(cookie)
		r.RemoteAddr = fixture.remote
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		if fixture.forward {
			r.Header.Set("X-Forwarded-Proto", "https")
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != fixture.code {
			t.Fatal("unexpected export result", fixture.code, w.Code)
		}
		if w.Code == 200 {
			var bundle map[string]string
			if json.Unmarshal(w.Body.Bytes(), &bundle) != nil || len(bundle) != 3 || bundle["serverCert"] == "" || bundle["serverKey"] == "" || bundle["caCert"] == "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("invalid export contract")
			}
		}
	}
}

func TestDevTunnelHeartbeatWithoutBrowser(t *testing.T) {
	f := new(fakeTunnelIPC)
	m := newTunnelManager(t.TempDir(), f.invoke, 15*time.Millisecond)
	defer m.close()
	deadline := time.After(time.Second)
	for {
		f.mu.Lock()
		actions := []string{}
		for _, q := range f.calls {
			actions = append(actions, q.Action)
		}
		f.mu.Unlock()
		if len(actions) >= 4 {
			if !slices.Equal(actions[:4], []string{"reset", "heartbeat", "heartbeat", "heartbeat"}) {
				t.Fatal(actions)
			}
			return
		}
		select {
		case <-deadline:
			t.Fatal("no independent heartbeat")
		case <-time.After(time.Millisecond):
		}
	}
}
