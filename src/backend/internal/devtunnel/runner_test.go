package devtunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const fakePolicy = `{"server":"127.0.0.1:7000","targets":["127.0.0.1:8080"]}`

func synthCA(t *testing.T) string {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, &cert, &cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type mockChild struct {
	reg, dead chan struct{}
	once      sync.Once
}

func newMock() *mockChild                   { return &mockChild{reg: make(chan struct{}), dead: make(chan struct{})} }
func (m *mockChild) ready() <-chan struct{} { return m.reg }
func (m *mockChild) done() <-chan struct{}  { return m.dead }
func (m *mockChild) stop()                  { m.once.Do(func() { close(m.dead) }) }

type fixture struct {
	t   *testing.T
	r   *runner
	q   Request
	now time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	d := t.TempDir()
	f := &fixture{t: t, r: newRunner(policyStore{d, true}), now: time.Now()}
	f.r.now = func() time.Time { return f.now }
	if e := os.WriteFile(filepath.Join(d, "policy.json"), []byte(fakePolicy), 0600); e != nil {
		t.Fatal(e)
	}
	if e := WriteVerifiedProof(d, []byte(fakePolicy), f.now.Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	f.q = Request{Boot: "boot-a", ProjectID: "pr-1", Domain: "one.dev.example", Server: "127.0.0.1:7000", Target: "127.0.0.1:8080", Token: "synthetic-only", CAPem: synthCA(t), DurationSeconds: 60}
	f.must("reset")
	f.must("heartbeat")
	f.must("enable")
	t.Cleanup(f.r.shutdown)
	return f
}
func (f *fixture) next(action string) Request {
	f.q.Action = action
	f.q.Revision++
	f.q.RequestID = fmt.Sprintf("r%d", f.q.Revision)
	return f.q
}
func (f *fixture) must(action string) Status {
	f.t.Helper()
	s, e := f.r.control(context.Background(), f.next(action))
	if e != nil {
		f.t.Fatalf("%s: %v", action, e)
	}
	return s
}
func TestExpiryAndLatch(t *testing.T) {
	for _, why := range []string{"duration", "heartbeat", "proof", "policy"} {
		t.Run(why, func(t *testing.T) {
			f := setup(t)
			m := newMock()
			close(m.reg)
			f.r.launch = func(Request) (child, error) { return m, nil }
			if why == "duration" {
				f.q.DurationSeconds = 1
			}
			if s := f.must("open"); s.Projects["pr-1"].State != "open" {
				t.Fatal(s)
			}
			switch why {
			case "duration":
				f.now = f.now.Add(time.Second)
			case "heartbeat":
				f.now = f.now.Add(lease)
			case "proof":
				if e := WriteVerifiedProof(f.r.store.dir, []byte(fakePolicy), f.now); e != nil {
					t.Fatal(e)
				}
			case "policy":
				if e := os.WriteFile(filepath.Join(f.r.store.dir, "policy.json"), []byte(fakePolicy+"\n"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			s := f.must("status")
			select {
			case <-m.done():
			default:
				t.Fatal("child survived")
			}
			if len(s.Projects) != 0 {
				t.Fatal(s)
			}
			if why != "duration" {
				if s.Enabled {
					t.Fatal("not latched")
				}
				f.must("heartbeat")
				if f.must("status").Enabled {
					t.Fatal("heartbeat re-enabled")
				}
			}
		})
	}
}
func TestWatchdogWithoutTraffic(t *testing.T) {
	f := setup(t)
	m := newMock()
	close(m.reg)
	f.r.launch = func(Request) (child, error) { return m, nil }
	f.must("open")
	ctx, cancel := context.WithCancel(context.Background())
	end := make(chan struct{})
	go func() { f.r.watch(ctx); close(end) }()
	defer func() { cancel(); <-end }()
	if e := WriteVerifiedProof(f.r.store.dir, []byte(fakePolicy), f.now); e != nil {
		t.Fatal(e)
	}
	select {
	case <-m.done():
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog missed stale proof")
	}
}
func TestCloseRacesRegistration(t *testing.T) {
	f := setup(t)
	launched := make(chan struct{})
	m := newMock()
	f.r.launch = func(Request) (child, error) { close(launched); return m, nil }
	q := f.next("open")
	res := make(chan error, 1)
	go func() { _, e := f.r.control(context.Background(), q); res <- e }()
	<-launched
	if f.must("status").Projects[q.ProjectID].State != "opening" {
		t.Fatal("start was treated as ready")
	}
	f.must("close")
	close(m.reg)
	if e := <-res; e == nil {
		t.Fatal("revoked registration succeeded")
	}
}
func TestSequencingAndRestart(t *testing.T) {
	f := setup(t)
	q := f.next("heartbeat")
	if _, e := f.r.control(context.Background(), q); e != nil {
		t.Fatal(e)
	}
	for _, mut := range []func(*Request){func(r *Request) { r.Revision++ }, func(r *Request) { r.RequestID = "new" }, func(r *Request) { r.Boot = "stale"; r.Revision++; r.RequestID = "fresh" }} {
		s := q
		mut(&s)
		if _, e := f.r.control(context.Background(), s); e != errStale {
			t.Fatal(e)
		}
	}
	dir := t.TempDir()
	if e := attachEpoch(f.r, dir); e != nil {
		t.Fatal(e)
	}
	f.q.Boot = "boot-b"
	f.must("reset")
	if _, e := f.r.control(context.Background(), Request{Boot: "boot-a", Action: "reset", Revision: 999, RequestID: "late"}); e != errStale {
		t.Fatal(e)
	}
	restarted := newRunner(f.r.store)
	if e := attachEpoch(restarted, dir); e != nil {
		t.Fatal(e)
	}
	if s, e := restarted.control(context.Background(), Request{Action: "status"}); e != nil || s.Enabled || s.Boot != "" {
		t.Fatal(s, e)
	}
	q = f.q
	for _, s := range []Request{q, {Action: "reset", Boot: "older", RequestID: "old", Revision: 1}} {
		if _, e := restarted.control(context.Background(), s); e != errStale {
			t.Fatal(e)
		}
	}
}
func TestPolicyEndpoints(t *testing.T) {
	for _, s := range []string{"127.0.0.1:80", "0.1.2.3:99", "224.0.0.1:80", "169.254.169.254:80", "[::1]:80", "10.0.0.1:0", "10.0.0.1:080", "example.org:80", "100.64.0.1:80", "192.0.2.1:80", "255.255.255.255:80"} {
		if validEndpoint(s, false) {
			t.Errorf("accepted %s", s)
		}
	}
	if !validEndpoint("10.80.1.2:8080", false) {
		t.Fatal("private site not accepted")
	}
	f := setup(t)
	f.q.Target = "127.0.0.2:8080"
	if _, e := f.r.control(context.Background(), f.next("open")); e != errPolicy {
		t.Fatal(e)
	}
	if _, e := f.r.control(context.Background(), f.next("probe")); e != errPolicy {
		t.Fatal(e)
	}
}
func TestHTTPValidationAndRedaction(t *testing.T) {
	f := setup(t)
	h := handler(f.r)
	send := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/control", strings.NewReader(body)))
		return w
	}
	for _, raw := range []string{`{"action":"status","action":"enable"}`, `{"Action":"status"}`, `{"action":"status","unknown":true}`, `{"action":"status"} {}`, strings.Repeat("x", maxFile+1)} {
		w := send(raw)
		if w.Code < 400 {
			t.Fatal(w.Body.String())
		}
	}
	q := f.next("open")
	q.Domain = "*.no"
	b, _ := json.Marshal(q)
	w := send(string(b))
	if w.Code != 400 || bytes.Contains(w.Body.Bytes(), []byte(q.Token)) || strings.Contains(w.Body.String(), "CERTIFICATE") {
		t.Fatal(w.Code)
	}
	if w = send(`{"action":"status"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"projects":{}`) {
		t.Fatal(w.Body.String())
	}
}

// A synthetic frpc-shaped child. No real executable, socket or relay is used.
func TestSyntheticChild(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "synthetic-frpc" {
		return
	}
	p := os.Args[len(os.Args)-1]
	b, e := os.ReadFile(p)
	if e != nil {
		os.Exit(2)
	}
	g := regexp.MustCompile(`(?m)^name = "([a-z0-9-]+)"$`).FindSubmatch(b)
	if len(g) != 2 {
		os.Exit(3)
	}
	for _, file := range []string{p, filepath.Join(filepath.Dir(p), "ca.pem")} {
		fi, e := os.Stat(file)
		if e != nil || fi.Mode().Perm() != 0600 {
			os.Exit(4)
		}
	}
	fmt.Printf("2026-01-01 [I] [client/control.go:172] [id] [%s] start proxy success\n", g[1])
	for {
		time.Sleep(time.Minute)
	}
}
func TestProcessRegistrationAndKill(t *testing.T) {
	f := setup(t)
	d := t.TempDir()
	var children []child
	var peers []*os.File
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	f.r.launch = func(r Request) (child, error) {
		fds, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if e != nil {
			return nil, e
		}
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
		peer := os.NewFile(uintptr(fds[0]), "synthetic-peer")
		remote := os.NewFile(uintptr(fds[1]), "synthetic-stream")
		defer remote.Close()
		peers = append(peers, peer)
		t.Cleanup(func() { peer.Close() })
		c, e := spawnFRPC(r, d, func(file string) *exec.Cmd {
			cmd := exec.Command(exe, "-test.run=^TestSyntheticChild$", "--", "synthetic-frpc", file)
			cmd.ExtraFiles = []*os.File{remote}
			return cmd
		})
		if e == nil {
			children = append(children, c)
		}
		return c, e
	}
	f.must("open")
	f.q.ProjectID = "two"
	f.q.Domain = "two.dev.example"
	f.must("open")
	f.must("close")
	select {
	case <-children[1].done():
	case <-time.After(2 * time.Second):
		t.Fatal("project still alive")
	}
	var buf [1]byte
	if n, e := peers[1].Read(buf[:]); n != 0 || e != io.EOF {
		t.Fatal("closed project's stream did not receive EOF", n, e)
	}
	if _, e := peers[0].Write([]byte{1}); e != nil {
		t.Fatal("other project's stream closed", e)
	}
	select {
	case <-children[0].done():
		t.Fatal("other project killed")
	default:
	}
	f.must("disable")
	select {
	case <-children[0].done():
	case <-time.After(2 * time.Second):
		t.Fatal("disable failed")
	}
	entries, e := os.ReadDir(d)
	if e != nil || len(entries) != 0 {
		t.Fatal("temp directory not cleaned", e)
	}
}
func TestRegistrationDoesNotTrustStartup(t *testing.T) {
	count := 0
	watchRegistration(strings.NewReader("[dev-1] start proxy success\n[I] [proxy] [dev-2] start proxy success\n[I] [proxy] login to server success\n"), "dev-1", func() { count++ }, func() {})
	if count != 0 {
		t.Fatal("false registration")
	}
}
