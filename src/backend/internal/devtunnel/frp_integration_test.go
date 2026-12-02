//go:build frp_integration

package devtunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run with FRP_TEST_BIN_DIR=<temporary frp v0.65.0 bin dir> go test
// -tags=frp_integration -run '^TestRealFRPRegistration$' ./internal/devtunnel.
// No config, credentials, hostnames or targets are accepted from the caller.
func TestRealFRPRegistration(t *testing.T) {
	dir := os.Getenv("FRP_TEST_BIN_DIR")
	if !filepath.IsAbs(dir) {
		t.Fatal("set FRP_TEST_BIN_DIR to the absolute temporary binary directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, name := range []string{"frpc", "frps"} {
		cmd := exec.CommandContext(ctx, filepath.Join(dir, name), "--version")
		cmd.Env = []string{"LANG=C"}
		b, e := cmd.Output()
		if e != nil || strings.TrimSpace(string(b)) != FRPVersion {
			t.Fatalf("%s must be v%s", name, FRPVersion)
		}
	}
	temp := t.TempDir()
	cert, key, ca := testRelayCertificate(t, temp)
	var random [24]byte
	if _, e := rand.Read(random[:]); e != nil {
		t.Fatal(e)
	}
	token := hex.EncodeToString(random[:])
	// Hold both reservations until both ports are selected so they are distinct.
	reserve := func() *net.TCPListener {
		l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	a, b := reserve(), reserve()
	control := a.Addr().String()
	edge := b.Addr().String()
	configFile := filepath.Join(temp, "frps.toml")
	config := fmt.Sprintf(`bindAddr = "127.0.0.1"
bindPort = %d
proxyBindAddr = "127.0.0.1"
vhostHTTPPort = %d
transport.tls.force = true
transport.tls.certFile = %s
transport.tls.keyFile = %s
auth.method = "token"
auth.token = %s
log.to = "console"
`, a.Addr().(*net.TCPAddr).Port, b.Addr().(*net.TCPAddr).Port, tomlString(cert), tomlString(key), tomlString(token))
	if e := os.WriteFile(configFile, []byte(config), 0600); e != nil {
		t.Fatal(e)
	}
	a.Close()
	b.Close()
	srv := exec.CommandContext(ctx, filepath.Join(dir, "frps"), "-c", configFile)
	srv.Env = []string{"LANG=C"}
	srv.Dir = temp
	if e := srv.Start(); e != nil {
		t.Fatal(e)
	}
	finished := make(chan struct{})
	go func() { _ = srv.Wait(); close(finished) }()
	defer func() { _ = srv.Process.Kill(); <-finished }()
	wait := time.NewTimer(3 * time.Second)
	defer wait.Stop()
	for {
		conn, e := net.DialTimeout("tcp4", control, 100*time.Millisecond)
		if e == nil {
			conn.Close()
			break
		}
		select {
		case <-finished:
			t.Fatal("frps exited before listening")
		case <-wait.C:
			t.Fatal("frps did not listen on loopback")
		case <-time.After(20 * time.Millisecond):
		}
	}
	domain := "fixture.test"
	const prefix = "stream-start\n"
	const marker = "ephemeral-backend-response"
	backClosed := make(chan struct{})
	back := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != domain {
			http.Error(w, "wrong host", 400)
			return
		}
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, prefix)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
			close(backClosed)
			return
		}
		io.WriteString(w, marker)
	}))
	if !back.Listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
		t.Fatal("backend must be loopback")
	}
	back.Start()
	defer back.Close()
	f := setup(t)
	f.q.Server = control
	f.q.Target = back.Listener.Addr().String()
	setTestPolicy(t, f, control, f.q.Target)
	f.q.Token = token
	f.q.CAPem = ca
	f.q.Domain = domain
	var proc child
	f.r.launch = func(q Request) (child, error) {
		c, e := spawnFRPC(q, temp, func(conf string) *exec.Cmd { return exec.CommandContext(ctx, filepath.Join(dir, "frpc"), "-c", conf) })
		proc = c
		return c, e
	}
	defer func() {
		if proc != nil {
			proc.stop()
			<-proc.done()
		}
	}()
	s := f.must("open")
	if s.Projects[f.q.ProjectID].State != "open" {
		t.Fatal("frpc did not register")
	}
	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	cl := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) *http.Response {
		rq, e := http.NewRequestWithContext(ctx, "GET", "http://"+edge+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		rq.Host = domain
		resp, e := cl.Do(rq)
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			t.Fatalf("vhost returned %d", resp.StatusCode)
		}
		return resp
	}
	resp := get("/check")
	body, e := io.ReadAll(io.LimitReader(resp.Body, 1024))
	resp.Body.Close()
	if e != nil || string(body) != marker {
		t.Fatal("wrong backend response")
	}
	stream := get("/stream")
	defer stream.Body.Close()
	buf := make([]byte, len(prefix))
	if _, e = io.ReadFull(stream.Body, buf); e != nil || string(buf) != prefix {
		t.Fatal("stream did not open")
	}
	f.must("close")
	ended := make(chan error, 1)
	go func() { _, e := stream.Body.Read(make([]byte, 1)); ended <- e }()
	select {
	case e := <-ended:
		if e == nil {
			t.Fatal("stream still usable")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client stream survived close")
	}
	select {
	case <-backClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("backend stream survived close")
	}
	if ctx.Err() != nil {
		t.Fatal("test deadline, not close, interrupted stream")
	}
}
func testRelayCertificate(t *testing.T, dir string) (certFile, keyFile, caPEM string) {
	t.Helper()
	ca, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	if e != nil {
		t.Fatal(e)
	}
	end := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter, DNSNames: []string{"relay.internal"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, end, root, &leaf.PublicKey, ca)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalECPrivateKey(leaf)
	if e != nil {
		t.Fatal(e)
	}
	write := func(name, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	return write("relay.crt", "CERTIFICATE", der), write("relay.key", "EC PRIVATE KEY", keyDER), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}
