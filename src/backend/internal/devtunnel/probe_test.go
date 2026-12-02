package devtunnel

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setTestPolicy(t *testing.T, f *fixture, server string, target string) {
	t.Helper()
	b, e := json.Marshal(policy{Server: server, Targets: []string{target}})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(f.r.store.dir, "policy.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	if e = WriteVerifiedProof(f.r.store.dir, b, f.now.Add(time.Minute)); e != nil {
		t.Fatal(e)
	}
}
func targetRequest(f *fixture) Request {
	q := f.next("probe")
	return Request{Action: q.Action, Boot: q.Boot, Revision: q.Revision, RequestID: q.RequestID, Target: q.Target}
}
func TestLANOnlyProbeConnectClose(t *testing.T) {
	f := setup(t)
	ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(4 * time.Second))
	f.q.Target = ln.Addr().String()
	setTestPolicy(t, f, "", f.q.Target)
	if s := f.must("status"); !s.Isolated || s.Enabled {
		t.Fatal(s)
	}
	for _, action := range []string{"open", "enable"} {
		q := f.next(action)
		q.Server = ""
		if _, e := f.r.control(context.Background(), q); e != errPolicy {
			t.Fatalf("%s: %v", action, e)
		}
	}
	s, e := f.r.control(context.Background(), targetRequest(f))
	if e != nil || s.Enabled || len(s.Projects) != 0 {
		t.Fatal(s, e)
	}
	c, e := ln.AcceptTCP()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, e := c.Read(b[:]); n != 0 || e != io.EOF {
		t.Fatalf("probe sent bytes or left socket open: %d, %v", n, e)
	}
	ln.Close()
	if _, e = f.r.control(context.Background(), targetRequest(f)); e != errProbe {
		t.Fatalf("closed target: %v", e)
	}
}
func TestProbeGuardsBeforeDial(t *testing.T) {
	for _, tc := range []string{"missing", "wrong endpoint", "relay", "token", "ca", "boot", "proof", "lease"} {
		t.Run(tc, func(t *testing.T) {
			f := setup(t)
			q := targetRequest(f)
			switch tc {
			case "missing":
				q.Target = ""
			case "wrong endpoint":
				q.Target = "127.0.0.1:8081"
			case "relay":
				q.Server = f.q.Server
			case "token":
				q.Token = "synthetic"
			case "ca":
				q.CAPem = "synthetic"
			case "boot":
				q.Boot = "previous"
			case "proof":
				if e := WriteVerifiedProof(f.r.store.dir, []byte(fakePolicy), f.now); e != nil {
					t.Fatal(e)
				}
			case "lease":
				f.now = f.now.Add(lease)
			}
			f.r.probe = func(context.Context, string) error { t.Fatal("unauthorized dial"); return nil }
			if _, e := f.r.control(context.Background(), q); e == nil {
				t.Fatal("unexpected success")
			}
		})
	}
}
func TestInFlightProbeRevocation(t *testing.T) {
	for _, mode := range []string{"disable", "proof expires", "target removed"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t)
			f.must("disable")
			start := make(chan struct{})
			f.r.probe = func(ctx context.Context, target string) error {
				d, ok := ctx.Deadline()
				if !ok || time.Until(d) > 3*time.Second || target != "127.0.0.1:8080" {
					t.Error("wrong probe destination or deadline")
				}
				close(start)
				<-ctx.Done()
				return ctx.Err()
			}
			q := targetRequest(f)
			result := make(chan error, 1)
			go func() { _, e := f.r.control(context.Background(), q); result <- e }()
			<-start
			switch mode {
			case "disable":
				f.must("disable")
			case "proof expires":
				if e := WriteVerifiedProof(f.r.store.dir, []byte(fakePolicy), f.now); e != nil {
					t.Fatal(e)
				}
				f.must("status")
			case "target removed":
				setTestPolicy(t, f, "", "127.0.0.1:8081")
				f.must("status")
			}
			select {
			case e := <-result:
				if e == nil {
					t.Fatal("revoked probe succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("probe not cancelled")
			}
		})
	}
}
func TestPinnedOpenConfig(t *testing.T) {
	f := setup(t)
	q := f.q
	q.Token = `test-"\\-<&`
	s := config(q, "site", "/fake/ca.pem")
	for _, expect := range []string{`serverAddr = "127.0.0.1"`, `serverPort = 7000`, `transport.tls.enable = true`, `transport.tls.serverName = "relay.internal"`, `transport.tls.trustedCaFile = "/fake/ca.pem"`, `auth.token = ` + tomlString(q.Token), `type = "http"`, `localIP = "127.0.0.1"`, `localPort = 8080`, `customDomains = ["one.dev.example"]`} {
		if !strings.Contains(s, expect) {
			t.Fatalf("missing config field %s", expect)
		}
	}
}
func TestExitedBeforeRegistration(t *testing.T) {
	f := setup(t)
	m := newMock()
	m.stop()
	f.r.launch = func(Request) (child, error) { return m, nil }
	if _, e := f.r.control(context.Background(), f.next("open")); e != errProcess {
		t.Fatal(e)
	}
	if len(f.must("status").Projects) != 0 {
		t.Fatal("ghost registration")
	}
}
