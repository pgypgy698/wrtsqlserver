//go:build tunnel_ui_acceptance && darwin

package devtunnel

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Only compiled into a Darwin test executable, never into a runner binary.
func TestLocalBrowserRunner(t *testing.T) {
	dir := os.Getenv("TUNNEL_UI_TMP")
	if dir == "" {
		t.Skip("launched only by the browser acceptance fixture")
	}
	control, target := os.Getenv("TUNNEL_UI_CONTROL"), os.Getenv("TUNNEL_UI_TARGET")
	for _, addr := range []string{control, target} {
		a, e := netip.ParseAddrPort(addr)
		if e != nil || a.Addr() != netip.MustParseAddr("127.0.0.1") || a.Port() == 0 {
			t.Fatal("non-fixture endpoint")
		}
	}
	data := []byte(fmt.Sprintf(`{"server":%q,"targets":[%q]}`, control, target))
	if err := os.WriteFile(filepath.Join(dir, "policy.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteVerifiedProof(dir, data, time.Now().Add(9*time.Minute)); err != nil {
		t.Fatal(err)
	}
	r := newRunner(policyStore{dir: dir, allowLoopback: true})
	if err := attachEpoch(r, dir); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	r.launch = func(q Request) (child, error) {
		return spawnFRPC(q, dir, func(conf string) *exec.Cmd { return exec.CommandContext(ctx, filepath.Join(dir, "frpc"), "-c", conf) })
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go r.watch(ctx)
	defer r.shutdown()
	srv := http.Server{Handler: handler(r), ReadHeaderTimeout: 2 * time.Second, IdleTimeout: 3 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		t.Fatal(err)
	}
}
