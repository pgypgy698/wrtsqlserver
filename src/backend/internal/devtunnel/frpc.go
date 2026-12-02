package devtunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const binary = "/usr/local/bin/frpc"
const runtimeDir = "/run/dev-tunnel"
const FRPVersion = "0.65.0"

var errProcess = errors.New("proxy registration failed")
var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validDomain(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, e := netip.ParseAddr(s); e == nil {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}
func validCredentials(r Request) bool {
	if len(r.Token) == 0 || len(r.Token) > 4096 || strings.Contains(r.Token, "{{") || len(r.CAPem) > 32768 {
		return false
	}
	for _, c := range r.Token {
		if c < 33 || c > 126 {
			return false
		}
	}
	data := bytes.TrimSpace([]byte(r.CAPem))
	if len(data) == 0 {
		return false
	}
	for len(data) > 0 {
		if !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return false
		}
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return false
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.IsCA {
			return false
		}
		data = bytes.TrimSpace(rest)
	}
	return true
}

type child interface {
	ready() <-chan struct{}
	done() <-chan struct{}
	stop()
}
type launcher func(Request) (child, error)
type frpcChild struct {
	registered chan struct{}
	ended      chan struct{}
	cmd        *exec.Cmd
}

func (c *frpcChild) ready() <-chan struct{} { return c.registered }
func (c *frpcChild) done() <-chan struct{}  { return c.ended }
func (c *frpcChild) stop()                  { _ = c.cmd.Process.Kill() }
func tomlString(s string) string            { b, _ := json.Marshal(s); return string(b) }
func config(r Request, name, ca string) string {
	srv := netip.MustParseAddrPort(r.Server)
	text := fmt.Sprintf(`serverAddr = %s
serverPort = %d
loginFailExit = true
auth.method = "token"
auth.token = %s
transport.protocol = "tcp"
transport.tls.enable = true
transport.tls.disableCustomTLSFirstByte = true
transport.tls.serverName = "relay.internal"
transport.tls.trustedCaFile = %s
log.to = "console"
log.level = "info"
log.disablePrintColor = true
`, tomlString(srv.Addr().String()), srv.Port(), tomlString(r.Token), tomlString(ca))
	target := netip.MustParseAddrPort(r.Target)
	return text + fmt.Sprintf(`[[proxies]]
name = %s
type = "http"
localIP = %s
localPort = %d
customDomains = [%s]
`, tomlString(name), tomlString(target.Addr().String()), target.Port(), tomlString(r.Domain))
}

// Registration is the v0.65.0 positive StartProxy response, not successful
// exec/login or 'proxy added'. Never forward or retain the log stream.
func watchRegistration(reader io.Reader, name string, onReady, onInvalid func()) {
	s := bufio.NewScanner(reader)
	s.Buffer(make([]byte, 4096), 64<<10)
	marked := false
	for s.Scan() {
		line := s.Text()
		match := strings.HasSuffix(line, " ["+name+"] start proxy success") && strings.Contains(line, "[client/control.go:")
		if !marked && strings.Contains(line, " [I] [") && match {
			marked = true
			onReady()
			continue
		}
		if marked && (strings.Contains(line, "try to connect to server") || strings.Contains(line, "control writer is closing") || strings.Contains(line, "control reader is closing") || strings.Contains(line, "reconnect to server") || strings.Contains(line, "login to server success")) {
			onInvalid()
			return
		}
	}
	onInvalid()
}
func startFRPC(r Request) (child, error) {
	return spawnFRPC(r, runtimeDir, func(file string) *exec.Cmd { return exec.Command(binary, "-c", file) })
}
func spawnFRPC(r Request, dir string, command func(string) *exec.Cmd) (child, error) {
	d, e := os.MkdirTemp(dir, "child-")
	if e != nil {
		return nil, errProcess
	}
	cleanup := sync.OnceFunc(func() { _ = os.RemoveAll(d) })
	ok := false
	defer func() {
		if !ok {
			cleanup()
		}
	}()
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return nil, errProcess
	}
	name := "dev-" + hex.EncodeToString(nonce[:])
	ca := filepath.Join(d, "ca.pem")
	conf := filepath.Join(d, "frpc.toml")
	if os.WriteFile(ca, []byte(r.CAPem), 0600) != nil || os.WriteFile(conf, []byte(config(r, name, ca)), 0600) != nil {
		return nil, errProcess
	}
	cmd := command(conf)
	cmd.Env = []string{"LANG=C"}
	cmd.Dir = d
	parentDeath(cmd)
	rd, wr, e := os.Pipe()
	if e != nil {
		return nil, errProcess
	}
	cmd.Stdout = wr
	cmd.Stderr = io.Discard
	c := &frpcChild{make(chan struct{}), make(chan struct{}), cmd}
	if e = cmd.Start(); e != nil {
		rd.Close()
		wr.Close()
		return nil, errProcess
	}
	wr.Close()
	ok = true
	go func() {
		defer rd.Close()
		watchRegistration(rd, name, func() { _ = os.Remove(conf); close(c.registered) }, c.stop)
	}()
	go func() { _ = cmd.Wait(); cleanup(); close(c.ended) }()
	return c, nil
}
func checkVersion() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--version")
	cmd.Env = []string{"LANG=C"}
	cmd.Stderr = io.Discard
	r, e := cmd.StdoutPipe()
	if e != nil || cmd.Start() != nil {
		return errProcess
	}
	b, e := io.ReadAll(io.LimitReader(r, 128))
	_ = r.Close()
	if cmd.Wait() != nil || e != nil || strings.TrimSpace(string(b)) != FRPVersion {
		return errors.New("frpc version mismatch: expected " + strconv.Quote(FRPVersion))
	}
	return nil
}
