package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// v1.2.4. Read only these explicitly named blobs, without checkout, fetch or access to deployment data.
const legacyCommit = "59af3fbaa5ae3908deac96a9549725bb36cf7e94"

func legacyBlob(t *testing.T, path string) []byte {
	t.Helper()
	cmd := exec.Command("git", "--no-replace-objects", "cat-file", "blob", legacyCommit+":"+path)
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=", "GIT_TERMINAL_PROMPT=0")
	b, err := cmd.Output()
	if err != nil {
		t.Skipf("pinned v1.2.4 %s not available locally: %v", path, err)
	}
	return b
}

func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

// Compile the real old writer/reader, not the current Store under a different name.
// The tiny CLI deals only in fixture JSON on stdin/stdout and a caller-owned data directory.
func legacyCodec(t *testing.T) func(string, string, Config) Config {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"store.go", "model.go"} {
		writeFixture(t, filepath.Join(dir, name), legacyBlob(t, "src/backend/"+name))
	}
	writeFixture(t, filepath.Join(dir, "fixture.go"), []byte(`package main
import ("os"; "encoding/json")
func main() {
 s,e:=newStore(os.Args[2]); if e!=nil {panic(e)}
 if os.Args[1]=="write" { var c Config; if e=json.NewDecoder(os.Stdin).Decode(&c);e!=nil {panic(e)}; if e=s.Save(c);e!=nil {panic(e)} }
 c,e:=s.Load(); if e!=nil {panic(e)}; if e=json.NewEncoder(os.Stdout).Encode(c);e!=nil {panic(e)}
}`))
	bin := filepath.Join(dir, "old-codec")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, "fixture.go", "model.go", "store.go")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOENV=off", "GOFLAGS=", "GOWORK=off", "GO111MODULE=off", "GOPROXY=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build v1.2.4 store: %v: %s", err, b)
	}
	return func(action, data string, cfg Config) Config {
		t.Helper()
		input, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, action, data)
		cmd.Stdin = bytes.NewReader(input)
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("v1.2.4 %s: %v, %s", action, err, b)
		}
		var got Config
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
}

// Run just the historical OpenWrt data functions. No top-level deploy commands, common.sh,
// Docker, chown, host trust checks or system sync; real copy, comparison and rename on temp files.
func legacyPairUpdater(t *testing.T, root string) func(action string, reject bool) {
	t.Helper()
	source := string(legacyBlob(t, "src/deploy/relay-update.sh"))
	script := `set -eu
umask 077
RELAY=$1; TX=$RELAY/transaction
fail() { printf '%s\n' "$*" >&2; exit 9; }
private_dir() { test -d "$1" && test ! -L "$1"; }
private_file() { test -f "$1" && test ! -L "$1"; }
new_dir() { mkdir -m 700 "$1"; }
safe_path() { case "$1" in "$RELAY"/*) test ! -L "$1";; *) exit 10;; esac; }
sync() { :; }; chown() { :; }
`
	for _, fn := range []string{"validate_data", "mark", "backup_pair", "restore_pair"} {
		start := strings.Index(source, "\n"+fn+"() {")
		if start < 0 {
			t.Fatalf("v1.2.4 missing %s", fn)
		}
		end := strings.Index(source[start:], "\n}\n")
		if end < 0 {
			t.Fatalf("unterminated %s", fn)
		}
		script += source[start : start+end+3]
	}
	script += `case "$2" in backup_pair) backup_pair;; restore_pair) restore_pair;; validate_data) validate_data "$RELAY/data";; esac`
	path := filepath.Join(root, "fixture.sh")
	writeFixture(t, path, []byte(script))
	return func(action string, reject bool) {
		t.Helper()
		cmd := exec.Command("/bin/sh", path, root, action)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
		b, err := cmd.CombinedOutput()
		if reject {
			if err == nil || !strings.Contains(string(b), "unrecognized data file: "+filepath.Join(root, "data/dev-tunnels")) {
				t.Fatalf("expected v1.2.4 updater to reject dev-tunnels; got %v, %s", err, b)
			}
		} else if err != nil {
			t.Fatalf("v1.2.4 %s: %v, %s", action, err, b)
		}
	}
}

func TestTunnelLegacyPairUpgradeRollback(t *testing.T) {
	codec := legacyCodec(t)
	root := t.TempDir()
	updater := legacyPairUpdater(t, root)
	original, data, tx := t.TempDir(), filepath.Join(root, "data"), filepath.Join(root, "transaction")
	for _, dir := range []string{data, tx} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	// Disabled mapping: startup validates all fields but cannot bind or probe anything.
	old := Config{Proxies: []Proxy{{ID: "p1", Name: "fixture", Host: "127.0.0.1", Port: 1, Username: "fixture", Password: "test-only"}},
		Mappings: []Mapping{{ID: "m1", Name: "legacy db", ListenHost: "127.0.0.1", ListenPort: 23306, TargetHost: "db.invalid", TargetPort: 3306,
			ProxyID: "p1", Enabled: false, MaxConnections: 3, AllowedCIDRs: []string{"127.0.0.1/32"}}}}
	if !reflect.DeepEqual(codec("write", original, old), old) {
		t.Fatal("old writer fixture mismatch")
	}
	pair := []string{"secret.key", "config.enc"}
	for _, name := range pair {
		writeFixture(t, filepath.Join(data, name), continuityFile(t, original, name))
	}
	updater("backup_pair", false)
	app, _ := continuityApp(t, data, "")
	if !reflect.DeepEqual(app.cfg, old) {
		t.Fatal("current app did not load old schema")
	}
	c, csrf := loginTest(t, app)
	tunnelPost(t, app, c, csrf, "save-server", map[string]string{"server": "192.0.2.14:7000", "token": "fixture-token"}, 200)
	for _, name := range pair {
		if !bytes.Equal(continuityFile(t, original, name), continuityFile(t, data, name)) {
			t.Fatalf("tunnel draft modified old %s", name)
		}
	}
	updater("validate_data", true)
	// Force a new serialization via the current CRUD API: an old reader must understand it too.
	candidate := cloneConfig(old)
	candidate.Mappings[0].Name = "post-upgrade edit"
	m := candidate.Mappings[0]
	body, err := json.Marshal(mappingInput{Name: m.Name, ListenHost: m.ListenHost, ListenPort: m.ListenPort, TargetHost: m.TargetHost,
		TargetPort: m.TargetPort, ProxyID: m.ProxyID, Enabled: m.Enabled, MaxConnections: m.MaxConnections, AllowedCIDRs: m.AllowedCIDRs})
	if err != nil {
		t.Fatal(err)
	}
	if res := requestAPI(app, "PUT", "/api/mappings/"+m.ID, string(body), c, csrf); res.Code != 200 {
		t.Fatalf("current mapping edit: %d, %s", res.Code, res.Body.String())
	}
	app.Close()
	if !reflect.DeepEqual(codec("read", data, Config{}), candidate) {
		t.Fatal("old reader rejected current mapping update")
	}
	updater("restore_pair", false)
	if !reflect.DeepEqual(codec("read", data, Config{}), old) || !reflect.DeepEqual(codec("read", filepath.Join(tx, "failed-data"), Config{}), candidate) {
		t.Fatal("restored/displaced configuration identities do not match")
	}
	for _, name := range pair {
		if !bytes.Equal(continuityFile(t, original, name), continuityFile(t, data, name)) {
			t.Fatalf("restore did not recover original %s", name)
		}
	}
	if _, err := os.Lstat(filepath.Join(data, "dev-tunnels")); !os.IsNotExist(err) {
		t.Fatal("old active layout should have no candidate sidecar", err)
	}
	draft, err := loadTunnelConfig(filepath.Join(tx, "failed-data", "dev-tunnels"))
	if err != nil || draft.Token != "fixture-token" {
		t.Fatalf("candidate tunnel draft was not retained: %v", err)
	}
}
