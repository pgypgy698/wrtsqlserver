package main

import (
	"context"
	"crypto/sha256"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// ubuntuLab creates an entirely private project with inert Ubuntu updater inputs, returning its root.
func ubuntuLab(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"data/updater/run", "data/relay", "data/redis"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range map[string]string{"fixture-owner": "go-ubuntu-tunnel-snapshot-test", "compose.json": "{}", "data/ubuntu.vars": "", "data/redis/sentinel": "unrelated-data"} {
		writeFixture(t, filepath.Join(root, name), []byte(value))
	}
	return root
}

// ubuntuPhase invokes a deny-by-default Python fixture driving the actual Ubuntu Adapter on root.
func ubuntuPhase(t *testing.T, root, mode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "../deploy/tests/ubuntu_tunnel_snapshot_fixture.py", root, mode)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Ubuntu %s: %v: %s", mode, err, out)
	}
}

// ubuntuTree fingerprints each artifact and verifies private perms BEFORE a reader can repair them.
func ubuntuTree(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	result := map[string][32]byte{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if info.Mode().Perm() != 0700 {
				t.Fatalf("nonprivate directory %s", rel)
			}
			return nil
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("nonprivate/nonregular artifact %s", rel)
		}
		result[rel] = sha256.Sum256(continuityFile(t, root, rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// ubuntuDraft returns phase-specific data for semantic decryption checks; none are operator values.
func ubuntuDraft(stage string) tunnelConfig {
	return tunnelConfig{Server: "192.0.2.1:7000", Token: "fixture-token-" + stage,
		Projects: []tunnelProject{{ID: "fixture-project", Name: stage, Domain: "fixture.invalid", Target: draftTarget, DurationMinutes: 30}}}
}

// ubuntuWriteDraft writes/updates the real encrypted draft and rotates CA and leaf under data.
func ubuntuWriteDraft(t *testing.T, data, stage string) {
	t.Helper()
	dir := filepath.Join(data, "dev-tunnels")
	if err := saveTunnelConfig(dir, ubuntuDraft(stage)); err != nil {
		t.Fatal(err)
	}
	if err := tunnelGenerateCerts(filepath.Join(dir, "certs")); err != nil {
		t.Fatal(err)
	}
}

// ubuntuAssertDraft verifies the independent AES key, decrypted fields, CA/leaf keys, trust and hostname.
func ubuntuAssertDraft(t *testing.T, dir, stage string, tree map[string][32]byte) {
	t.Helper()
	if stage == "" {
		if _, err := os.Lstat(filepath.Join(dir, "dev-tunnels")); !os.IsNotExist(err) || len(tree) != 2 {
			t.Fatal("legacy snapshot acquired new tunnel state")
		}
		return
	}
	for _, name := range []string{"secret.key", "config.enc", "dev-tunnels/store.enc", "dev-tunnels/store.key", "dev-tunnels/certs/authority.v1"} {
		if _, ok := tree[name]; !ok || len(tree) != 5 {
			t.Fatalf("incomplete or unexpected snapshot contents: %s", name)
		}
	}
	if tree["secret.key"] == tree["dev-tunnels/store.key"] {
		t.Fatal("mapping and tunnel key must be independent")
	}
	tunnelDir := filepath.Join(dir, "dev-tunnels")
	got, err := loadTunnelConfig(tunnelDir)
	if err != nil || !reflect.DeepEqual(got, ubuntuDraft(stage)) {
		t.Fatal("tunnel store did not decrypt to expected draft", err)
	}
	if _, err := tunnelUsablePKI(filepath.Join(tunnelDir, "certs")); err != nil {
		t.Fatal("restored/displaced certificate authority invalid", err)
	}
}

// TestUbuntuTunnelSnapshotRollback exercises both a v1.2.4-only layout and a subsequent nested snapshot.
func TestUbuntuTunnelSnapshotRollback(t *testing.T) {
	codec := legacyCodec(t)
	for _, initial := range []string{"legacy", "existing-tunnels"} {
		t.Run(initial, func(t *testing.T) {
			root := ubuntuLab(t)
			data, tx := filepath.Join(root, "data/relay"), filepath.Join(root, "data/updater/transaction")
			old := Config{Proxies: []Proxy{{ID: "p", Name: "fixture", Host: "127.0.0.1", Port: 1}},
				Mappings: []Mapping{{ID: "m", ProxyID: "p", Name: "before", ListenHost: "127.0.0.1", ListenPort: 15432,
					TargetHost: "db.invalid", TargetPort: 5432, MaxConnections: 3, AllowedCIDRs: []string{"127.0.0.1/32"}}}}
			codec("write", data, old)
			stage := ""
			if initial == "existing-tunnels" {
				stage = "before"
				ubuntuWriteDraft(t, data, stage)
			}
			before := ubuntuTree(t, data)
			ubuntuAssertDraft(t, data, stage, before)
			ubuntuPhase(t, root, "apply")
			backup := filepath.Join(tx, "data")
			if !reflect.DeepEqual(ubuntuTree(t, backup), before) || !reflect.DeepEqual(ubuntuTree(t, data), before) {
				t.Fatal("apply did not preserve and snapshot full original data")
			}
			store, err := newStore(data)
			if err != nil {
				t.Fatal(err)
			}
			updated, err := store.Load()
			if err != nil || !reflect.DeepEqual(updated, old) {
				t.Fatal("candidate could not open legacy configuration", err)
			}
			updated.Mappings[0].Name = "after"
			if err := store.Save(updated); err != nil {
				t.Fatal(err)
			}
			ubuntuWriteDraft(t, data, "after")
			after := ubuntuTree(t, data)
			if before["config.enc"] == after["config.enc"] || before["secret.key"] != after["secret.key"] || (stage != "" &&
				(before["dev-tunnels/certs/authority.v1"] == after["dev-tunnels/certs/authority.v1"] || before["dev-tunnels/store.enc"] == after["dev-tunnels/store.enc"] || before["dev-tunnels/store.key"] != after["dev-tunnels/store.key"])) {
				t.Fatal("unexpected mutation or failure to replace candidate artifacts")
			}
			ubuntuPhase(t, root, "rollback")
			for _, check := range []struct {
				dir, stage string
				want       map[string][32]byte
				cfg        Config
			}{{data, stage, before, old}, {backup, stage, before, old}, {filepath.Join(tx, "displaced-data"), "after", after, updated}} {
				tree := ubuntuTree(t, check.dir)
				if !reflect.DeepEqual(tree, check.want) || !reflect.DeepEqual(codec("read", check.dir, Config{}), check.cfg) {
					t.Fatal("restored/retained snapshot identity or mapping readback mismatch", filepath.Base(check.dir))
				}
				ubuntuAssertDraft(t, check.dir, check.stage, tree)
			}
			if string(continuityFile(t, root, "data/redis/sentinel")) != "unrelated-data" {
				t.Fatal("touched unrelated Redis fixture")
			}
		})
	}
}
