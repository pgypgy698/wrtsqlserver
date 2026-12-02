package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDevTunnelLocalAuthority(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	if exp, e := tunnelCertStatus(dir); e != nil || exp != "" {
		t.Fatalf("fresh status: %v", e)
	}
	if e := tunnelGenerateCerts(dir); e != nil {
		t.Fatal(e)
	}
	b, e := tunnelLoadPKI(dir)
	if e != nil {
		t.Fatal(e)
	}
	root, leaf, e := b.validate()
	if e != nil {
		t.Fatal(e)
	}
	if root.NotAfter.Before(time.Now().AddDate(19, 0, 0)) || leaf.NotAfter.After(time.Now().AddDate(2, 0, 0)) || leaf.VerifyHostname("example.invalid") == nil {
		t.Fatal("invalid TLS identity or validity")
	}
	out, e := tunnelExportCerts(dir)
	if e != nil || len(out) != 3 || out["serverKey"] != b.LeafKey || out["caCert"] != b.CA {
		t.Fatal("export contract")
	}
	for _, v := range out {
		if v == b.CAKey {
			t.Fatal("signing key escaped")
		}
	}
	if e = tunnelGenerateCerts(dir); e != nil {
		t.Fatal(e)
	}
	if ca, e := tunnelCAPem(dir); e != nil || ca == b.CA {
		t.Fatal("rotation failed")
	}
	if e = os.Chmod(filepath.Join(dir, tunnelBundleName), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = tunnelCAPem(dir); e == nil {
		t.Fatal("insecure permissions accepted")
	}
}
