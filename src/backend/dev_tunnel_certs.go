package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// One 0600 atomic bundle prevents partially published CA/leaf pairs during rotation.
// Only the CA certificate is sent to the runner. Never serialize this struct in an API response.
type tunnelPKI struct{ CA, CAKey, Leaf, LeafKey string }

const tunnelBundleName = "authority.v1"
const tunnelTLSName = "relay.internal"

func tunnelCertSerial() (*big.Int, error) {
	n, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if e == nil {
		n.Add(n, big.NewInt(1))
	}
	return n, e
}
func tunnelPEM(typ string, b []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}))
}
func tunnelGenerateCerts(dir string) error {
	if e := tunnelPrivateDir(dir, true); e != nil {
		return e
	}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	caSerial, e := tunnelCertSerial()
	if e != nil {
		return e
	}
	serial, e := tunnelCertSerial()
	if e != nil {
		return e
	}
	now := time.Now().UTC().Truncate(time.Second)
	start := now.Add(-5 * time.Minute)
	ca := &x509.Certificate{SerialNumber: caSerial, Subject: pkix.Name{CommonName: "Dev Tunnel Private CA"}, NotBefore: start, NotAfter: now.AddDate(20, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: tunnelTLSName}, DNSNames: []string{tunnelTLSName}, NotBefore: start, NotAfter: now.AddDate(1, 0, 0), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	rootDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		return e
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if e != nil {
		return e
	}
	caBytes, e := x509.MarshalPKCS8PrivateKey(caKey)
	if e != nil {
		return e
	}
	keyBytes, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		return e
	}
	b := tunnelPKI{tunnelPEM("CERTIFICATE", rootDER), tunnelPEM("PRIVATE KEY", caBytes), tunnelPEM("CERTIFICATE", leafDER), tunnelPEM("PRIVATE KEY", keyBytes)}
	if _, _, e = b.validate(); e != nil {
		return e
	}
	data, e := json.Marshal(b)
	if e != nil {
		return e
	}
	tmp, e := tunnelTemp(dir, data)
	if e != nil {
		return e
	}
	defer os.Remove(tmp)
	if e = os.Rename(tmp, filepath.Join(dir, tunnelBundleName)); e != nil {
		return e
	}
	f, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func (b tunnelPKI) validate() (*x509.Certificate, *x509.Certificate, error) {
	invalid := errors.New("invalid private tunnel authority")
	c, e := tls.X509KeyPair([]byte(b.CA), []byte(b.CAKey))
	if e != nil {
		return nil, nil, invalid
	}
	l, e := tls.X509KeyPair([]byte(b.Leaf), []byte(b.LeafKey))
	if e != nil {
		return nil, nil, invalid
	}
	root, e := x509.ParseCertificate(c.Certificate[0])
	if e != nil {
		return nil, nil, invalid
	}
	leaf, e := x509.ParseCertificate(l.Certificate[0])
	if e != nil {
		return nil, nil, invalid
	}
	if !root.IsCA || root.CheckSignatureFrom(root) != nil || leaf.IsCA || leaf.CheckSignatureFrom(root) != nil || leaf.VerifyHostname(tunnelTLSName) != nil || bytes.Equal(root.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
		return nil, nil, invalid
	}
	return root, leaf, nil
}
func tunnelLoadPKI(dir string) (tunnelPKI, error) {
	var b tunnelPKI
	if e := tunnelPrivateDir(dir, false); e != nil {
		return b, e
	}
	data, e := tunnelPrivateRead(filepath.Join(dir, tunnelBundleName), 32768)
	if e != nil {
		return b, e
	}
	e = json.Unmarshal(data, &b)
	return b, e
}
func tunnelCertStatus(dir string) (string, error) {
	b, e := tunnelLoadPKI(dir)
	if errors.Is(e, os.ErrNotExist) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	_, l, e := b.validate()
	if e != nil {
		return "", e
	}
	return l.NotAfter.UTC().Format(time.RFC3339), nil
}
func tunnelUsablePKI(dir string) (tunnelPKI, error) {
	b, e := tunnelLoadPKI(dir)
	if e != nil {
		return tunnelPKI{}, e
	}
	root, leaf, e := b.validate()
	if e != nil {
		return tunnelPKI{}, e
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	_, e = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: tunnelTLSName})
	if e != nil {
		return tunnelPKI{}, errors.New("private tunnel certificate is not valid now")
	}
	return b, nil
}
func tunnelExportCerts(dir string) (map[string]string, error) {
	b, e := tunnelUsablePKI(dir)
	if e != nil {
		return nil, e
	}
	return map[string]string{"serverCert": b.Leaf, "serverKey": b.LeafKey, "caCert": b.CA}, nil
}
func tunnelCAPem(dir string) (string, error) { b, e := tunnelUsablePKI(dir); return b.CA, e }
