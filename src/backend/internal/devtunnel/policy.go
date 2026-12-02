package devtunnel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const policyDir = "/policy"
const maxFile = 64 << 10

var errPolicy = errors.New("isolation proof unavailable")

type policy struct {
	Server  string   `json:"server"`
	Targets []string `json:"targets"`
}
type proof struct {
	SHA256    string `json:"sha256"`
	ExpiresAt int64  `json:"expiresAt"`
}

type policyStore struct {
	dir           string
	allowLoopback bool
}

func parseJSON(raw []byte, dst any) error {
	// All inputs are flat objects (only targets is an array). Reject duplicate
	// fields and case-folded aliases rather than accepting ambiguous policy.
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, e := dec.Token()
	if e != nil || tok != json.Delim('{') {
		return errPolicy
	}
	keys := map[string]bool{}
	for dec.More() {
		k, e := dec.Token()
		if e != nil {
			return errPolicy
		}
		key, ok := k.(string)
		if !ok || keys[key] {
			return errPolicy
		}
		keys[key] = true
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return errPolicy
		}
	}
	var canon map[string]json.RawMessage
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return errPolicy
	}
	b, e := json.Marshal(dst)
	if e != nil || json.Unmarshal(b, &canon) != nil {
		return errPolicy
	}
	for k := range keys {
		if _, ok := canon[k]; !ok {
			return errPolicy
		}
	}
	return nil
}

var denied = func() []netip.Prefix {
	var result []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		result = append(result, netip.MustParsePrefix(s))
	}
	return result
}()

func validEndpoint(s string, testLoopback bool) bool {
	ap, e := netip.ParseAddrPort(s)
	if e != nil || ap.String() != s || !ap.Addr().Is4() || ap.Port() == 0 {
		return false
	}
	ip := ap.Addr()
	if ip.IsLoopback() {
		return testLoopback
	}
	if !ip.IsGlobalUnicast() {
		return false
	}
	for _, p := range denied {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
func boundedFile(path string) ([]byte, error) {
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return nil, errPolicy
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errPolicy
	}
	defer f.Close()
	fi2, e := f.Stat()
	if e != nil || !os.SameFile(fi, fi2) {
		return nil, errPolicy
	}
	b, e := io.ReadAll(io.LimitReader(f, maxFile+1))
	if e != nil || len(b) > maxFile {
		return nil, errPolicy
	}
	return b, nil
}
func (s policyStore) load(now time.Time) (policy, int64, error) {
	var p policy
	var v proof
	b, e := boundedFile(filepath.Join(s.dir, "policy.json"))
	var wire struct {
		Server  *string  `json:"server"`
		Targets []string `json:"targets"`
	}
	if e != nil || parseJSON(b, &wire) != nil || wire.Server == nil {
		return policy{}, 0, errPolicy
	}
	p = policy{Server: *wire.Server, Targets: wire.Targets}
	if (p.Server != "" && !validServerSpec(p.Server, s.allowLoopback)) || len(p.Targets) == 0 || len(p.Targets) > 256 {
		return policy{}, 0, errPolicy
	}
	seen := map[string]bool{}
	for _, t := range p.Targets {
		if !validEndpoint(t, s.allowLoopback) || seen[t] {
			return policy{}, 0, errPolicy
		}
		seen[t] = true
	}
	raw, e := boundedFile(filepath.Join(s.dir, "verified.json"))
	h := sha256.Sum256(b)
	if e != nil || parseJSON(raw, &v) != nil || v.SHA256 != hex.EncodeToString(h[:]) || v.ExpiresAt <= now.Unix() {
		return policy{}, 0, errPolicy
	}
	return p, v.ExpiresAt, nil
}

// validServerSpec accepts a pinned IPv4:port or "*:port" (any public IPv4 on that port).
func validServerSpec(s string, testLoopback bool) bool {
	if strings.HasPrefix(s, "*:") {
		port, e := strconv.Atoi(s[2:])
		return e == nil && port >= 1 && port <= 65535 && port != 6379 && port != 16379 && port != 18080 && s == "*:"+strconv.Itoa(port)
	}
	return validEndpoint(s, testLoopback)
}

func (p policy) permits(server, target string) bool {
	if server == "" || !p.permitsTarget(target) {
		return false
	}
	if strings.HasPrefix(p.Server, "*:") {
		ap, e := netip.ParseAddrPort(server)
		return e == nil && validEndpoint(server, false) && "*:"+strconv.Itoa(int(ap.Port())) == p.Server
	}
	return server == p.Server
}
func (p policy) permitsTarget(target string) bool {
	for _, t := range p.Targets {
		if t == target {
			return true
		}
	}
	return false
}

// WriteVerifiedProof is host-side only. Pass the exact policy bytes checked by
// the host isolation verifier, NOT a later re-read. The runner never calls it.
func WriteVerifiedProof(dir string, verifiedPolicy []byte, expiresAt time.Time) error {
	h := sha256.Sum256(verifiedPolicy)
	b, e := json.Marshal(proof{hex.EncodeToString(h[:]), expiresAt.Unix()})
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".proof-*")
	if e != nil {
		return e
	}
	if e = f.Chmod(0644); e != nil {
		f.Close()
		os.Remove(f.Name())
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(f.Name(), filepath.Join(dir, "verified.json")); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
