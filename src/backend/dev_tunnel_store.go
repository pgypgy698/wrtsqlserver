package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

const tunnelAAD = "opernwrtdocker/dev-tunnels/store/v1"

type tunnelProject struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Domain          string `json:"domain"`
	Target          string `json:"target"`
	DurationMinutes int    `json:"durationMinutes"`
}

type tunnelConfig struct {
	Server   string          `json:"server"`
	Token    string          `json:"token"`
	Projects []tunnelProject `json:"projects"`
}

// tunnelPrivateDir checks a single child of the application-owned data directory.
// Reads never create, chmod or follow symlinks; writes create with owner-only access.
func tunnelPrivateDir(dir string, create bool) error {
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("invalid private directory")
	}
	return nil
}

// tunnelPrivateRead rejects non-private, nonregular and oversized entries without changing permissions.
func tunnelPrivateRead(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > limit {
		return nil, errors.New("invalid private file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errors.New("private file changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("private file too large")
	}
	return b, err
}

// tunnelCipher obtains the independent key. Publish a new, fully synced key without replacing one.
func tunnelCipher(dir string, create bool) (cipher.AEAD, error) {
	path := filepath.Join(dir, "store.key")
	key, err := tunnelPrivateRead(path, 32)
	if errors.Is(err, os.ErrNotExist) && create {
		if _, e := os.Lstat(filepath.Join(dir, "store.enc")); !errors.Is(e, os.ErrNotExist) {
			return nil, errors.New("missing key for existing tunnel store")
		}
		key = make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return nil, err
		}
		var tmp string
		tmp, err = tunnelTemp(dir, key)
		if err == nil {
			defer os.Remove(tmp)
			err = os.Link(tmp, path)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("invalid tunnel key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// tunnelTemp writes and flushes a private file; caller publishes it atomically.
func tunnelTemp(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return "", err
	}
	_, w := f.Write(data)
	err = errors.Join(w, f.Sync(), f.Close())
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// loadTunnelConfig is side-effect-free on legacy installations and fails closed on corruption.
func loadTunnelConfig(dir string) (tunnelConfig, error) {
	var cfg tunnelConfig
	err := tunnelPrivateDir(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	b, err := tunnelPrivateRead(filepath.Join(dir, "store.enc"), 512<<10)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	a, err := tunnelCipher(dir, false)
	if err != nil {
		return cfg, err
	}
	if len(b) < a.NonceSize() {
		return cfg, errors.New("truncated tunnel store")
	}
	plain, err := a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], []byte(tunnelAAD))
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(plain, &cfg)
	return cfg, err
}

// saveTunnelConfig commits only tunnel metadata. Enabled/open state is never persisted.
func saveTunnelConfig(dir string, cfg tunnelConfig) error {
	if err := tunnelPrivateDir(dir, true); err != nil {
		return err
	}
	a, err := tunnelCipher(dir, true)
	if err != nil {
		return err
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	tmp, err := tunnelTemp(dir, a.Seal(nonce, nonce, b, []byte(tunnelAAD)))
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err = os.Rename(tmp, filepath.Join(dir, "store.enc")); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
