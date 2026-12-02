package devtunnel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const SocketPath = runtimeDir + "/control.sock"

var errStartup = errors.New("runner startup failed")

func replyError(w http.ResponseWriter, code int, err error) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
func handler(r *runner) http.Handler {
	slots := make(chan struct{}, 48)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if req.URL.Path != "/control" || req.URL.RawQuery != "" {
			replyError(w, 404, errInvalid)
			return
		}
		if req.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			replyError(w, 405, errInvalid)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			replyError(w, 429, errBusy)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, maxFile))
		if e != nil {
			replyError(w, 413, errInvalid)
			return
		}
		var q Request
		if parseJSON(raw, &q) != nil {
			replyError(w, 400, errInvalid)
			return
		}
		s, e := r.control(req.Context(), q)
		if e != nil {
			code := 409
			switch e {
			case errInvalid:
				code = 400
			case errPolicy, errDisabled, errLease:
				code = 403
			case errBusy:
				code = 429
			case errProcess, errProbe:
				code = 502
			case errStopped:
				code = 503
			}
			replyError(w, code, e)
			return
		}
		_ = json.NewEncoder(w).Encode(s)
	})
}

type epoch struct {
	Boot     string `json:"boot"`
	Revision int64  `json:"revision"`
}

func attachEpoch(r *runner, dir string) error {
	path := filepath.Join(dir, "epoch.json")
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		b, e := boundedFile(path)
		var last epoch
		if e != nil || parseJSON(b, &last) != nil || !validID(last.Boot) || last.Revision <= 0 {
			return errStartup
		}
		r.resetRev = last.Revision
		r.retired[last.Boot] = true
	}
	r.persist = func(boot string, rev int64) error {
		f, e := os.CreateTemp(dir, ".epoch-*")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		e = json.NewEncoder(f).Encode(epoch{boot, rev})
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil || ce != nil || os.Rename(f.Name(), path) != nil {
			return errStartup
		}
		d, e := os.Open(dir)
		if e != nil {
			return e
		}
		defer d.Close()
		return d.Sync()
	}
	return nil
}

// Serve listens only on the fixed local socket. The runtime directory must be
// owned by the runner UID and not writable by its group or others. API peers
// need directory traversal and membership in the socket's group (mode 0660).
func Serve(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return errStartup
	}
	if e := os.MkdirAll(runtimeDir, 0750); e != nil {
		return errStartup
	}
	fi, e := os.Lstat(runtimeDir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || int(fi.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errStartup
	}
	lock, e := os.OpenFile(filepath.Join(runtimeDir, "runner.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return errStartup
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errStartup
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	entries, e := os.ReadDir(runtimeDir)
	if e != nil {
		return errStartup
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "child-") {
			if os.RemoveAll(filepath.Join(runtimeDir, entry.Name())) != nil {
				return errStartup
			}
		}
	}
	if fi, e = os.Lstat(SocketPath); e == nil {
		if fi.Mode()&os.ModeSocket == 0 || os.Remove(SocketPath) != nil {
			return errStartup
		}
	} else if !os.IsNotExist(e) {
		return errStartup
	}
	r := newRunner(policyStore{dir: policyDir})
	// LAN-only sessions do not need frpc; opens remain fail-closed on mismatch.
	if checkVersion() != nil {
		r.launch = func(Request) (child, error) { return nil, errProcess }
	}
	if e = attachEpoch(r, runtimeDir); e != nil {
		return errStartup
	}
	ln, e := net.ListenUnix("unix", &net.UnixAddr{Name: SocketPath, Net: "unix"})
	if e != nil {
		return errStartup
	}
	defer ln.Close()
	if os.Chmod(SocketPath, 0660) != nil {
		return errStartup
	}
	lifetime, stop := context.WithCancel(ctx)
	defer stop()
	defer r.shutdown()
	go r.watch(lifetime)
	srv := &http.Server{Handler: handler(r), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10}
	go func() { <-lifetime.Done(); _ = srv.Close() }()
	if e = srv.Serve(ln); e != nil && !errors.Is(e, http.ErrServerClosed) {
		return errStartup
	}
	return nil
}
