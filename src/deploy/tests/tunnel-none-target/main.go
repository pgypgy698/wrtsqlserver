// Fixed synthetic targets for tunnel-none-acceptance.py. Standard library only.
package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	x := os.Args[1:]
	if len(x) == 1 && x[0] == "ui" {
		// Unix-only ingress, one immutable upstream, no proxy-form, upgrades or redirects to arbitrary destinations.
		u := &url.URL{Scheme: "http", Host: "127.0.0.1:18080"}
		proxy := httputil.NewSingleHostReverseProxy(u)
		proxy.Transport = &http.Transport{Proxy: nil, MaxConnsPerHost: 8, ResponseHeaderTimeout: 12 * time.Second}
		l, e := net.Listen("unix", "/handoff/admin.sock")
		if e != nil {
			os.Exit(1)
		}
		if os.Chmod("/handoff/admin.sock", 0600) != nil {
			os.Exit(1)
		}
		s := &http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, MaxHeaderBytes: 16 << 10, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Method != "GET" && r.Method != "POST" && r.Method != "HEAD") || r.URL.IsAbs() || !strings.HasPrefix(r.URL.Path, "/") || strings.HasPrefix(r.URL.Path, "//") || r.Header.Get("Upgrade") != "" {
				http.Error(w, "not supported", 403)
				return
			}
			// Never represent browser-proxy requests as direct loopback for key exports.
			r.Header.Set("Forwarded", "by=fixture-ui")
			proxy.ServeHTTP(w, r)
		})}
		if s.Serve(l) != nil {
			os.Exit(1)
		}
		return
	}
	if len(x) != 1 || (x[0] != "a" && x[0] != "b") {
		os.Exit(2)
	}
	name, addr := x[0], "10.231.87.3:8101"
	if name == "b" {
		addr = "10.231.87.4:8102"
	}
	nonce := make(chan struct{}, 8)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			http.Error(w, "method", 405)
			return
		}
		switch r.URL.Path {
		case "/identity":
			fmt.Fprintf(w, "target-%s", name)
		case "/stream":
			select {
			case nonce <- struct{}{}:
				defer func() { <-nonce }()
			default:
				http.Error(w, "limit", 429)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; i < 400; i++ {
				if _, e := fmt.Fprintf(w, "%s:%06d\n", name, i); e != nil {
					return
				}
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(250 * time.Millisecond):
				}
			}
		default:
			http.NotFound(w, r)
		}
	})
	s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 2 * time.Second, WriteTimeout: 101 * time.Second, MaxHeaderBytes: 8192}
	if s.ListenAndServe() != nil {
		os.Exit(1)
	}
}
