package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"

	"opernwrtdocker/backend/internal/devtunnel"
)

const tunnelSocket = "/run/relay-updater/dev-tunnel/control.sock"

type tunnelIPC func(context.Context, devtunnel.Request) (devtunnel.Status, error)

var errTunnelIPC = errors.New("tunnel runner unavailable")

type tunnelRejection int

func (r tunnelRejection) Error() string { return "tunnel runner rejected the operation" }

// unixTunnelIPC uses only the fixed socket, never HTTP proxies, redirects or automatic retries.
func unixTunnelIPC(path string) tunnelIPC {
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, q devtunnel.Request) (devtunnel.Status, error) {
		var s devtunnel.Status
		raw, err := json.Marshal(q)
		if err != nil {
			return s, errTunnelIPC
		}
		req, err := http.NewRequestWithContext(ctx, "POST", "http://runner/control", bytes.NewReader(raw))
		if err != nil {
			return s, errTunnelIPC
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return s, errTunnelIPC
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return s, tunnelRejection(res.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, (128<<10)+1))
		if err != nil || len(b) > 128<<10 {
			return s, errTunnelIPC
		}
		var wire struct {
			Enabled, Isolated *bool
			Targets           *[]string
			Projects          *map[string]devtunnel.ProjectStatus
		}
		if json.Unmarshal(b, &wire) != nil || wire.Enabled == nil || wire.Isolated == nil || wire.Targets == nil || wire.Projects == nil || json.Unmarshal(b, &s) != nil {
			return s, errTunnelIPC
		}
		return s, nil
	}
}
