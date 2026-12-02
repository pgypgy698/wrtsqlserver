//go:build !linux

package devtunnel

import "os/exec"

// Serve refuses production startup outside Linux; portable for synthetic tests.
func parentDeath(cmd *exec.Cmd) {}
