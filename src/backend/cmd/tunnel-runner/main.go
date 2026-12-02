package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"opernwrtdocker/backend/internal/devtunnel"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if devtunnel.Serve(ctx) != nil {
		fmt.Fprintln(os.Stderr, "tunnel runner unavailable")
		os.Exit(1)
	}
}
