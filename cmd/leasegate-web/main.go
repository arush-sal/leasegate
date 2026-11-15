// Command leasegate-web serves the standalone Vite bundle (leasegate-web image). It reuses
// internal/httpserver for headers, cache rules and SPA fallback; the ingress routes /api, /auth
// and /health to the backend, so the API routes this handler also carries are never reached.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/arush-sal/leasegate/internal/httpserver"
)

// Set via -ldflags "-X main.version=... -X main.commit=... -X main.policyDigest=...".
var (
	version      = "dev"
	commit       = "none"
	policyDigest = "none"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("leasegate-web", flag.ContinueOnError)
	fl.SetOutput(stderr)
	addr := fl.String("addr", ":8080", "listen address")
	dir := fl.String("dir", "/web", "directory containing the built bundle (index.html)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if fl.Arg(0) == "version" {
		fmt.Fprintf(stdout, "leasegate-web %s commit=%s policy=%s ui=standalone\n", version, commit, policyDigest)
		return 0
	}
	if _, err := os.Stat(*dir + "/index.html"); err != nil {
		fmt.Fprintf(stderr, "leasegate-web: %v\n", err)
		return 1
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           httpserver.New(httpserver.Config{Version: version, Commit: commit, UIMode: "standalone-web", UI: os.DirFS(*dir)}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	fmt.Fprintf(stdout, "leasegate-web: serving %s on %s\n", *dir, *addr)
	select {
	case err := <-errc:
		fmt.Fprintf(stderr, "leasegate-web: %v\n", err)
		return 1
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return 1
	}
	return 0
}
