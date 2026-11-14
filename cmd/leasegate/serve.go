package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/arush-sal/leasegate/internal/httpserver"
	"github.com/arush-sal/leasegate/internal/webui"
)

func serve(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("serve", flag.ContinueOnError)
	fl.SetOutput(stderr)
	addr := fl.String("addr", ":8080", "listen address")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	ui, _ := webui.FS()
	srv := &http.Server{
		Addr:              *addr,
		Handler:           httpserver.New(httpserver.Config{Version: version, Commit: commit, UIMode: uiMode, UI: ui}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	fmt.Fprintf(stdout, "leasegate serve: listening on %s ui=%s\n", *addr, uiMode)
	select {
	case err := <-errc:
		fmt.Fprintf(stderr, "leasegate serve: %v\n", err)
		return 1
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "leasegate serve: shutdown: %v\n", err)
		return 1
	}
	return 0
}
