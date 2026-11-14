// Command leasegate is the single LeaseGate binary: serve | worker | migrate | doctor | version.
// Phase 0 skeleton: only `version` is real; other subcommands are owned by later workstreams.
package main

import (
	"fmt"
	"io"
	"os"
)

// Set via -ldflags "-X main.version=... -X main.commit=... -X main.policyDigest=...".
var (
	version      = "dev"
	commit       = "none"
	policyDigest = "none"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: leasegate <serve|worker|migrate|doctor|version>")
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "leasegate %s commit=%s policy=%s ui=%s\n", version, commit, policyDigest, uiMode)
		return 0
	case "serve":
		return serve(args[1:], stdout, stderr)
	case "worker", "migrate", "doctor":
		fmt.Fprintf(stderr, "leasegate %s: not implemented in Phase 0\n", args[0])
		return 1
	default:
		fmt.Fprintf(stderr, "leasegate: unknown subcommand %q\n", args[0])
		return 2
	}
}
