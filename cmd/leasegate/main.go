// Command leasegate is the single LeaseGate binary: serve | worker | migrate | doctor | version.
// Phase 0 skeleton: only `version` is real; other subcommands are owned by later workstreams.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
)

// Set via -ldflags "-X main.version=... -X main.commit=... -X main.policyDigest=...".
// policyDigest is only the build's expected value (scripts/policy-digest.sh); the digest
// reported is always computed from the embedded bundle, and a mismatch is fatal.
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
		digest, err := policy.Digest(policies.Bundle)
		if err != nil {
			fmt.Fprintf(stderr, "leasegate: %v\n", err)
			return 1
		}
		if policyDigest != "none" && policyDigest != digest {
			fmt.Fprintf(stderr, "leasegate: embedded policy digest %s != build digest %s\n", digest, policyDigest)
			return 1
		}
		fmt.Fprintf(stdout, "leasegate %s commit=%s policy=%s ui=%s\n", version, commit, digest, uiMode)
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
