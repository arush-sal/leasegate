package main

import (
	"fmt"
	"io"
)

// worker is a stub owned by W3; it fails closed until implemented.
func worker(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "leasegate worker: not implemented")
	return 1
}
