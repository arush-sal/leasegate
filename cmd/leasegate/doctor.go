package main

import (
	"fmt"
	"io"
)

// doctor is a stub owned by W3; it fails closed until implemented.
func doctor(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "leasegate doctor: not implemented")
	return 1
}
