package main

import (
	"fmt"
	"io"
)

// migrate is a stub owned by W3; it fails closed until implemented.
func migrate(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "leasegate migrate: not implemented")
	return 1
}
