// Package policies embeds the known-good LeaseGate Rego bundle (spec 7.4).
//
// Only production policy and data are embedded; tests/ and fixtures/ are not.
package policies

import "embed"

// Bundle holds leasegate/**/*.rego and data/*.json.
//
//go:embed all:leasegate all:data
var Bundle embed.FS
