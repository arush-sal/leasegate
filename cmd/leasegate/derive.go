package main

import (
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
	"github.com/arush-sal/leasegate/internal/providers/github"
)

// deriveParents gives IAM, EKS and GitHub edges, which are requestable before
// they exist, their canonical parents from the key grammar (guard.DerivedParents).
func deriveParents(edgeKey string) ([]string, bool) {
	if p, ok := awsiam.DeriveParents(edgeKey); ok {
		return p, true
	}
	if p, ok := eks.DeriveParents(edgeKey); ok {
		return p, true
	}
	return github.DeriveParents(edgeKey)
}
