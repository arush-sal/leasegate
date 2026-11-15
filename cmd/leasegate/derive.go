package main

import (
	"github.com/arush-sal/leasegate/internal/providers/awsiam"
	"github.com/arush-sal/leasegate/internal/providers/eks"
)

// deriveParents gives IAM and EKS edges, which are requestable before they
// exist, their canonical parents from the key grammar (guard.DerivedParents).
func deriveParents(edgeKey string) ([]string, bool) {
	if p, ok := awsiam.DeriveParents(edgeKey); ok {
		return p, true
	}
	return eks.DeriveParents(edgeKey)
}
