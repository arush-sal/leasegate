package configuration_test

import (
	"context"
	"encoding/json"
	"github.com/arush-sal/leasegate/internal/policy"
	"github.com/arush-sal/leasegate/policies"
	"os"
	"testing"
	"time"
)

func TestChannelMappings(t *testing.T) {
	b, err := os.ReadFile("../../fixtures/allow/configuration/identity_map/input.json")
	if err != nil {
		t.Fatal(err)
	}
	var in policy.Input
	if err := json.Unmarshal(b, &in); err != nil {
		t.Fatal(err)
	}
	e, err := policy.Load(context.Background(), policies.Bundle, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"slack", "jira"} {
		in.Resource.Provider = p
		d := e.Evaluate(context.Background(), policy.EntrypointConfiguration, in)
		if !d.Allow {
			t.Errorf("%s denied: %+v", p, d)
		}
	}
}

func TestChannelMappingsRequireAdminAndReason(t *testing.T) {
	b, err := os.ReadFile("../../fixtures/allow/configuration/identity_map/input.json")
	if err != nil {
		t.Fatal(err)
	}
	e, err := policy.Load(context.Background(), policies.Bundle, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range []string{"slack", "jira"} {
		for _, test := range []string{"auditor", "no_reason"} {
			var in policy.Input
			if err := json.Unmarshal(b, &in); err != nil {
				t.Fatal(err)
			}
			in.Resource.Provider = provider
			if test == "auditor" {
				in.Actor.Roles = []string{"auditor"}
			} else {
				in.Reason = ""
			}
			if d := e.Evaluate(context.Background(), policy.EntrypointConfiguration, in); d.Allow {
				t.Fatalf("%s %s mapping allowed", provider, test)
			}
		}
	}
}
