package main

import (
	"reflect"
	"testing"

	"github.com/arush-sal/leasegate/internal/config"
)

func TestEnabledProviders(t *testing.T) {
	var aws config.Config
	aws.Providers.AWS.Enabled = true
	mock := config.Config{}
	mock.Providers.Mode = config.ProvidersMock
	none := aws
	none.Providers.Mode = config.ProvidersNone
	none.Providers.Github.Enabled = true
	none.Providers.EKS.Enabled = true
	fake := config.Config{}
	fake.Providers.Mode = config.ProvidersFake
	for name, c := range map[string]struct {
		cfg  config.Config
		want []string
	}{
		"nothing":     {config.Config{}, []string{}},
		"mock only":   {mock, []string{"mock"}},
		"real, none":  {none, []string{"aws", "eks", "github"}},
		"fake covers": {fake, []string{"mock", "aws", "eks", "github"}},
	} {
		if got := enabledProviders(c.cfg); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", name, got, c.want)
		}
	}
}
