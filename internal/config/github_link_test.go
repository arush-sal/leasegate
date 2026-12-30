package config

import "testing"

func TestGithubLinkValidation(t *testing.T) {
	var c Config
	c.Env = EnvProduction
	if errs := c.validateGithubLink(); len(errs) != 0 {
		t.Fatal(errs)
	}
	c.GithubLink.ClientSecret = "secret"
	if len(c.validateGithubLink()) == 0 {
		t.Fatal("partial configuration accepted")
	}
	c.GithubLink.ClientID = "id"
	if len(c.validateGithubLink()) != 0 {
		t.Fatal("complete configuration refused")
	}
	c.GithubLink.Endpoint = "http://127.0.0.1:1234"
	if len(c.validateGithubLink()) == 0 {
		t.Fatal("production override accepted")
	}
	c.Env = EnvDev
	if len(c.validateGithubLink()) != 0 {
		t.Fatal("dev loopback refused")
	}
	c.GithubLink.Endpoint = "http://user:secret@127.0.0.1:1234" //nolint:gosec // G101: test input; validation must reject userinfo
	if len(c.validateGithubLink()) == 0 {
		t.Fatal("userinfo accepted")
	}
}

func TestLoadGithubLinkClient(t *testing.T) {
	for _, tc := range []struct {
		name               string
		vars               map[string]string
		wantError, enabled bool
	}{
		{name: "disabled", vars: map[string]string{}},
		{name: "partial", vars: map[string]string{"LEASEGATE_GITHUB_LINK_CLIENT_SECRET": "secret"}, wantError: true},
		{name: "enabled", vars: map[string]string{"LEASEGATE_GITHUB_LINK_CLIENT_ID": "id", "LEASEGATE_GITHUB_LINK_CLIENT_SECRET": "secret", "LEASEGATE_PUBLIC_URL": "https://leasegate.test"}, enabled: true},
		{name: "no public URL", vars: map[string]string{"LEASEGATE_GITHUB_LINK_CLIENT_ID": "id", "LEASEGATE_GITHUB_LINK_CLIENT_SECRET": "secret"}, wantError: true},
		{name: "relative public URL", vars: map[string]string{"LEASEGATE_GITHUB_LINK_CLIENT_ID": "id", "LEASEGATE_GITHUB_LINK_CLIENT_SECRET": "secret", "LEASEGATE_PUBLIC_URL": "relative"}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := LoadGitHubLink(func(k string) string { return tc.vars[k] })
			if (err != nil) != tc.wantError || (c != nil) != tc.enabled {
				t.Fatalf("enabled=%v err=%v", c != nil, err)
			}
		})
	}
}
