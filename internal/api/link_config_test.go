package api_test

import (
	"net/http"
	"testing"

	"github.com/arush-sal/leasegate/internal/api"
	"github.com/arush-sal/leasegate/internal/auth/githublink"
	"github.com/arush-sal/leasegate/internal/domain"
)

type stubLinker struct{ githublink.Linker }

// /me says which accounts can be linked, and linking something the deployment has not
// configured answers NOT_CONFIGURED rather than looking like a provider outage.
func TestLinkableFollowsConfig(t *testing.T) {
	for name, c := range map[string]struct {
		client        githublink.Linker
		providers     []string
		slack         bool
		github, linkS bool
	}{
		"nothing":             {nil, nil, false, false, false},
		"client, no provider": {stubLinker{}, []string{"aws"}, false, false, false},
		"provider, no client": {nil, []string{"github"}, false, false, false},
		"all":                 {stubLinker{}, []string{"github"}, true, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFakeSessions()
			d := unitDeps(s)
			d.GitHubLink, d.EnabledProviders = c.client, c.providers
			d.AdminConfig.Channels = api.ChannelsState{Slack: c.slack}
			cl := client{t: t, h: publicHandler(d), cookie: s.add(principal(domain.RoleRequester))}
			l, _ := cl.get("/api/v1/me").json(t)["linkable"].(map[string]any)
			if l["github"] != c.github || l["slack"] != c.linkS {
				t.Fatalf("linkable = %v", l)
			}
			want := func(r resp) {
				t.Helper()
				if r.Code != http.StatusServiceUnavailable || r.errCode(t) != "NOT_CONFIGURED" {
					t.Errorf("got %d %s", r.Code, r.Body)
				}
			}
			if !c.github {
				want(cl.get("/api/v1/github/link/authorize"))
				want(cl.post("/api/v1/github/link/complete", `{"code":"c","state":"s"}`))
			}
			if !c.linkS {
				want(cl.get("/api/v1/channels/slack/link/start"))
			}
		})
	}
}
