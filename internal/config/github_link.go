package config

import (
	"errors"
	"fmt"
	"net/url"
	"reflect"

	"github.com/arush-sal/leasegate/internal/auth/githublink"
)

func (c Config) validateGithubLink() []error {
	g := c.GithubLink
	if g.ClientID == "" && g.ClientSecret == "" && g.AuthEndpoint == "" && g.Endpoint == "" {
		return nil
	}
	var errs []error
	if g.ClientID == "" || g.ClientSecret == "" {
		errs = append(errs, errors.New("LEASEGATE_GITHUB_LINK_CLIENT_ID and LEASEGATE_GITHUB_LINK_CLIENT_SECRET are both required"))
	}
	for name, endpoint := range map[string]string{"AUTH_ENDPOINT": g.AuthEndpoint, "ENDPOINT": g.Endpoint} {
		if endpoint == "" {
			continue
		}
		u, err := url.Parse(endpoint)
		if err != nil || c.Env != EnvDev || !loopback(u) || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			errs = append(errs, fmt.Errorf("LEASEGATE_GITHUB_LINK_%s: requires a dev loopback URL without credentials, query or fragment", name))
		}
	}
	return errs
}

// GitHubLinkClient returns the configured narrow OAuth client; partial
// configuration always fails closed. No client means linking is disabled.
func (c Config) GitHubLinkClient() (githublink.Linker, error) {
	if err := errors.Join(c.validateGithubLink()...); err != nil {
		return nil, err
	}
	if c.GithubLink.ClientID == "" {
		return nil, nil
	}
	if u := c.PublicURL; u == nil || !u.IsAbs() || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || (c.Env != EnvDev && u.Scheme != "https") {
		return nil, errors.New("LEASEGATE_PUBLIC_URL: required for GitHub linking")
	}
	redirect := *c.PublicURL
	redirect.Path = "/"
	redirect.RawPath = ""
	redirect.RawQuery = "github_link=callback"
	redirect.Fragment = ""
	return githublink.New(c.GithubLink.ClientID, c.GithubLink.ClientSecret, redirect.String(), c.GithubLink.AuthEndpoint, c.GithubLink.Endpoint, nil), nil
}

// LoadGitHubLink loads only link configuration for the API constructor. The
// command's existing config.Load validates these same environment variables;
// this keeps wiring within Workstream B's ownership, without cmd changes.
func LoadGitHubLink(getenv func(string) string) (githublink.Linker, error) {
	c := defaults()
	var errs []error
	load(reflect.ValueOf(&c.GithubLink).Elem(), "LEASEGATE_GITHUB_LINK", getenv, &errs)
	if env := getenv("LEASEGATE_ENV"); env != "" {
		c.Env = env
	}
	public, err := lookup("LEASEGATE_PUBLIC_URL", getenv)
	if err != nil {
		return nil, err
	}
	if public != "" {
		c.PublicURL, err = url.Parse(public)
		if err != nil {
			return nil, errors.New("LEASEGATE_PUBLIC_URL: invalid URL")
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return c.GitHubLinkClient()
}
