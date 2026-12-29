package oauthconfig_test

import (
	"net/url"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/providers"
)

func TestNewGitLabClient(t *testing.T) {
	secret := writeSecretFile(t, "s3cret\n")
	valid := oauthconfig.GitLabClientSettings{Name: "corp", URL: "https://gitlab.example.com", ClientID: "app", ClientSecretFile: secret}

	client, err := oauthconfig.NewGitLabClient(valid)
	require.NoError(t, err)
	require.Equal(t, "corp", client.Name)
	require.Equal(t, "GitLab", client.DisplayName)
	provider, err := client.NewProvider("https://manager.example.test/connect/corp/callback")
	require.NoError(t, err)
	require.Equal(t, "app", provider.(providers.OAuthClientProvider).OAuthClientID())
	authorizationURL, err := url.Parse(provider.AuthorizationURL("state", "challenge", "S256", nil, nil))
	require.NoError(t, err)
	require.Equal(t, "gitlab.example.com", authorizationURL.Host)
	require.Equal(t, "read_api", authorizationURL.Query().Get("scope"))

	named := valid
	named.DisplayName, named.Scopes = "Corp GitLab", []string{"read_user"}
	client, err = oauthconfig.NewGitLabClient(named)
	require.NoError(t, err)
	require.Equal(t, "Corp GitLab", client.DisplayName)

	for name, change := range map[string]func(*oauthconfig.GitLabClientSettings){
		"no name":        func(s *oauthconfig.GitLabClientSettings) { s.Name = "" },
		"no URL":         func(s *oauthconfig.GitLabClientSettings) { s.URL = "" },
		"no client ID":   func(s *oauthconfig.GitLabClientSettings) { s.ClientID = "" },
		"no secret file": func(s *oauthconfig.GitLabClientSettings) { s.ClientSecretFile = "" },
		"missing secret": func(s *oauthconfig.GitLabClientSettings) {
			s.ClientSecretFile = filepath.Join(t.TempDir(), "missing")
		},
		"empty secret": func(s *oauthconfig.GitLabClientSettings) { s.ClientSecretFile = writeSecretFile(t, "\n") },
	} {
		t.Run(name, func(t *testing.T) {
			settings := valid
			change(&settings)
			_, err := oauthconfig.NewGitLabClient(settings)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "s3cret")
		})
	}
}
