package oauthconfig_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

func callerRuntime(t *testing.T) *oauthconfig.Runtime {
	t.Helper()
	runtime, cleanup, err := oauthconfig.Setup(resolvedGoogleSettings())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.Background())) })
	return runtime
}

func person(subject string) *providers.UserInfo {
	return &providers.UserInfo{ID: subject, Issuer: "https://dex.example.test", TokenSource: providers.TokenSourceTrustedIssuer}
}

func TestUserGrantKey(t *testing.T) {
	runtime := callerRuntime(t)
	agent := person("jane")
	agent.ActorIssuer, agent.ActorSubject = "https://kubernetes.default.svc", "system:serviceaccount:agents:sre"

	tests := map[string]struct {
		user    *providers.UserInfo
		want    thirdparty.GrantKey
		wantErr error
	}{
		"the person's own key": {
			user: person("jane"),
			want: thirdparty.GrantKey{Owner: providers.SubjectIdentifier{Issuer: "https://dex.example.test", Subject: "jane"}, Client: "github"},
		},
		"no validated caller":          {wantErr: thirdparty.ErrUnverifiedCaller},
		"no issuer":                    {user: &providers.UserInfo{ID: "jane", TokenSource: providers.TokenSourceTrustedIssuer}, wantErr: server.ErrNoSubjectIdentifier},
		"an agent acting for a person": {user: agent, wantErr: thirdparty.ErrDelegatedCaller},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			if test.user != nil {
				ctx = handler.ContextWithUserInfo(ctx, test.user)
			}
			key, err := runtime.UserGrantKey(ctx, "github")
			require.ErrorIs(t, err, test.wantErr)
			require.Equal(t, test.want, key)
		})
	}
	_, err := runtime.UserGrantKey(handler.ContextWithUserInfo(t.Context(), person("jane")), "")
	require.ErrorContains(t, err, "grant key needs a client")
}

func TestSessionOwner(t *testing.T) {
	runtime := callerRuntime(t)
	owner := func(user *providers.UserInfo) string {
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		if user != nil {
			r = r.WithContext(handler.ContextWithUserInfo(r.Context(), user))
		}
		return runtime.SessionOwner(r)
	}
	agent := person("jane")
	agent.ActorSubject = "system:serviceaccount:agents:sre"

	require.Equal(t, owner(person("jane")), owner(person("jane")), "the same person owns the same sessions")
	require.NotEqual(t, owner(person("jane")), owner(person("john")), "another person does not")
	require.NotEqual(t, owner(person("jane")), owner(agent), "nor an agent acting for the person")
	selfIssued := person("jane")
	selfIssued.TokenSource = providers.TokenSourceJWT
	require.Equal(t, owner(selfIssued), owner(selfIssued))
	require.NotEqual(t, owner(person("jane")), owner(selfIssued))
	require.NotEqual(t, owner(nil), owner(nil), "a request without a caller owns no session another request uses")
}

func TestNewGitHubAppClient(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "client-secret")
	require.NoError(t, os.WriteFile(secret, []byte("s3cret\n"), 0o600))

	client, err := oauthconfig.NewGitHubAppClient(oauthconfig.GitHubAppClientSettings{
		Name: "github", ClientID: "Iv23client", ClientSecretFile: secret,
	})
	require.NoError(t, err)
	require.Equal(t, "github", client.Name)
	require.Equal(t, "GitHub", client.DisplayName)
	provider, err := client.NewProvider("https://manager.example.test/connect/github/callback")
	require.NoError(t, err)
	require.Equal(t, "Iv23client", provider.(providers.OAuthClientProvider).OAuthClientID())
	authorizationURL, err := url.Parse(provider.AuthorizationURL("state", "challenge", "S256", nil, nil))
	require.NoError(t, err)
	require.False(t, authorizationURL.Query().Has("scope"))
	require.Equal(t, "S256", authorizationURL.Query().Get("code_challenge_method"))

	for name, settings := range map[string]oauthconfig.GitHubAppClientSettings{
		"no name":        {ClientID: "Iv23client", ClientSecretFile: secret},
		"no client ID":   {Name: "github", ClientSecretFile: secret},
		"no secret file": {Name: "github", ClientID: "Iv23client"},
		"missing secret": {Name: "github", ClientID: "Iv23client", ClientSecretFile: filepath.Join(t.TempDir(), "missing")},
		"empty secret":   {Name: "github", ClientID: "Iv23client", ClientSecretFile: writeSecretFile(t, "\n")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := oauthconfig.NewGitHubAppClient(settings)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "s3cret")
		})
	}
	t.Setenv("OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS", "true")
	require.NoError(t, os.Chmod(secret, 0o644)) // #nosec G302 -- fixture for refusing permissive files
	_, err = oauthconfig.NewGitHubAppClient(oauthconfig.GitHubAppClientSettings{
		Name: "github", ClientID: "Iv23client", ClientSecretFile: secret,
	})
	require.ErrorContains(t, err, "unsafe permissions")
}
