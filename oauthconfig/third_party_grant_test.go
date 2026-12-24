package oauthconfig_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

func TestNewThirdPartyGrantKeyRingFromEnv(t *testing.T) {
	t.Setenv("OAUTH_ENCRYPTION_KEY", "")
	t.Setenv("OAUTH_ENCRYPTION_KEY_FILE", "")
	ring, err := oauthconfig.NewThirdPartyGrantKeyRingFromEnv()
	require.ErrorContains(t, err, "is required for third-party grants")
	require.Nil(t, ring)

	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	ring, err = oauthconfig.NewThirdPartyGrantKeyRingFromEnv()
	require.NoError(t, err)
	encryptionKey, err := security.KeyFromBase64(validKeyB64)
	require.NoError(t, err)
	grantKey, err := security.ThirdPartyGrantKey(encryptionKey)
	require.NoError(t, err)
	require.Equal(t, grantKey.ID, ring.ActiveKID())

	t.Setenv("TEST_GRANT_ENCRYPTION_KEY", "")
	t.Setenv("TEST_GRANT_ENCRYPTION_KEY_FILE", writeSecretFile(t, validKeyB64+"\n"))
	fileRing, err := oauthconfig.NewThirdPartyGrantKeyRingFromEnvWithPrefix("TEST_GRANT_")
	require.NoError(t, err)
	require.Equal(t, ring.ActiveKID(), fileRing.ActiveKID())
}

func TestRegisterThirdPartyGrants_ServesTheConnectFlowAndAsksForAMissingGrant(t *testing.T) {
	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	t.Setenv("OAUTH_ENCRYPTION_KEY_FILE", "")
	runtime, cleanup, err := oauthconfig.Setup(resolvedGoogleSettings())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.Background())) })

	var redirectURL string
	mux := http.NewServeMux()
	grants, err := runtime.RegisterThirdPartyGrants(mux, oauthconfig.ThirdPartyGrantsSettings{
		ResourceName: "toolchain-manager",
		Clients: []oauthconfig.ThirdPartyClient{{
			Name: "github", DisplayName: "GitHub",
			NewProvider: func(u string) (providers.Provider, error) {
				redirectURL = u
				return mock.NewProvider(), nil
			},
		}},
	})
	require.NoError(t, err)
	require.Equal(t, "https://auth.example.test/connect/github/callback", redirectURL)

	key := thirdparty.GrantKey{Owner: providers.SubjectIdentifier{Issuer: "https://dex.example.test", Subject: "jane"}, Client: "github"}
	_, err = grants.Token(t.Context(), key)
	required, ok := errors.AsType[*thirdparty.AuthorizationRequiredError](err)
	require.True(t, ok, "got %v", err)
	require.True(t, strings.HasPrefix(required.ConnectURL, "https://auth.example.test/connect/github?link="), required.ConnectURL)

	connectPage := httptest.NewRecorder()
	mux.ServeHTTP(connectPage, httptest.NewRequest(http.MethodGet, required.ConnectURL, nil))
	require.NotEqual(t, http.StatusNotFound, connectPage.Code, "the connect URL is served on mux")
}

func TestUserGrant(t *testing.T) {
	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	t.Setenv("OAUTH_ENCRYPTION_KEY_FILE", "")
	runtime := callerRuntime(t)
	grants, err := runtime.RegisterThirdPartyGrants(http.NewServeMux(), oauthconfig.ThirdPartyGrantsSettings{
		ResourceName: "toolchain-manager",
		Clients: []oauthconfig.ThirdPartyClient{{
			Name:        "github",
			NewProvider: func(string) (providers.Provider, error) { return mock.NewProvider(), nil },
		}},
	})
	require.NoError(t, err)
	grant := runtime.UserGrant(grants, "github")

	jane := handler.ContextWithUserInfo(t.Context(), person("jane"))
	john := handler.ContextWithUserInfo(t.Context(), person("john"))
	key, err := runtime.UserGrantKey(jane, "github")
	require.NoError(t, err)
	require.NoError(t, grants.ExchangeCode(t.Context(), key, "code", oauth2.GenerateVerifier()))

	token, err := grant.Token(jane)
	require.NoError(t, err)
	require.NotEmpty(t, token.AccessToken)
	_, err = grant.Token(john)
	requireAuthorizationRequired(t, err)

	requireAuthorizationRequired(t, grant.TokenRejected(john, token.AccessToken))
	_, err = grant.Token(jane)
	require.NoError(t, err, "a token rejected for another user leaves the grant")

	requireAuthorizationRequired(t, grant.TokenRejected(jane, token.AccessToken))
	_, err = grant.Token(jane)
	requireAuthorizationRequired(t, err)

	agent := person("jane")
	agent.ActorSubject = "system:serviceaccount:agents:sre"
	for name, test := range map[string]struct {
		ctx     context.Context
		wantErr error
	}{
		"no validated user":          {ctx: t.Context(), wantErr: thirdparty.ErrUnverifiedCaller},
		"an agent acting for a user": {ctx: handler.ContextWithUserInfo(t.Context(), agent), wantErr: thirdparty.ErrDelegatedCaller},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := grant.Token(test.ctx)
			require.ErrorIs(t, err, test.wantErr)
			require.ErrorIs(t, grant.TokenRejected(test.ctx, "token"), test.wantErr)
		})
	}
}

func requireAuthorizationRequired(t *testing.T, err error) {
	t.Helper()
	required, ok := errors.AsType[*thirdparty.AuthorizationRequiredError](err)
	require.True(t, ok, "got %v", err)
	require.NotEmpty(t, required.ConnectURL)
}

func TestRegisterThirdPartyGrants_RefusesIncompleteSettings(t *testing.T) {
	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	t.Setenv("OAUTH_ENCRYPTION_KEY_FILE", "")
	runtime, cleanup, err := oauthconfig.Setup(resolvedGoogleSettings())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.Background())) })
	newProvider := func(string) (providers.Provider, error) { return mock.NewProvider(), nil }

	for name, settings := range map[string]oauthconfig.ThirdPartyGrantsSettings{
		"no client":          {ResourceName: "toolchain-manager"},
		"no provider":        {ResourceName: "toolchain-manager", Clients: []oauthconfig.ThirdPartyClient{{Name: "github"}}},
		"no resource name":   {Clients: []oauthconfig.ThirdPartyClient{{Name: "github", NewProvider: newProvider}}},
		"name not a segment": {ResourceName: "toolchain-manager", Clients: []oauthconfig.ThirdPartyClient{{Name: "git/hub", NewProvider: newProvider}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := runtime.RegisterThirdPartyGrants(http.NewServeMux(), settings)
			require.Error(t, err)
		})
	}

	t.Setenv("OAUTH_ENCRYPTION_KEY", "")
	_, err = runtime.RegisterThirdPartyGrants(http.NewServeMux(), oauthconfig.ThirdPartyGrantsSettings{
		ResourceName: "toolchain-manager", Clients: []oauthconfig.ThirdPartyClient{{Name: "github", NewProvider: newProvider}},
	})
	require.ErrorContains(t, err, "is required for third-party grants")
}

func TestRegisterThirdPartyGrants_RefusesARuntimeWithoutAuthorizationServer(t *testing.T) {
	authorizationServerOffEnv(t)
	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	settings, err := oauthconfig.SettingsFromEnv()
	require.NoError(t, err)
	runtime, cleanup, err := oauthconfig.Setup(settings)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })

	_, err = runtime.RegisterThirdPartyGrants(http.NewServeMux(), oauthconfig.ThirdPartyGrantsSettings{
		ResourceName: "toolchain-manager",
		Clients: []oauthconfig.ThirdPartyClient{{
			Name:        "github",
			NewProvider: func(string) (providers.Provider, error) { return mock.NewProvider(), nil },
		}},
	})

	require.ErrorIs(t, err, server.ErrAuthorizationServerDisabled)
}
