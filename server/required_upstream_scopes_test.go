package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/internal/testutil"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/providers/google"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

func newRequiredScopesDexProvider(t *testing.T) *dex.Provider {
	t.Helper()
	dexServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		issuer := "https://" + r.Host
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/auth",
			"token_endpoint":         issuer + "/token",
			"jwks_uri":               issuer + "/keys",
		})
	}))
	t.Cleanup(dexServer.Close)

	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(dexServer.Certificate())
	provider, err := dex.NewProvider(&dex.Config{
		IssuerURL:    dexServer.URL,
		ClientID:     "mcp",
		ClientSecret: "secret",
		RedirectURL:  "https://auth.example.com/oauth/callback",
		Scopes:       []string{"openid", "profile", "email", "groups", "offline_access", "federated:id"},
		RootCAs:      rootCAs,
	})
	require.NoError(t, err)
	return provider
}

func upstreamScope(t *testing.T, required []string, clientScope string) string {
	t.Helper()
	ctx := t.Context()
	store := memory.New()

	srv, err := New(newRequiredScopesDexProvider(t), store, store, store, &Config{
		Issuer:                      "https://auth.example.com",
		RequiredUpstreamScopes:      required,
		DisableNonceEchoRequirement: true,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown(context.WithoutCancel(t.Context()))) })

	const redirectURI = "http://127.0.0.1:43210/callback"
	client, _, err := srv.RegisterClient(ctx, "Test Client", ClientTypeConfidential, "",
		[]string{redirectURI}, nil, "192.168.1.100", 10)
	require.NoError(t, err)

	hash := sha256.Sum256([]byte(testutil.GenerateRandomString(testPKCEVerifierLength)))
	prepared, err := srv.PrepareAuthorization(ctx, client.ClientID, mustParseURL(t, redirectURI), clientScope, "",
		base64.RawURLEncoding.EncodeToString(hash[:]), PKCEMethodS256, testutil.GenerateRandomString(43), nil)
	require.NoError(t, err)
	if clientScope != "" {
		require.Equal(t, clientScope, prepared.Scope)
	}
	authorizationURL, err := srv.BeginAuthorization(ctx, prepared)
	require.NoError(t, err)
	require.ElementsMatch(t, prepared.UpstreamScopes, strings.Fields(mustParseURL(t, authorizationURL).Query().Get("scope")))
	state, err := store.GetAuthorizationStateByProviderState(ctx, providerStateOf(t, authorizationURL))
	require.NoError(t, err)
	require.Equal(t, prepared.Scope, state.Scope)
	require.Equal(t, prepared.UpstreamScopes, state.UpstreamScopes)
	return mustParseURL(t, authorizationURL).Query().Get("scope")
}

func TestRequiredUpstreamScopes(t *testing.T) {
	t.Run("off: a client scope drops the provider's federated:id", func(t *testing.T) {
		scopes := strings.Fields(upstreamScope(t, nil, "openid email"))
		require.NotContains(t, scopes, "federated:id")
		require.Contains(t, scopes, "offline_access")
	})

	t.Run("off: no client scope keeps the provider's federated:id", func(t *testing.T) {
		require.Contains(t, strings.Fields(upstreamScope(t, nil, "")), "federated:id")
	})

	t.Run("on: a client scope keeps federated:id", func(t *testing.T) {
		scopes := strings.Fields(upstreamScope(t, []string{"federated:id"}, "openid email"))
		require.Contains(t, scopes, "federated:id")
		require.Contains(t, scopes, "email")
	})

	t.Run("on: a client scope that already carries federated:id lists it once", func(t *testing.T) {
		scopes := strings.Fields(upstreamScope(t, []string{"federated:id"}, "openid federated:id"))
		count := 0
		for _, scope := range scopes {
			if scope == "federated:id" {
				count++
			}
		}
		require.Equal(t, 1, count, scopes)
	})

	t.Run("on: no client scope keeps federated:id", func(t *testing.T) {
		require.Contains(t, strings.Fields(upstreamScope(t, []string{"federated:id"}, "")), "federated:id")
	})
	t.Run("duplicate required scopes are requested once", func(t *testing.T) {
		scopes := strings.Fields(upstreamScope(t, []string{"federated:id", "federated:id"}, "openid"))
		require.Equal(t, 1, strings.Count(" "+strings.Join(scopes, " ")+" ", " federated:id "))
	})
}

func TestRequiredUpstreamScopes_Validation(t *testing.T) {
	for _, scope := range []string{"", "openid email", "email\n", "email\t", `email"`, `email\`, "é"} {
		t.Run(scope, func(t *testing.T) {
			configuration := &Config{Issuer: "https://auth.example.com", RequiredUpstreamScopes: []string{scope}}
			require.ErrorContains(t, configuration.Validate(), "RequiredUpstreamScopes")
		})
	}
	provider, err := google.NewProvider(&google.Config{ClientID: "test", ClientSecret: "secret"})
	require.NoError(t, err)
	store := memory.New()
	t.Cleanup(store.Stop)
	service, err := New(provider, store, store, store, &Config{
		Issuer: "https://auth.example.com", RequiredUpstreamScopes: []string{"offline_access"},
	}, nil)
	require.ErrorContains(t, err, "does not accept scope")
	require.Nil(t, service)
}

func TestRequiredUpstreamScopes_SharedDefaults(t *testing.T) {
	defaults := make([]string, 1, 4)
	defaults[0] = "openid"
	provider := mock.NewProvider()
	provider.DefaultScopesFunc = func() []string { return defaults }
	service := &Server{provider: provider, Config: &Config{RequiredUpstreamScopes: []string{"custom:read"}}}
	require.Equal(t, []string{"openid", "custom:read"}, service.authorizationScopes("", nil))
	require.Equal(t, []string{"openid", "", "", ""}, defaults[:cap(defaults)])
	service.Config.RequiredUpstreamScopes = nil
	require.Equal(t, []string{"openid"}, service.authorizationScopes("", nil))
	require.Equal(t, []string{"custom:read"}, service.authorizationScopes("custom:read", nil))
}

func TestRequiredUpstreamScopes_IdentityFlow(t *testing.T) {
	store := memory.New()
	service, err := New(newRequiredScopesDexProvider(t), store, store, store, &Config{
		Issuer: "https://auth.example.com", RequiredUpstreamScopes: []string{"federated:id"},
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, service.Shutdown(context.WithoutCancel(t.Context()))) })
	flow := newIdentityFlow(t)
	authorizationURL, err := service.StartIdentityFlow(t.Context(), mustParseURL(t, "https://auth.example.com/identity"), flow.challenge(), flow.clientState)
	require.NoError(t, err)
	require.Equal(t, "openid", mustParseURL(t, authorizationURL).Query().Get("scope"))
}
