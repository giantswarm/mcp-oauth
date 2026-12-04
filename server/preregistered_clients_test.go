package server

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

// preRegisteredClientFixture is a confidential client registered out of band
// with the RFC 7591 §2 metadata of private_key_jwt (RFC 7523 §2.2).
func preRegisteredClientFixture(t *testing.T, key jose.JSONWebKey) ClientMetadata {
	t.Helper()
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key.Public()}})
	require.NoError(t, err)
	return ClientMetadata{
		ClientID:                    "key-client",
		ClientName:                  "Gateway",
		GrantTypes:                  []string{GrantTypeTokenExchange},
		TokenEndpointAuthMethod:     TokenEndpointAuthMethodPrivateKeyJWT,
		TokenEndpointAuthSigningAlg: key.Algorithm,
		JWKS:                        jwks,
	}
}

func TestPreRegisteredClientsValidation(t *testing.T) {
	key := assertionKey(t, jose.ES256)
	privateJWKS, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}})
	require.NoError(t, err)
	cases := []struct {
		name   string
		change func(*Config)
	}{
		{"no client_id", func(c *Config) { c.PreRegisteredClients[0].ClientID = "" }},
		{"CIMD client_id", func(c *Config) { c.PreRegisteredClients[0].ClientID = "https://client.invalid/metadata.json" }},
		{"HTTP client_id", func(c *Config) { c.PreRegisteredClients[0].ClientID = "http://client.invalid/metadata.json" }},
		{"URL with query", func(c *Config) { c.PreRegisteredClients[0].ClientID = "https://client.invalid/metadata.json?query=yes" }},
		{"duplicate", func(c *Config) { c.PreRegisteredClients = append(c.PreRegisteredClients, c.PreRegisteredClients[0]) }},
		{"client_secret_basic", func(c *Config) { c.PreRegisteredClients[0].TokenEndpointAuthMethod = TokenEndpointAuthMethodBasic }},
		{"public", func(c *Config) { c.PreRegisteredClients[0].TokenEndpointAuthMethod = TokenEndpointAuthMethodNone }},
		{"no jwks", func(c *Config) { c.PreRegisteredClients[0].JWKS = nil }},
		{"private key in jwks", func(c *Config) { c.PreRegisteredClients[0].JWKS = privateJWKS }},
		{"jwks_uri", func(c *Config) { c.PreRegisteredClients[0].JWKSURI = "https://client.example.com/jwks" }},
		{"no pinned alg", func(c *Config) { c.PreRegisteredClients[0].TokenEndpointAuthSigningAlg = "" }},
		{"alg does not match the key", func(c *Config) { c.PreRegisteredClients[0].TokenEndpointAuthSigningAlg = SigningAlgorithmRS256 }},
		{"no grant_types", func(c *Config) { c.PreRegisteredClients[0].GrantTypes = nil }},
		{"unsupported grant", func(c *Config) { c.PreRegisteredClients[0].GrantTypes = []string{"client_credentials"} }},
		{"unsupported response type", func(c *Config) { c.PreRegisteredClients[0].ResponseTypes = []string{"token"} }},
		{"code response without authorization_code", func(c *Config) { c.PreRegisteredClients[0].ResponseTypes = []string{"code"} }},
		{"invalid scope", func(c *Config) { c.PreRegisteredClients[0].Scope = "mcp\tadmin" }},
		{"authorization_code without redirect_uris", func(c *Config) {
			c.PreRegisteredClients[0].GrantTypes = []string{"authorization_code", "refresh_token"}
		}},
		{"authorization_code without refresh_token", func(c *Config) {
			c.PreRegisteredClients[0].GrantTypes = []string{"authorization_code"}
			c.PreRegisteredClients[0].RedirectURIs = []string{"https://gateway.example.com/callback"}
		}},
		{"refresh_token without authorization_code", func(c *Config) { c.PreRegisteredClients[0].GrantTypes = []string{"refresh_token"} }},
		{"remote HTTP redirect_uri", func(c *Config) {
			c.PreRegisteredClients[0].GrantTypes = []string{"authorization_code", "refresh_token"}
			c.PreRegisteredClients[0].RedirectURIs = []string{"http://remote.invalid/callback"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{Issuer: testAuthIssuer, PreRegisteredClients: []ClientMetadata{preRegisteredClientFixture(t, key)}}
			require.NoError(t, cfg.Validate())
			tc.change(cfg)
			require.ErrorContains(t, cfg.Validate(), "PreRegisteredClients")
			store := memory.New()
			defer store.Stop()
			_, err := NewWithCombined(mock.NewProvider(), store, cfg, nil)
			require.ErrorContains(t, err, "PreRegisteredClients")
		})
	}
}

func TestPreRegisteredClientsAcceptAuthorizationCodeClients(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.RS256))
	metadata.GrantTypes = []string{"authorization_code", "refresh_token"}
	metadata.RedirectURIs = []string{"https://gateway.example.com/oauth/callback"}
	cfg := &Config{Issuer: testAuthIssuer, PreRegisteredClients: []ClientMetadata{metadata}}
	require.NoError(t, cfg.Validate())
}

func newPreRegisteredClientsServer(t *testing.T, store *memory.Store, clients ...ClientMetadata) *Server {
	t.Helper()
	srv, err := NewWithCombined(mock.NewProvider(), store, &Config{Issuer: "https://auth.example.com", PreRegisteredClients: clients}, nil)
	require.NoError(t, err)
	return srv
}

func TestPreRegisteredClientAuthenticatesWithPrivateKeyJWT(t *testing.T) {
	key := assertionKey(t, jose.ES256)
	metadata := preRegisteredClientFixture(t, key)
	store := memory.New()
	t.Cleanup(store.Stop)
	stale := assertionClient(t, assertionKey(t, jose.ES256))
	stale.GrantTypes = []string{"authorization_code"}
	require.NoError(t, store.SaveClient(t.Context(), stale))
	srv := newPreRegisteredClientsServer(t, store, metadata)

	for _, lookup := range []func() (*storage.Client, error){
		func() (*storage.Client, error) { return srv.GetRegisteredClient(t.Context(), metadata.ClientID) },
		func() (*storage.Client, error) { return srv.GetClient(t.Context(), metadata.ClientID) },
	} {
		client, err := lookup()
		require.NoError(t, err)
		require.True(t, client.IsConfidential())
		require.Equal(t, TokenEndpointAuthMethodPrivateKeyJWT, client.TokenEndpointAuthMethod)
		require.Equal(t, []string{GrantTypeTokenExchange}, client.GrantTypes, "the configuration wins over the store")
		require.Empty(t, client.RegistrationAccessTokenHash, "no RFC 7592 management")
	}

	client, err := srv.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.NoError(t, err)
	require.NoError(t, srv.ValidateClientAssertion(t.Context(), client, signedAssertion(t, key, validAssertionClaims())))
	_, err = srv.checkGrantClient(t.Context(), metadata.ClientID, GrantTypeTokenExchange)
	require.NoError(t, err)
}

func TestPreRegisteredClientsRefuseUnregisteredGrants(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	metadata.RedirectURIs = []string{"http://localhost:3000/callback"}
	store := memory.New()
	t.Cleanup(store.Stop)
	srv := newPreRegisteredClientsServer(t, store, metadata)
	redirect, err := url.Parse(metadata.RedirectURIs[0])
	require.NoError(t, err)
	_, err = srv.PrepareAuthorization(t.Context(), metadata.ClientID, redirect, "", "",
		"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256", "state", nil)
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
	var refusal *AuthorizationRequestError
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, "unauthorized_client", refusal.Code)
	require.Equal(t, redirect, refusal.RedirectURI)
	for _, state := range []string{"state", strings.Repeat("a", srv.Config.MaxStateLength+1)} {
		rejectedRedirect := *redirect
		if state == "state" {
			rejectedRedirect.Path = "/unregistered"
		}
		_, err = srv.PrepareAuthorization(t.Context(), metadata.ClientID, &rejectedRedirect, "", "",
			"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256", state, nil)
		require.ErrorAs(t, err, &refusal)
		require.Nil(t, refusal.RedirectURI)
		require.Equal(t, ErrorCodeInvalidRequest, refusal.Code)
	}
	_, err = srv.BeginAuthorization(t.Context(), &AuthorizationRequest{
		ClientID: metadata.ClientID, RedirectURI: redirect.String(),
	})
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
	_, _, err = srv.IssueAuthorizationCode(t.Context(), &AuthorizationResult{
		State: &storage.AuthorizationState{ClientID: metadata.ClientID, RedirectURI: redirect.String()},
		User:  &providers.UserInfo{ID: "subject"},
		Token: &oauth2.Token{},
	})
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
	_, _, err = srv.ExchangeAuthorizationCode(t.Context(), "unused-code", metadata.ClientID, redirect.String(), "", "", "")
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
	_, err = srv.RefreshAccessToken(t.Context(), "unused-refresh", metadata.ClientID)
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
}

func TestPreRegisteredClientScopeLimitsLocalTokenExchange(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	metadata.Scope = "mcp"
	store := memory.New()
	t.Cleanup(store.Stop)
	configuration := idJAGTestConfig(t)
	configuration.PreRegisteredClients = []ClientMetadata{metadata}
	logger, logs := captureLogger()
	srv, err := NewWithCombined(mock.NewProvider(), store, configuration, logger,
		WithAuditor(security.NewAuditor(logger, true)),
		WithSubjectTokenValidator(SubjectTokenTypeIDToken, &stubTokenValidator{byToken: map[string]*SubjectIdentity{
			"subject": {Subject: "person", Issuer: "https://idp.example.test"},
		}}),
	)
	require.NoError(t, err)
	request := SelfIssuedExchangeRequest{ClientID: metadata.ClientID, SubjectExchange: SubjectExchange{
		Subject: TypedToken{Token: "subject", Type: SubjectTokenTypeIDToken}, Scope: "admin",
	}}
	_, err = srv.SelfIssuedExchange(t.Context(), request)
	require.ErrorIs(t, err, ErrInvalidScope)
	require.True(t, containsAuthFailure(logs.String(), "token_exchange_scope_not_granted"))
	request.Scope = "mcp"
	result, err := srv.SelfIssuedExchange(t.Context(), request)
	require.NoError(t, err)
	require.Equal(t, "mcp", result.Scope)
}

func TestPreRegisteredClientsAreImmutableAndNotStored(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	store := memory.New()
	t.Cleanup(store.Stop)
	configured := []ClientMetadata{metadata}
	srv := newPreRegisteredClientsServer(t, store, configured...)

	configured[0].GrantTypes[0] = "authorization_code"
	configured[0].JWKS[0] = '['
	client, err := srv.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.NoError(t, err)
	client.GrantTypes[0] = "authorization_code"
	client.JWKS[0] = '['

	client, err = srv.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.NoError(t, err)
	require.Equal(t, []string{GrantTypeTokenExchange}, client.GrantTypes)
	require.Empty(t, client.ResponseTypes)
	require.True(t, strings.HasPrefix(string(client.JWKS), "{"))

	_, err = store.GetClient(t.Context(), metadata.ClientID)
	require.ErrorIs(t, err, storage.ErrClientNotFound, "the configuration is the only source")
	removed := newPreRegisteredClientsServer(t, store)
	_, err = removed.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.Error(t, err, "a client removed from the configuration is gone at the next start")
}

func TestPreRegisteredClientRemovalRevealsStoredRegistration(t *testing.T) {
	store := memory.New()
	t.Cleanup(store.Stop)
	storedClient := assertionClient(t, assertionKey(t, jose.ES256))
	require.NoError(t, store.SaveClient(t.Context(), storedClient))
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	srv := newPreRegisteredClientsServer(t, store, metadata)
	client, err := srv.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.NoError(t, err)
	require.JSONEq(t, string(metadata.JWKS), string(client.JWKS))

	restarted := newPreRegisteredClientsServer(t, store)
	for _, lookup := range []func() (*storage.Client, error){
		func() (*storage.Client, error) { return restarted.GetRegisteredClient(t.Context(), metadata.ClientID) },
		func() (*storage.Client, error) { return restarted.GetClient(t.Context(), metadata.ClientID) },
	} {
		client, err = lookup()
		require.NoError(t, err)
		require.JSONEq(t, string(storedClient.JWKS), string(client.JWKS))
	}
}
