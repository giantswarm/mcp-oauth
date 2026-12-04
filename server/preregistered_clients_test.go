package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers/mock"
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
		{"authorization_code without redirect_uris", func(c *Config) {
			c.PreRegisteredClients[0].GrantTypes = []string{"authorization_code"}
		}},
		{"remote HTTP redirect_uri", func(c *Config) {
			c.PreRegisteredClients[0].GrantTypes = []string{"authorization_code"}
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
	require.NoError(t, srv.checkExchangeClient(t.Context(), metadata.ClientID))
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
	require.True(t, strings.HasPrefix(string(client.JWKS), "{"))

	_, err = store.GetClient(t.Context(), metadata.ClientID)
	require.ErrorIs(t, err, storage.ErrClientNotFound, "the configuration is the only source")
	removed := newPreRegisteredClientsServer(t, store)
	_, err = removed.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.Error(t, err, "a client removed from the configuration is gone at the next start")
}
