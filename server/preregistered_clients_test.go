package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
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
		{"redirect_uri with fragment", func(c *Config) {
			c.PreRegisteredClients[0].RedirectURIs = []string{"https://gateway.example.com/callback#fragment"}
		}},
		{"redirect_uri with empty fragment", func(c *Config) {
			c.PreRegisteredClients[0].RedirectURIs = []string{"https://gateway.example.com/callback#"}
		}},
		{"redirect_uri without host", func(c *Config) {
			c.PreRegisteredClients[0].RedirectURIs = []string{"https:///callback"}
		}},
		{"redirect_uri with userinfo", func(c *Config) {
			c.PreRegisteredClients[0].RedirectURIs = []string{"https://user@gateway.example.com/callback"}
		}},
		{"remote HTTP redirect_uri", func(c *Config) {
			c.PreRegisteredClients[0].GrantTypes = []string{"authorization_code", "refresh_token"}
			c.PreRegisteredClients[0].RedirectURIs = []string{"http://remote.invalid/callback"}
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			configuration := &Config{Issuer: testAuthIssuer, PreRegisteredClients: []ClientMetadata{preRegisteredClientFixture(t, key)}}
			require.NoError(t, configuration.Validate())
			testCase.change(configuration)
			require.ErrorContains(t, configuration.Validate(), "PreRegisteredClients")
			store := memory.New()
			defer store.Stop()
			_, err := NewWithCombined(mock.NewProvider(), store, configuration, nil)
			require.ErrorContains(t, err, "PreRegisteredClients")
		})
	}
}

func TestPreRegisteredClientsAcceptAuthorizationCodeClients(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.RS256))
	metadata.GrantTypes = []string{"authorization_code", "refresh_token"}
	metadata.RedirectURIs = []string{"https://gateway.example.com/oauth/callback"}
	configuration := &Config{Issuer: testAuthIssuer, PreRegisteredClients: []ClientMetadata{metadata}}
	require.NoError(t, configuration.Validate())
	metadata.RedirectURIs = []string{"http://127.0.0.1:8080/callback?query=yes", "https://gateway.example.com/callback%23encoded"}
	configuration.PreRegisteredClients = []ClientMetadata{metadata}
	require.NoError(t, configuration.Validate())
}

func newPreRegisteredClientsServer(t *testing.T, store *memory.Store, clients ...ClientMetadata) *Server {
	t.Helper()
	service, err := NewWithCombined(mock.NewProvider(), store, &Config{Issuer: "https://auth.example.com", PreRegisteredClients: clients}, nil)
	require.NoError(t, err)
	return service
}

func TestPreRegisteredClientAuthenticatesWithPrivateKeyJWT(t *testing.T) {
	key := assertionKey(t, jose.ES256)
	metadata := preRegisteredClientFixture(t, key)
	store := memory.New()
	t.Cleanup(store.Stop)
	service := newPreRegisteredClientsServer(t, store, metadata)

	for _, lookup := range []func() (*storage.Client, error){
		func() (*storage.Client, error) { return service.GetRegisteredClient(t.Context(), metadata.ClientID) },
		func() (*storage.Client, error) { return service.GetClient(t.Context(), metadata.ClientID) },
	} {
		client, err := lookup()
		require.NoError(t, err)
		require.True(t, client.IsConfidential())
		require.Equal(t, TokenEndpointAuthMethodPrivateKeyJWT, client.TokenEndpointAuthMethod)
		require.Equal(t, []string{GrantTypeTokenExchange}, client.GrantTypes)
		require.Empty(t, client.RegistrationAccessTokenHash, "no RFC 7592 management")
	}

	client, err := service.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.NoError(t, err)
	require.NoError(t, service.ValidateClientAssertion(t.Context(), client, signedAssertion(t, key, validAssertionClaims())))
	_, err = service.checkGrantClient(t.Context(), metadata.ClientID, GrantTypeTokenExchange)
	require.NoError(t, err)
}

func TestPreRegisteredClientsRefuseUnregisteredGrants(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	metadata.RedirectURIs = []string{"http://localhost:3000/callback"}
	store := memory.New()
	t.Cleanup(store.Stop)
	service := newPreRegisteredClientsServer(t, store, metadata)
	redirect, err := url.Parse(metadata.RedirectURIs[0])
	require.NoError(t, err)
	_, err = service.PrepareAuthorization(t.Context(), metadata.ClientID, redirect, "", "",
		"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256", "state", nil)
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
	var refusal *AuthorizationRequestError
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, "unauthorized_client", refusal.Code)
	require.Equal(t, redirect, refusal.RedirectURI)
	for _, state := range []string{"state", strings.Repeat("a", service.Config.MaxStateLength+1)} {
		rejectedRedirect := *redirect
		if state == "state" {
			rejectedRedirect.Path = "/unregistered"
		}
		_, err = service.PrepareAuthorization(t.Context(), metadata.ClientID, &rejectedRedirect, "", "",
			"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "S256", state, nil)
		require.ErrorAs(t, err, &refusal)
		require.Nil(t, refusal.RedirectURI)
		require.Equal(t, ErrorCodeInvalidRequest, refusal.Code)
	}
	_, err = service.BeginAuthorization(t.Context(), &AuthorizationRequest{
		ClientID: metadata.ClientID, RedirectURI: redirect.String(),
	})
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
	_, _, err = service.IssueAuthorizationCode(t.Context(), &AuthorizationResult{
		State: &storage.AuthorizationState{ClientID: metadata.ClientID, RedirectURI: redirect.String()},
		User:  &providers.UserInfo{ID: "subject"},
		Token: &oauth2.Token{},
	})
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
	_, _, err = service.ExchangeAuthorizationCode(t.Context(), "unused-code", metadata.ClientID, redirect.String(), "", "", "")
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
	_, err = service.RefreshAccessToken(t.Context(), "unused-refresh", metadata.ClientID)
	require.ErrorIs(t, err, ErrClientGrantNotRegistered)
}

func TestPreRegisteredClientScopeLimitsLocalTokenExchange(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	metadata.Scope = "mcp unsupported"
	store := memory.New()
	t.Cleanup(store.Stop)
	configuration := idJAGTestConfig(t)
	configuration.PreRegisteredClients = []ClientMetadata{metadata}
	logger, logs := captureLogger()
	service, err := NewWithCombined(mock.NewProvider(), store, configuration, logger,
		WithAuditor(security.NewAuditor(logger, true)),
		WithSubjectTokenValidator(SubjectTokenTypeIDToken, &stubTokenValidator{byToken: map[string]*SubjectIdentity{
			"subject": {Subject: "person", Issuer: "https://idp.example.test"},
		}}),
	)
	require.NoError(t, err)
	request := SelfIssuedExchangeRequest{ClientID: metadata.ClientID, SubjectExchange: SubjectExchange{
		Subject: TypedToken{Token: "subject", Type: SubjectTokenTypeIDToken}, Scope: "admin",
	}}
	_, err = service.SelfIssuedExchange(t.Context(), request)
	require.ErrorIs(t, err, ErrInvalidScope)
	require.True(t, containsAuthFailure(logs.String(), "token_exchange_scope_not_granted"))
	request.Scope = "mcp"
	result, err := service.SelfIssuedExchange(t.Context(), request)
	require.NoError(t, err)
	require.Equal(t, "mcp", result.Scope)
	request.Scope = "unsupported"
	_, err = service.SelfIssuedExchange(t.Context(), request)
	require.ErrorIs(t, err, ErrInvalidScope)
	request.Scope = ""
	result, err = service.SelfIssuedExchange(t.Context(), request)
	require.NoError(t, err)
	require.Equal(t, "mcp", result.Scope)
}

func TestPreRegisteredClientDefaultTokenExchangeScope(t *testing.T) {
	for _, testCase := range []struct {
		name         string
		clientScope  string
		subjectScope oidc.ScopeClaim
		issuerScopes []string
		wantScope    string
		wantError    bool
	}{
		{name: "client limit", clientScope: "mcp", wantScope: "mcp"},
		{name: "server limit", wantScope: "mcp admin"},
		{name: "subject limit", clientScope: "mcp admin", subjectScope: oidc.ScopeClaim{"admin"}, wantScope: "admin"},
		{name: "issuer limit", clientScope: "mcp admin", issuerScopes: []string{"mcp"}, wantScope: "mcp"},
		{name: "disjoint client and server", clientScope: "outside-server-scopes", wantError: true},
		{name: "disjoint client and subject", clientScope: "mcp", subjectScope: oidc.ScopeClaim{"admin"}, wantError: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
			metadata.Scope = testCase.clientScope
			store := memory.New()
			t.Cleanup(store.Stop)
			configuration := idJAGTestConfig(t)
			configuration.PreRegisteredClients = []ClientMetadata{metadata}
			identity := &SubjectIdentity{Subject: "person", Issuer: "https://idp.example.test", AllowedScopes: testCase.issuerScopes}
			if testCase.subjectScope != nil {
				identity.Claims = &oidc.IDTokenClaims{Scope: testCase.subjectScope}
			}
			logger, logs := captureLogger()
			service, err := NewWithCombined(mock.NewProvider(), store, configuration, logger,
				WithAuditor(security.NewAuditor(logger, true)),
				WithSubjectTokenValidator(SubjectTokenTypeIDToken, &stubTokenValidator{byToken: map[string]*SubjectIdentity{"subject": identity}}),
			)
			require.NoError(t, err)
			result, err := service.SelfIssuedExchange(t.Context(), SelfIssuedExchangeRequest{
				ClientID: metadata.ClientID, SubjectExchange: SubjectExchange{
					Subject: TypedToken{Token: "subject", Type: SubjectTokenTypeIDToken},
				},
			})
			if testCase.wantError {
				require.ErrorIs(t, err, ErrInvalidScope)
				require.Nil(t, result)
				require.True(t, containsAuthFailure(logs.String(), "token_exchange_scope_not_granted"))
				return
			}
			require.NoError(t, err)
			require.Equal(t, testCase.wantScope, result.Scope)
			claims, err := oidc.ParseUnverifiedClaims(result.AccessToken)
			require.NoError(t, err)
			require.Equal(t, testCase.wantScope, claims["scope"])
		})
	}
}

func TestPreRegisteredAndStoredClientTokenExchangeScopeSyntax(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	metadata.Scope = "mcp admin"
	store := memory.New()
	t.Cleanup(store.Stop)
	configuration := idJAGTestConfig(t)
	configuration.PreRegisteredClients = []ClientMetadata{metadata}
	logger, logs := captureLogger()
	service, err := NewWithCombined(mock.NewProvider(), store, configuration, logger,
		WithAuditor(security.NewAuditor(logger, true)),
		WithSubjectTokenValidator(SubjectTokenTypeIDToken, &stubTokenValidator{byToken: map[string]*SubjectIdentity{
			"subject": {Subject: "person", Issuer: "https://idp.example.test"},
		}}),
	)
	require.NoError(t, err)
	storedClient, err := service.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.NoError(t, err)
	storedClient.ClientID = "stored-client"
	require.NoError(t, service.SaveClient(t.Context(), storedClient))
	for _, scope := range []string{"mcp\tadmin", "mcp\nadmin", "mcp  admin", " mcp", "mcp ", "mcp\"", "mcp\\", "mcp\u00a0admin"} {
		t.Run(scope, func(t *testing.T) {
			for _, clientID := range []string{metadata.ClientID, storedClient.ClientID} {
				t.Run(clientID, func(t *testing.T) {
					logs.Reset()
					result, err := service.SelfIssuedExchange(t.Context(), SelfIssuedExchangeRequest{
						ClientID: clientID, SubjectExchange: SubjectExchange{
							Subject: TypedToken{Token: "subject", Type: SubjectTokenTypeIDToken}, Scope: scope,
						},
					})
					require.ErrorIs(t, err, ErrInvalidScope)
					require.Nil(t, result)
					require.True(t, containsAuthFailure(logs.String(), "token_exchange_scope_not_granted"))
				})
			}
		})
	}
}

func TestPreRegisteredClientsAreImmutableAndNotStored(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	store := memory.New()
	t.Cleanup(store.Stop)
	configured := []ClientMetadata{metadata}
	service := newPreRegisteredClientsServer(t, store, configured...)

	configured[0].GrantTypes[0] = "authorization_code"
	configured[0].JWKS[0] = '['
	client, err := service.GetRegisteredClient(t.Context(), metadata.ClientID)
	require.NoError(t, err)
	client.GrantTypes[0] = "authorization_code"
	client.JWKS[0] = '['

	client, err = service.GetRegisteredClient(t.Context(), metadata.ClientID)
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

type unavailableClientStore struct{ *memory.Store }

func (unavailableClientStore) GetClient(context.Context, string) (*storage.Client, error) {
	return nil, errors.New("store unavailable")
}

func TestPreRegisteredClientIDMustBeUniqueAtStartup(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	for _, testCase := range []struct {
		name    string
		prepare func(*testing.T, *memory.Store)
		wantErr string
	}{
		{"stored", func(t *testing.T, store *memory.Store) {
			require.NoError(t, store.SaveClient(t.Context(), assertionClient(t, assertionKey(t, jose.ES256))))
		}, `pre-registered client_id "key-client" is also registered in the client store`},
		{"retired", func(t *testing.T, store *memory.Store) {
			require.NoError(t, store.SaveClient(t.Context(), assertionClient(t, assertionKey(t, jose.ES256))))
			require.NoError(t, store.DeleteClient(t.Context(), metadata.ClientID))
		}, `pre-registered client_id "key-client" is retired in the client store`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			store := memory.New()
			t.Cleanup(store.Stop)
			testCase.prepare(t, store)
			_, err := NewWithCombined(mock.NewProvider(), store, &Config{Issuer: "https://auth.example.com", PreRegisteredClients: []ClientMetadata{metadata}}, nil)
			require.ErrorContains(t, err, testCase.wantErr)
		})
	}

	t.Run("store unavailable", func(t *testing.T) {
		store := memory.New()
		t.Cleanup(store.Stop)
		_, err := New(mock.NewProvider(), store, unavailableClientStore{store}, store, &Config{Issuer: "https://auth.example.com", PreRegisteredClients: []ClientMetadata{metadata}}, nil)
		require.ErrorContains(t, err, `pre-registered client_id "key-client" lookup failed: store unavailable`)
	})
}

func TestPreRegisteredClientIDIsNotStored(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	store := memory.New()
	t.Cleanup(store.Stop)
	service := newPreRegisteredClientsServer(t, store, metadata)

	require.ErrorIs(t, service.SaveClient(t.Context(), &storage.Client{ClientID: metadata.ClientID}), errClientIDPreRegistered)
	seeded, err := service.EnsureConfidentialClient(t.Context(), metadata.ClientID, "secret", nil)
	require.ErrorIs(t, err, errClientIDPreRegistered)
	require.False(t, seeded)
	_, err = store.GetClient(t.Context(), metadata.ClientID)
	require.ErrorIs(t, err, storage.ErrClientNotFound)
}

func TestPreRegisteredClientRemovalDeprovisionsIt(t *testing.T) {
	metadata := preRegisteredClientFixture(t, assertionKey(t, jose.ES256))
	metadata.GrantTypes = []string{grantTypeAuthorizationCode, "refresh_token"}
	metadata.RedirectURIs = []string{"https://gateway.example.com/oauth/callback"}
	signingKey := generateRSAKey(t)
	for _, format := range []AccessTokenFormat{AccessTokenFormatOpaque, AccessTokenFormatJWT} {
		t.Run(string(format), func(t *testing.T) {
			store := memory.New()
			t.Cleanup(store.Stop)
			logger, logs := captureLogger()
			start := func(clients ...ClientMetadata) *Server {
				t.Helper()
				service, err := NewWithCombined(mock.NewProvider(), store, &Config{
					Issuer:                      "https://auth.example.com",
					AccessTokenFormat:           format,
					AccessTokenSigningKey:       signingKey,
					AccessTokenSigningKeyID:     "removal",
					AccessTokenSigningAlgorithm: SigningAlgorithmRS256,
					PreRegisteredClients:        clients,
				}, logger, WithAuditor(security.NewAuditor(logger, true)))
				require.NoError(t, err)
				return service
			}

			configured := start(metadata)
			access := "opaque-access"
			if format == AccessTokenFormatJWT {
				var err error
				access, err = configured.issueAccessToken(t.Context(), accessTokenIssueParams{
					UserID: "person", ClientID: metadata.ClientID, ExpiresAt: time.Now().Add(time.Hour),
				})
				require.NoError(t, err)
			} else {
				require.NoError(t, store.SaveUserProviderToken(t.Context(), "person", testProviderToken()))
				require.NoError(t, store.SaveProviderTokenRef(t.Context(), access, "person", time.Now().Add(time.Hour)))
				require.NoError(t, store.SaveTokenMetadata(t.Context(), access, storage.TokenMetadata{
					UserID: "person", ClientID: metadata.ClientID, TokenType: "access",
					Audience: configured.Config.GetResourceIdentifier(), ExpiresAt: time.Now().Add(time.Hour),
				}))
			}
			require.NoError(t, store.SaveRefreshTokenWithFamily(t.Context(), "refresh", "person", metadata.ClientID, "family", 0, time.Now().Add(time.Hour)))
			_, err := configured.ValidateToken(t.Context(), access)
			require.NoError(t, err)

			removed := start()
			_, err = removed.ValidateToken(t.Context(), access)
			require.ErrorIs(t, err, errInvalidAccessToken)
			introspection, err := removed.IntrospectToken(t.Context(), access, metadata.ClientID)
			require.NoError(t, err)
			require.Equal(t, false, introspection["active"])
			_, err = removed.RefreshAccessToken(t.Context(), "refresh", metadata.ClientID)
			require.ErrorIs(t, err, errInvalidGrant)
			require.True(t, containsAuthFailure(logs.String(), "client_unknown"))
		})
	}
}
