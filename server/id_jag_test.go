package server

import (
	"bytes"
	"crypto/ecdsa"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

const (
	idJAGTestIdP      = "https://idp.example.com"
	idJAGTestKID      = "idp-kid"
	idJAGTestClient   = "gateway"
	idJAGTestIssuer   = "https://mcp.example.com"
	idJAGTestResource = "https://mcp.example.com/mcp"
	idJAGTestSubject  = "user-1"
)

type idJAGHarness struct {
	srv   *Server
	store *memory.Store
	key   *ecdsa.PrivateKey
	audit *bytes.Buffer
}

func idJAGTestConfig(t *testing.T) *Config {
	t.Helper()
	return &Config{
		Issuer:                      idJAGTestIssuer,
		ResourceIdentifier:          idJAGTestResource,
		SupportedScopes:             []string{"mcp", "admin"},
		AccessTokenTTL:              600,
		AccessTokenFormat:           AccessTokenFormatJWT,
		AccessTokenSigningKey:       generateRSAKey(t),
		AccessTokenSigningKeyID:     "as-kid",
		AccessTokenSigningAlgorithm: SigningAlgorithmRS256,
		DisableNonceEchoRequirement: true,
	}
}

func newIDJAGHarness(t *testing.T, entry TrustedIssuer) *idJAGHarness {
	t.Helper()
	key := newTestECKey(t)
	jwksURL, jwksClient := serveStaticJWKS(t, key, idJAGTestKID)

	store := memory.New()
	t.Cleanup(func() { store.Stop() })

	logger, audit := captureLogger()
	srv, err := New(mock.NewProvider(), store, store, store, idJAGTestConfig(t), logger)
	require.NoError(t, err)
	srv.Auditor = security.NewAuditor(logger, true)

	entry.Issuer = idJAGTestIdP
	entry.JwksURL = jwksURL
	v, err := newOIDCValidatorWithClient([]TrustedIssuer{entry}, jwksClient)
	require.NoError(t, err)
	srv.trustedIssuerValidator = v

	h := &idJAGHarness{srv: srv, store: store, key: key, audit: audit}
	h.saveClient(t, ClientTypeConfidential, GrantTypeJWTBearer)
	return h
}

func (h *idJAGHarness) saveClient(t *testing.T, clientType string, grantTypes ...string) {
	t.Helper()
	require.NoError(t, h.store.SaveClient(t.Context(), &storage.Client{
		ClientID: idJAGTestClient, ClientType: clientType, GrantTypes: grantTypes,
	}))
}

// idJAGClaims are the claims of a valid ID-JAG for the harness's client and
// resource (draft-ietf-oauth-identity-assertion-authz-grant-06 §3.1).
func idJAGClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":            idJAGTestIdP,
		"sub":            idJAGTestSubject,
		"aud":            idJAGTestIssuer,
		"client_id":      idJAGTestClient,
		"jti":            generateRandomToken(),
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"resource":       idJAGTestResource,
		"scope":          "mcp",
		"email":          "user@example.com",
		"email_verified": true,
	}
}

func (h *idJAGHarness) sign(t *testing.T, typ string, claims map[string]any) string {
	t.Helper()
	options := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", idJAGTestKID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.key}, options)
	require.NoError(t, err)
	assertion, err := josejwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return assertion
}

func (h *idJAGHarness) exchange(t *testing.T, assertion string) (map[string]any, string, error) {
	t.Helper()
	return h.exchangeScope(t, assertion, "")
}

func (h *idJAGHarness) exchangeScope(t *testing.T, assertion, scope string) (map[string]any, string, error) {
	t.Helper()
	token, scope, err := h.srv.ExchangeIDJAG(t.Context(), IDJAGAccessTokenRequest{Assertion: assertion, ClientID: idJAGTestClient, Scope: scope})
	if err != nil {
		return nil, "", err
	}
	require.Empty(t, token.RefreshToken, "§4.4.4: no refresh token")
	claims, err := oidc.ParseUnverifiedClaims(token.AccessToken)
	require.NoError(t, err)
	return claims, scope, nil
}

func TestExchangeIDJAG_IssuesAccessTokenForTheResource(t *testing.T) {
	h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true})

	claims, scope, err := h.exchange(t, h.sign(t, idJAGType, idJAGClaims()))
	require.NoError(t, err)
	require.Equal(t, "mcp", scope)
	require.Equal(t, idJAGTestIssuer, claims["iss"])
	require.Equal(t, idJAGTestSubject, claims["sub"])
	require.Equal(t, idJAGTestResource, claims["aud"])
	require.Equal(t, idJAGTestClient, claims["client_id"])
	require.Equal(t, "mcp", claims["scope"])
	require.Equal(t, "user@example.com", claims["email"])

	audit := h.audit.String()
	require.True(t, containsAuditEvent(audit, security.EventTokenIssued))
	require.Contains(t, audit, GrantTypeJWTBearer)
	require.NotContains(t, audit, GrantTypeTokenExchange)
	require.Contains(t, audit, "assertion_iss:"+idJAGTestIdP)
}

func TestExchangeIDJAG_ResourceClaimArray(t *testing.T) {
	h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true})
	claims := idJAGClaims()
	claims["resource"] = []string{idJAGTestResource}

	accessToken, _, err := h.exchange(t, h.sign(t, idJAGType, claims))
	require.NoError(t, err)
	require.Equal(t, idJAGTestResource, accessToken["aud"])
}

func TestExchangeIDJAG_AdvertisedResources(t *testing.T) {
	const pathResource = idJAGTestIssuer + "/files"
	for _, resources := range [][]string{{pathResource}, {pathResource, idJAGTestResource}, {pathResource, "https://other.example.test/files"}} {
		t.Run(resources[len(resources)-1], func(t *testing.T) {
			h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true})
			h.srv.Config.ResourceMetadataByPath = map[string]ProtectedResourceConfig{
				"/files": {ResourceIdentifier: pathResource},
			}
			claims := idJAGClaims()
			claims["resource"] = resources
			accessToken, _, err := h.exchange(t, h.sign(t, idJAGType, claims))
			if resources[len(resources)-1] == "https://other.example.test/files" {
				require.ErrorIs(t, err, ErrInvalidGrant)
				return
			}
			require.NoError(t, err)
			require.Equal(t, pathResource, accessToken["aud"])
		})
	}
}

func TestExchangeIDJAG_OmitsEmailWithoutEmailVerified(t *testing.T) {
	h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true})
	claims := idJAGClaims()
	delete(claims, "email_verified")

	accessToken, _, err := h.exchange(t, h.sign(t, idJAGType, claims))
	require.NoError(t, err)
	require.NotContains(t, accessToken, "email")
}

func TestExchangeIDJAG_RefusalDoesNotLogClaimValues(t *testing.T) {
	h := newIDJAGHarness(t, TrustedIssuer{
		IdPAuthorizationServer: true, AllowedClaims: map[string]string{"email": "*@corp.example"},
	})
	claims := idJAGClaims()
	claims["email"] = "private@example.test"
	_, _, err := h.exchange(t, h.sign(t, idJAGType, claims))
	require.ErrorIs(t, err, ErrInvalidGrant)
	require.NotContains(t, h.audit.String(), claims["email"])
	require.Contains(t, h.audit.String(), "id_jag_invalid")
}

func TestExchangeIDJAG_AcceptsEachJTIOnce(t *testing.T) {
	h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true})
	assertion := h.sign(t, idJAGType, idJAGClaims())

	_, _, err := h.exchange(t, assertion)
	require.NoError(t, err)
	_, _, err = h.exchange(t, assertion)
	require.ErrorIs(t, err, ErrInvalidGrant)
}

func TestExchangeIDJAG_RefusesInvalidGrant(t *testing.T) {
	idP := TrustedIssuer{IdPAuthorizationServer: true}
	tests := []struct {
		name   string
		entry  TrustedIssuer
		typ    string
		mutate func(map[string]any)
	}{
		{name: "issuer is not an IdP Authorization Server", entry: TrustedIssuer{}},
		{name: "ID token typ", entry: idP, typ: "JWT"},
		{name: "access token typ", entry: idP, typ: "at+jwt"},
		{name: "aud is another server", entry: idP, mutate: func(c map[string]any) { c["aud"] = "https://other.example.com" }},
		{name: "aud is the resource", entry: idP, mutate: func(c map[string]any) { c["aud"] = idJAGTestResource }},
		{name: "aud with trailing slash", entry: idP, mutate: func(c map[string]any) { c["aud"] = idJAGTestIssuer + "/" }},
		{name: "aud array with two elements", entry: idP, mutate: func(c map[string]any) { c["aud"] = []string{idJAGTestIssuer, "https://other.example.com"} }},
		{name: "client_id of another client", entry: idP, mutate: func(c map[string]any) { c["client_id"] = "other" }},
		{name: "no client_id", entry: idP, mutate: func(c map[string]any) { delete(c, "client_id") }},
		{name: "no sub", entry: idP, mutate: func(c map[string]any) { delete(c, "sub") }},
		{name: "no sub with subject mapping", entry: TrustedIssuer{IdPAuthorizationServer: true, SubjectClaim: "email"}, mutate: func(c map[string]any) { delete(c, "sub") }},
		{name: "no jti", entry: idP, mutate: func(c map[string]any) { delete(c, "jti") }},
		{name: "no iat", entry: idP, mutate: func(c map[string]any) { delete(c, "iat") }},
		{name: "no exp", entry: idP, mutate: func(c map[string]any) { delete(c, "exp") }},
		{name: "expired", entry: idP, mutate: func(c map[string]any) {
			c["iat"] = time.Now().Add(-time.Hour).Unix()
			c["exp"] = time.Now().Add(-50 * time.Minute).Unix()
		}},
		{name: "cnf", entry: idP, mutate: func(c map[string]any) { c["cnf"] = map[string]any{"jkt": "thumbprint"} }},
		{name: "no resource", entry: idP, mutate: func(c map[string]any) { delete(c, "resource") }},
		{name: "resource with trailing slash", entry: idP, mutate: func(c map[string]any) { c["resource"] = idJAGTestResource + "/" }},
		{name: "tenant", entry: idP, mutate: func(c map[string]any) { c["tenant"] = "other" }},
		{name: "aud_tenant", entry: idP, mutate: func(c map[string]any) { c["aud_tenant"] = "other" }},
		{name: "authorization_details", entry: idP, mutate: func(c map[string]any) { c["authorization_details"] = []any{map[string]any{"type": "payment"}} }},
		{name: "scope array", entry: idP, mutate: func(c map[string]any) { c["scope"] = []string{"mcp"} }},
		{name: "scope with tab", entry: idP, mutate: func(c map[string]any) { c["scope"] = "mcp\tadmin" }},
		{name: "empty scope claim", entry: idP, mutate: func(c map[string]any) { c["scope"] = "" }},
		{name: "resource of another server", entry: idP, mutate: func(c map[string]any) { c["resource"] = "https://other.example.com/mcp" }},
		{name: "resource array naming another server", entry: idP, mutate: func(c map[string]any) {
			c["resource"] = []string{idJAGTestResource, "https://other.example.com/mcp"}
		}},
		{name: "empty resource array", entry: idP, mutate: func(c map[string]any) { c["resource"] = []string{} }},
		{name: "duplicate resources", entry: idP, mutate: func(c map[string]any) { c["resource"] = []string{idJAGTestResource, idJAGTestResource} }},
		{name: "claim outside AllowedClaims", entry: TrustedIssuer{IdPAuthorizationServer: true, AllowedClaims: map[string]string{"email": "*@corp.example"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newIDJAGHarness(t, tt.entry)
			claims := idJAGClaims()
			if tt.mutate != nil {
				tt.mutate(claims)
			}
			typ := tt.typ
			if typ == "" {
				typ = idJAGType
			}
			_, _, err := h.exchange(t, h.sign(t, typ, claims))
			require.ErrorIs(t, err, ErrInvalidGrant)
			require.True(t, containsAuditEvent(h.audit.String(), security.EventAuthFailure))
		})
	}
}

func TestExchangeIDJAG_ScopeBoundedByIssuer(t *testing.T) {
	t.Run("narrowed to AllowedScopes", func(t *testing.T) {
		h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true, AllowedScopes: []string{"mcp"}})
		claims := idJAGClaims()
		claims["scope"] = "mcp admin"
		_, scope, err := h.exchange(t, h.sign(t, idJAGType, claims))
		require.NoError(t, err)
		require.Equal(t, "mcp", scope)
	})
	t.Run("no scope claim grants AllowedScopes", func(t *testing.T) {
		h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true, AllowedScopes: []string{"mcp"}})
		claims := idJAGClaims()
		delete(claims, "scope")
		_, scope, err := h.exchange(t, h.sign(t, idJAGType, claims))
		require.NoError(t, err)
		require.Equal(t, "mcp", scope)
	})
	t.Run("nothing grantable", func(t *testing.T) {
		h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true, AllowedScopes: []string{"mcp"}})
		claims := idJAGClaims()
		claims["scope"] = "admin"
		_, _, err := h.exchange(t, h.sign(t, idJAGType, claims))
		require.ErrorIs(t, err, ErrInvalidScope)
	})
}

// RFC 7521 §4.1: the requested scope must be equal to or lesser than the scope
// granted, which is the ID-JAG's scope claim bounded by AllowedScopes.
func TestExchangeIDJAG_RequestedScopeOnlyNarrows(t *testing.T) {
	tests := []struct {
		name          string
		allowedScopes []string
		idJAGScope    any
		requested     string
		want          string
		wantErr       error
	}{
		{name: "narrows the scope claim", idJAGScope: "mcp admin", requested: "admin", want: "admin"},
		{name: "equals the scope claim", idJAGScope: "mcp admin", requested: "admin mcp", want: "admin mcp"},
		{name: "narrows AllowedScopes without a scope claim", allowedScopes: []string{"mcp", "admin"}, requested: "mcp", want: "mcp"},
		{name: "beyond the scope claim", idJAGScope: "mcp", requested: "mcp admin", wantErr: ErrInvalidScope},
		{name: "beyond AllowedScopes", allowedScopes: []string{"mcp"}, idJAGScope: "mcp admin", requested: "admin", wantErr: ErrInvalidScope},
		{name: "nothing granted to narrow", requested: "mcp", wantErr: ErrInvalidScope},
		{name: "invalid scope separator", idJAGScope: "mcp admin", requested: "mcp\tadmin", wantErr: ErrInvalidScope},
		{name: "empty scope token", idJAGScope: "mcp admin", requested: "mcp  admin", wantErr: ErrInvalidScope},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true, AllowedScopes: tt.allowedScopes})
			claims := idJAGClaims()
			delete(claims, "scope")
			if tt.idJAGScope != nil {
				claims["scope"] = tt.idJAGScope
			}
			accessToken, scope, err := h.exchangeScope(t, h.sign(t, idJAGType, claims), tt.requested)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				require.Contains(t, h.audit.String(), "id_jag_scope_not_granted")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, scope)
			require.Equal(t, tt.want, accessToken["scope"])
		})
	}
}

func TestExchangeIDJAG_RefusedScopeDoesNotSpendTheJTI(t *testing.T) {
	h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true})
	assertion := h.sign(t, idJAGType, idJAGClaims())
	_, _, err := h.exchangeScope(t, assertion, "admin")
	require.ErrorIs(t, err, ErrInvalidScope)
	_, scope, err := h.exchange(t, assertion)
	require.NoError(t, err)
	require.Equal(t, "mcp", scope)
}

func TestExchangeIDJAG_AppliesServerAndClientScopeRestrictions(t *testing.T) {
	for _, restriction := range []string{"server", "client"} {
		t.Run(restriction, func(t *testing.T) {
			h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true})
			if restriction == "server" {
				h.srv.Config.SupportedScopes = []string{"mcp"}
			} else {
				client, err := h.store.GetClient(t.Context(), idJAGTestClient)
				require.NoError(t, err)
				client.Scopes = []string{"mcp"}
				require.NoError(t, h.store.SaveClient(t.Context(), client))
			}
			claims := idJAGClaims()
			claims["scope"] = "mcp admin"
			assertion := h.sign(t, idJAGType, claims)
			_, _, err := h.exchangeScope(t, assertion, "admin")
			require.ErrorIs(t, err, ErrInvalidScope)
			require.Contains(t, h.audit.String(), "id_jag_scope_not_granted")
			accessToken, scope, err := h.exchange(t, assertion)
			require.NoError(t, err)
			require.Equal(t, "mcp", scope)
			require.Equal(t, "mcp", accessToken["scope"])
		})
	}
}

func TestExchangeIDJAG_RequiresConfidentialClientRegisteredForTheGrant(t *testing.T) {
	tests := []struct {
		name       string
		clientType string
		grantTypes []string
		want       error
	}{
		{name: "not registered for the grant", clientType: ClientTypeConfidential, grantTypes: []string{GrantTypeTokenExchange}, want: ErrJWTBearerGrantNotRegistered},
		{name: "public client", clientType: ClientTypePublic, grantTypes: []string{GrantTypeJWTBearer}, want: ErrJWTBearerClientRequired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true})
			h.saveClient(t, tt.clientType, tt.grantTypes...)
			_, _, err := h.exchange(t, h.sign(t, idJAGType, idJAGClaims()))
			require.ErrorIs(t, err, tt.want)
			require.NotErrorIs(t, err, ErrExchangeClientRequired)
			require.NotErrorIs(t, err, ErrExchangeGrantNotRegistered)
		})
	}
}

func TestExchangeIDJAG_IDJAGIsNotABearer(t *testing.T) {
	h := newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true, AllowedAudiences: []string{idJAGTestIssuer}})
	_, err := h.srv.AcceptTrustedIssuerToken(t.Context(), h.sign(t, idJAGType, idJAGClaims()))
	require.Error(t, err)
}

func TestNewOIDCValidator_RefusesIDJAGTypAsBearer(t *testing.T) {
	_, err := NewOIDCValidator([]TrustedIssuer{{
		Issuer: idJAGTestIdP, JwksURL: idJAGTestIdP + "/keys", AcceptedTypHeaders: []string{idJAGType},
	}})
	require.ErrorContains(t, err, idJAGType)
}

func TestNew_IdPAuthorizationServerRequiresJWTAccessTokens(t *testing.T) {
	store := memory.New()
	t.Cleanup(func() { store.Stop() })
	config := idJAGTestConfig(t)
	config.AccessTokenFormat = ""
	_, err := New(mock.NewProvider(), store, store, store, config, nil, WithTrustedIssuers([]TrustedIssuer{{
		Issuer: idJAGTestIdP, JwksURL: idJAGTestIdP + "/keys", IdPAuthorizationServer: true,
	}}))
	require.ErrorContains(t, err, "AccessTokenFormat=jwt")
}

func TestAcceptsIDJAGs(t *testing.T) {
	require.False(t, newIDJAGHarness(t, TrustedIssuer{}).srv.AcceptsIDJAGs())
	require.True(t, newIDJAGHarness(t, TrustedIssuer{IdPAuthorizationServer: true}).srv.AcceptsIDJAGs())
}
