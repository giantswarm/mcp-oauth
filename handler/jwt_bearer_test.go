package handler

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

const (
	jwtBearerTestIdP      = "https://idp.test.example"
	jwtBearerTestIssuer   = "https://mcp.test.example"
	jwtBearerTestResource = "https://mcp.test.example/mcp"
)

type jwtBearerHarness struct {
	handler *Handler
	idPKey  *ecdsa.PrivateKey
	client  matrixClient
}

func newJWTBearerHarness(t *testing.T, idPAuthorizationServer bool, preRegisteredClients ...server.ClientMetadata) *jwtBearerHarness {
	t.Helper()
	return newJWTBearerHarnessWithConfig(t, idPAuthorizationServer, func(config *server.Config) {
		config.PreRegisteredClients = preRegisteredClients
	})
}

func newJWTBearerHarnessWithConfig(t *testing.T, idPAuthorizationServer bool, configure func(*server.Config)) *jwtBearerHarness {
	t.Helper()
	idPKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &idPKey.PublicKey, KeyID: "idp", Algorithm: "ES256", Use: "sig"}}}
	jwksServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	t.Cleanup(jwksServer.Close)
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(jwksServer.Certificate())

	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	store := memory.New()
	t.Cleanup(store.Stop)
	config := &server.Config{
		Issuer:                      jwtBearerTestIssuer,
		ResourceIdentifier:          jwtBearerTestResource,
		SupportedScopes:             []string{"mcp", "read"},
		DisableDNSValidation:        true,
		AccessTokenFormat:           server.AccessTokenFormatJWT,
		AccessTokenSigningKey:       signingKey,
		AccessTokenSigningKeyID:     "as",
		AccessTokenSigningAlgorithm: server.SigningAlgorithmES256,
	}
	configure(config)
	srv, err := server.New(mock.NewProvider(), store, store, store, config, nil, server.WithTrustedIssuers([]server.TrustedIssuer{{
		Issuer: jwtBearerTestIdP, JwksURL: jwksServer.URL, RootCAs: rootCAs,
		AllowPrivateIPJWKS:     true, //nolint:staticcheck // the JWKS server is on loopback, which a host list does not lift
		AllowedAudiences:       []string{jwtBearerTestResource},
		IdPAuthorizationServer: idPAuthorizationServer,
	}}))
	require.NoError(t, err)

	handler := New(srv, nil)
	client := newMatrixClient(t, handler, "client_secret_basic")
	client.client.GrantTypes = append(client.client.GrantTypes, server.GrantTypeJWTBearer)
	client.client.Scopes = []string{"mcp", "read"}
	require.NoError(t, srv.SaveClient(t.Context(), client.client))
	return &jwtBearerHarness{handler: handler, idPKey: idPKey, client: client}
}

func (h *jwtBearerHarness) idJAG(t *testing.T) string {
	t.Helper()
	now := time.Now()
	options := (&jose.SignerOptions{}).WithType("oauth-id-jag+jwt").WithHeader("kid", "idp")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: h.idPKey}, options)
	require.NoError(t, err)
	assertion, err := josejwt.Signed(signer).Claims(map[string]any{
		"iss": jwtBearerTestIdP, "sub": "user-1", "aud": jwtBearerTestIssuer,
		"client_id": h.client.client.ClientID, "jti": rand.Text(),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"resource": jwtBearerTestResource, "scope": "mcp read",
	}).Serialize()
	require.NoError(t, err)
	return assertion
}

func (h *jwtBearerHarness) request(t *testing.T, method string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	form.Set("grant_type", server.GrantTypeJWTBearer)
	return matrixTokenRequest(t, h.handler, h.client, method, form)
}

func TestJWTBearerGrant_StandardTokenResponse(t *testing.T) {
	h := newJWTBearerHarness(t, true)

	response := h.request(t, "client_secret_basic", url.Values{"assertion": {h.idJAG(t)}})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	require.NotEmpty(t, body["access_token"])
	require.Equal(t, "Bearer", body["token_type"])
	require.Equal(t, "mcp read", body["scope"])
	require.Positive(t, body["expires_in"])
	require.NotContains(t, body, "refresh_token", "§4.4.4")
	require.NotContains(t, body, "issued_token_type", "§4.4.2: a standard token response")
}

func TestJWTBearerGrant_Errors(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		form       func(h *jwtBearerHarness) url.Values
		wantStatus int
		wantError  string
	}{
		{
			name: "assertion is not an ID-JAG for this server", method: "client_secret_basic",
			form:       func(*jwtBearerHarness) url.Values { return url.Values{"assertion": {"a.b.c"}} },
			wantStatus: http.StatusBadRequest, wantError: "invalid_grant",
		},
		{
			name: "no assertion", method: "client_secret_basic",
			form:       func(*jwtBearerHarness) url.Values { return url.Values{} },
			wantStatus: http.StatusBadRequest, wantError: "invalid_request",
		},
		{
			name: "empty assertion", method: "client_secret_basic",
			form:       func(*jwtBearerHarness) url.Values { return url.Values{"assertion": {""}} },
			wantStatus: http.StatusBadRequest, wantError: "invalid_request",
		},
		{
			name: "repeated assertion", method: "client_secret_basic",
			form:       func(h *jwtBearerHarness) url.Values { return url.Values{"assertion": {h.idJAG(t), h.idJAG(t)}} },
			wantStatus: http.StatusBadRequest, wantError: "invalid_request",
		},
		{
			name: "scope beyond the ID-JAG", method: "client_secret_basic",
			form: func(h *jwtBearerHarness) url.Values {
				return url.Values{"assertion": {h.idJAG(t)}, "scope": {"mcp admin"}}
			},
			wantStatus: http.StatusBadRequest, wantError: "invalid_scope",
		},
		{
			name: "repeated scope", method: "client_secret_basic",
			form: func(h *jwtBearerHarness) url.Values {
				return url.Values{"assertion": {h.idJAG(t)}, "scope": {"mcp", "read"}}
			},
			wantStatus: http.StatusBadRequest, wantError: "invalid_request",
		},
		{
			name: "no client authentication", method: "none",
			form:       func(h *jwtBearerHarness) url.Values { return url.Values{"assertion": {h.idJAG(t)}} },
			wantStatus: http.StatusUnauthorized, wantError: "invalid_client",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newJWTBearerHarness(t, true)
			response := h.request(t, tt.method, tt.form(h))
			require.Equal(t, tt.wantStatus, response.Code, response.Body.String())
			require.Equal(t, tt.wantError, decodeErrorResponse(t, response).Error)
		})
	}
}

func TestJWTBearerGrant_RefusesAssertionInQuery(t *testing.T) {
	harness := newJWTBearerHarness(t, true)
	form := url.Values{"grant_type": {server.GrantTypeJWTBearer}}
	request := httptest.NewRequest(http.MethodPost, "/oauth/token?assertion="+url.QueryEscape(harness.idJAG(t)), strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	harness.handler.ServeToken(response, request)
	require.Equal(t, http.StatusBadRequest, response.Code)
	require.Equal(t, "invalid_request", decodeErrorResponse(t, response).Error)
}

func TestJWTBearerGrant_PublicClientRequiresAuthentication(t *testing.T) {
	harness := newJWTBearerHarness(t, true)
	var logs bytes.Buffer
	harness.handler.server.Auditor = security.NewAuditor(slog.New(slog.NewJSONHandler(&logs, nil)), true)
	client, _, err := harness.handler.server.RegisterClient(t.Context(), "public", server.ClientTypePublic,
		server.TokenEndpointAuthMethodNone, []string{"http://localhost:3000/callback"}, nil, "192.0.2.1", 100)
	require.NoError(t, err)
	client.GrantTypes = []string{server.GrantTypeJWTBearer}
	require.NoError(t, harness.handler.server.SaveClient(t.Context(), client))
	harness.client = matrixClient{client: client}
	response := harness.request(t, "none", url.Values{"assertion": {harness.idJAG(t)}})
	require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	require.Equal(t, "invalid_client", decodeErrorResponse(t, response).Error)
	require.True(t, auditAuthFailureWithReason(t, &logs, "jwt_bearer_public_client"))
}

func TestJWTBearerGrant_ScopeNarrowsTheGrant(t *testing.T) {
	h := newJWTBearerHarness(t, true)

	response := h.request(t, "client_secret_basic", url.Values{"assertion": {h.idJAG(t)}, "scope": {"read"}})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	require.Equal(t, "read", body["scope"])
}

func TestJWTBearerGrant_UnsupportedWithoutIdPAuthorizationServer(t *testing.T) {
	h := newJWTBearerHarness(t, false)
	response := h.request(t, "client_secret_basic", url.Values{"assertion": {h.idJAG(t)}})
	require.Equal(t, http.StatusBadRequest, response.Code)
	require.Equal(t, "unsupported_grant_type", decodeErrorResponse(t, response).Error)
}

func TestJWTBearerGrant_Metadata(t *testing.T) {
	for _, accepts := range []bool{true, false} {
		metadata := newJWTBearerHarness(t, accepts).handler.buildAuthServerMetadata()
		if accepts {
			require.Contains(t, metadata["grant_types_supported"], server.GrantTypeJWTBearer)
			require.Equal(t, []string{server.GrantProfileIDJAG}, metadata["authorization_grant_profiles_supported"])
			continue
		}
		require.NotContains(t, metadata["grant_types_supported"], server.GrantTypeJWTBearer)
		require.NotContains(t, metadata, "authorization_grant_profiles_supported")
	}
}
