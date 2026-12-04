package oauthconfig_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/valkey"
)

func TestSetupIDJAGReplayAcrossReplicasLive(t *testing.T) {
	address := os.Getenv("VALKEY_TEST_ADDR")
	if address == "" {
		t.Skip("set VALKEY_TEST_ADDR to run")
	}
	identityProviderKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	publicKeys := func(key *ecdsa.PrivateKey) jose.JSONWebKeySet {
		return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "test-key", Algorithm: "ES256", Use: "sig"}}}
	}
	identityProvider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		require.NoError(t, json.NewEncoder(w).Encode(publicKeys(identityProviderKey)))
	}))
	t.Cleanup(identityProvider.Close)
	roots := x509.NewCertPool()
	roots.AddCert(identityProvider.Certificate())
	settings := jwtSettings(newEncryptor(t))
	settings.ProtectedPaths = []string{"/mcp"}
	settings.Valkey = &valkey.Config{Address: address, KeyPrefix: fmt.Sprintf("id-jag-test:%d:", time.Now().UnixNano())}
	settings.TrustedIssuers = []server.TrustedIssuer{{
		Issuer: "https://idp.example.test", JwksURL: identityProvider.URL,
		RootCAs: roots, AllowPrivateIPJWKS: true, //nolint:staticcheck // the test JWKS endpoint uses loopback
		IdPAuthorizationServer: true,
	}}
	clientJWKS, err := json.Marshal(publicKeys(clientKey))
	require.NoError(t, err)
	var endpoints []string
	for range 2 {
		runtime, cleanup, err := oauthconfig.Setup(settings)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
		require.NoError(t, runtime.Server.SaveClient(t.Context(), &storage.Client{
			ClientID: "gateway", ClientType: server.ClientTypeConfidential,
			GrantTypes: []string{server.GrantTypeJWTBearer}, TokenEndpointAuthMethod: server.TokenEndpointAuthMethodPrivateKeyJWT,
			TokenEndpointAuthSigningAlg: "ES256", JWKS: clientJWKS,
		}))
		mux := http.NewServeMux()
		runtime.Handler.RegisterOAuthRoutes(mux, handler.OAuthRoutesOptions{MCPPath: "/mcp", IncludeMetadata: true})
		mux.Handle("/mcp", runtime.Handler.ValidateToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})))
		listener := httptest.NewServer(mux)
		t.Cleanup(listener.Close)
		endpoints = append(endpoints, listener.URL)
	}
	metadataResponse, err := http.Get(endpoints[0] + "/.well-known/oauth-protected-resource/mcp")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, metadataResponse.StatusCode)
	var metadata struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	require.NoError(t, json.NewDecoder(metadataResponse.Body).Decode(&metadata))
	require.NoError(t, metadataResponse.Body.Close())
	require.Equal(t, settings.Server.Issuer+"/mcp", metadata.Resource)
	require.Contains(t, metadata.AuthorizationServers, settings.Server.Issuer)
	sign := func(key *ecdsa.PrivateKey, typ string, claims map[string]any) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "test-key"))
		require.NoError(t, err)
		assertion, err := josejwt.Signed(signer).Claims(claims).Serialize()
		require.NoError(t, err)
		return assertion
	}
	now := time.Now()
	grant := sign(identityProviderKey, "oauth-id-jag+jwt", map[string]any{
		"iss": settings.TrustedIssuers[0].Issuer, "sub": "user-1", "aud": settings.Server.Issuer,
		"client_id": "gateway", "jti": rand.Text(), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"resource": metadata.Resource, "scope": "mcp",
	})
	var accessToken string
	for index, endpoint := range endpoints {
		clientAssertion := sign(clientKey, "client-authentication+jwt", map[string]any{
			"iss": "gateway", "sub": "gateway", "aud": settings.Server.Issuer,
			"jti": rand.Text(), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		})
		response, err := http.PostForm(endpoint+"/oauth/token", url.Values{
			"grant_type": {server.GrantTypeJWTBearer}, "assertion": {grant},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {clientAssertion},
		})
		require.NoError(t, err)
		var body map[string]any
		require.NoError(t, json.NewDecoder(response.Body).Decode(&body))
		require.NoError(t, response.Body.Close())
		if index == 0 {
			require.Equal(t, http.StatusOK, response.StatusCode, body)
			require.NotContains(t, body, "refresh_token")
			accessToken, _ = body["access_token"].(string)
			require.NotEmpty(t, accessToken)
			claims, err := oidc.ParseUnverifiedClaims(accessToken)
			require.NoError(t, err)
			require.Equal(t, metadata.Resource, claims["aud"])
		} else {
			require.Equal(t, http.StatusBadRequest, response.StatusCode, body)
			require.Equal(t, "invalid_grant", body["error"])
		}
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoints[1]+"/mcp", nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusNoContent, response.StatusCode)
}
