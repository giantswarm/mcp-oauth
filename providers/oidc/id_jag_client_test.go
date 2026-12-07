package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

type idJAGTransport func(*http.Request) (*http.Response, error)

func (transport idJAGTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestIDJAGClientWireContract(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	publicKey, err := ClientAssertionPublicJWK(key)
	require.NoError(t, err)
	accessTokenRequests := 0
	assertions := map[string]bool{}
	transport := idJAGTransport(func(request *http.Request) (*http.Response, error) {
		require.NoError(t, request.ParseForm())
		body := `{"access_token":"grant","issued_token_type":"urn:ietf:params:oauth:token-type:id-jag","token_type":"N_A","scope":"read"}`
		if request.URL.Host == "dex.test" {
			require.Equal(t, "urn:ietf:params:oauth:token-type:id-jag", request.Form.Get("requested_token_type"))
			require.Equal(t, "https://backend.test/issuer/", request.Form.Get("audience"))
			require.Equal(t, "https://backend.test/mcp", request.Form.Get("resource"))
			require.Equal(t, "local", request.Form.Get("connector_id"))
			require.Equal(t, "read write", request.Form.Get("scope"))
			require.Empty(t, request.Form.Get("actor_token"))
		} else {
			accessTokenRequests++
			require.Equal(t, "urn:ietf:params:oauth:grant-type:jwt-bearer", request.Form.Get("grant_type"))
			require.Equal(t, "grant", request.Form.Get("assertion"))
			require.Equal(t, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", request.Form.Get("client_assertion_type"))
			require.Empty(t, request.Header.Get("Authorization"))
			require.Empty(t, request.Form.Get("scope"), "the ID-JAG carries the scopes granted by the IdP")
			assertion := request.Form.Get("client_assertion")
			require.False(t, assertions[assertion])
			assertions[assertion] = true
			parsed, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)
			require.Equal(t, publicKey.KeyID, parsed.Headers[0].KeyID, "the kid defaults to the published RFC 7638 thumbprint")
			require.Equal(t, "client-authentication+jwt", parsed.Headers[0].ExtraHeaders[jose.HeaderType])
			var claims jwt.Claims
			require.NoError(t, parsed.Claims(&key.PublicKey, &claims))
			require.Equal(t, "muster", claims.Issuer)
			require.Equal(t, "muster", claims.Subject)
			require.Equal(t, jwt.Audience{"https://backend.test/issuer/"}, claims.Audience)
			require.NotEmpty(t, claims.ID)
			require.WithinDuration(t, time.Now(), claims.IssuedAt.Time(), time.Second)
			require.WithinDuration(t, time.Now().Add(time.Minute), claims.Expiry.Time(), time.Second)
			body = `{"access_token":"backend-access","token_type":"Bearer","expires_in":90}`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})
	client := NewIDJAGClient(TokenExchangeClientOptions{AllowPrivateIP: true, HTTPClient: &http.Client{Transport: transport}})
	request := IDJAGRequest{TokenExchange: TokenExchangeRequest{TokenEndpoint: "https://dex.test/token", SubjectToken: "person-id-token", ConnectorID: "local", Scope: "read write"}, Issuer: "https://backend.test/issuer/", TokenEndpoint: "https://backend.test/token", Resource: "https://backend.test/mcp", ClientID: "muster", ClientAssertionSigner: key}
	for range 2 {
		response, err := client.Exchange(t.Context(), request)
		require.NoError(t, err)
		require.Equal(t, "backend-access", response.AccessToken)
		require.Equal(t, 90, response.ExpiresIn)
		require.Empty(t, response.RefreshToken)
	}
	require.Equal(t, 2, accessTokenRequests)
}

func TestClientAssertionKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	publicKey, err := ClientAssertionPublicJWK(key)
	require.NoError(t, err)
	require.True(t, publicKey.IsPublic(), "the published JWK never carries the private key")
	require.Equal(t, "ES256", publicKey.Algorithm)
	require.Equal(t, "sig", publicKey.Use)

	signer, keyID, err := IDJAGRequest{ClientAssertionSigningKey: key, ClientAssertionKeyID: "key-1"}.clientAssertionKey()
	require.NoError(t, err)
	require.Equal(t, key, signer, "the deprecated field still signs")
	require.Equal(t, "key-1", keyID, "an explicit kid wins")

	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, err = ClientAssertionPublicJWK(other)
	require.Error(t, err, "ES256 needs a P-256 key")
	_, _, err = IDJAGRequest{}.clientAssertionKey()
	require.Error(t, err)
}
