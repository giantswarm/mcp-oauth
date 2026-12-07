package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage"
)

func assertionClientMetadata(t *testing.T, clientID string, key *ecdsa.PrivateKey) server.ClientMetadata {
	t.Helper()
	keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "matrix", Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	return server.ClientMetadata{
		ClientID:                    clientID,
		ClientName:                  "Assertion client",
		GrantTypes:                  []string{server.GrantTypeJWTBearer},
		TokenEndpointAuthMethod:     server.TokenEndpointAuthMethodPrivateKeyJWT,
		TokenEndpointAuthSigningAlg: "ES256",
		JWKS:                        keys,
	}
}

func requireCIMDClientRedeemsIDJAG(t *testing.T, harness *jwtBearerHarness, key *ecdsa.PrivateKey) {
	t.Helper()
	clientID := harness.client.client.ClientID

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	harness.client = matrixClient{client: &storage.Client{ClientID: clientID}, key: otherKey}
	response := harness.request(t, "private_key_jwt", url.Values{"assertion": {harness.idJAG(t)}})
	require.Equal(t, http.StatusUnauthorized, response.Code, response.Body.String())
	require.Equal(t, "invalid_client", decodeErrorResponse(t, response).Error)

	harness.client = matrixClient{client: &storage.Client{ClientID: clientID}, key: key}
	grant := harness.idJAG(t)
	response = harness.request(t, "private_key_jwt", url.Values{"assertion": {grant}})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	accessToken, ok := body["access_token"].(string)
	require.True(t, ok)
	userInfo, err := harness.handler.server.ValidateToken(t.Context(), accessToken)
	require.NoError(t, err)
	require.Equal(t, "user-1", userInfo.ID)
	require.NotContains(t, body, "refresh_token")

	response = harness.request(t, "private_key_jwt", url.Values{"assertion": {grant}})
	require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	require.Equal(t, "invalid_grant", decodeErrorResponse(t, response).Error)

	authorizationResponse := httptest.NewRecorder()
	harness.handler.ServeAuthorization(authorizationResponse, httptest.NewRequest(http.MethodGet, "/authorize?"+url.Values{
		"response_type": {"code"}, "client_id": {clientID},
		"redirect_uri": {"https://client.example.test/callback"}, "state": {"client-state"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
	}.Encode(), nil))
	location, err := url.Parse(authorizationResponse.Header().Get("Location"))
	require.NoError(t, err)
	require.Empty(t, location.Query().Get("code"), "a jwt-bearer client must not receive an authorization code")
}

func TestPinnedClientIDMetadataDocumentRedeemsIDJAG(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientID := "https://client.example.test/oauth-client-id-jag.json"
	harness := newJWTBearerHarnessWithConfig(t, true, func(config *server.Config) {
		config.EnableClientIDMetadataDocuments = true
		config.PreRegisteredClientIDMetadataDocuments = []server.ClientMetadata{assertionClientMetadata(t, clientID, key)}
	})
	harness.client = matrixClient{client: &storage.Client{ClientID: clientID}, key: key}
	requireCIMDClientRedeemsIDJAG(t, harness, key)
}

func TestFetchedClientIDMetadataDocumentRedeemsIDJAG(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var document server.ClientMetadata
	documentServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(document)
	}))
	t.Cleanup(documentServer.Close)
	clientID := documentServer.URL + "/oauth-client-id-jag.json"
	document = assertionClientMetadata(t, clientID, key)
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(documentServer.Certificate())
	harness := newJWTBearerHarnessWithConfig(t, true, func(config *server.Config) {
		config.EnableClientIDMetadataDocuments = true
		config.ClientMetadataRootCAs = rootCAs
		config.ClientMetadataFetchTimeout = 5 * time.Second
		config.AllowPrivateIPClientMetadata = true //nolint:staticcheck // the document server is on loopback, which a host list does not lift
	})
	harness.client = matrixClient{client: &storage.Client{ClientID: clientID}, key: key}
	requireCIMDClientRedeemsIDJAG(t, harness, key)
}
