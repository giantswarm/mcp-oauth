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
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage"
)

func privateKeyJWTClientMetadata(t *testing.T, clientID string, key *ecdsa.PrivateKey) server.ClientMetadata {
	t.Helper()
	keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "matrix", Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	return server.ClientMetadata{
		ClientID:                    clientID,
		ClientName:                  "ID-JAG client",
		RedirectURIs:                []string{"https://client.example.test/callback"},
		GrantTypes:                  []string{server.GrantTypeJWTBearer},
		TokenEndpointAuthMethod:     server.TokenEndpointAuthMethodPrivateKeyJWT,
		TokenEndpointAuthSigningAlg: "ES256",
		JWKS:                        keys,
	}
}

func requireCIMDClientExchangesIDJAGForAccessToken(t *testing.T, harness *jwtBearerHarness, key *ecdsa.PrivateKey) {
	t.Helper()
	clientID := harness.client.client.ClientID
	var audit bytes.Buffer
	harness.handler.server.Auditor = security.NewAuditor(slog.New(slog.NewJSONHandler(&audit, nil)), true)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	harness.client = matrixClient{client: &storage.Client{ClientID: clientID}, key: otherKey}
	response := harness.request(t, "private_key_jwt", url.Values{"assertion": {harness.idJAG(t)}})
	require.Equal(t, http.StatusUnauthorized, response.Code, response.Body.String())
	require.Equal(t, "invalid_client", decodeErrorResponse(t, response).Error)
	require.True(t, auditAuthFailureWithReason(t, &audit, "assertion_signature"))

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
	require.True(t, auditAuthFailureWithReason(t, &audit, "id_jag_replayed"))

	authorizationResponse := httptest.NewRecorder()
	harness.handler.ServeAuthorization(authorizationResponse, httptest.NewRequest(http.MethodGet, "/authorize?"+url.Values{
		"response_type": {"code"}, "client_id": {clientID},
		"redirect_uri": {"https://client.example.test/callback"}, "state": {"client-state"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
	}.Encode(), nil))
	location, err := url.Parse(authorizationResponse.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, authorizationResponse.Code, authorizationResponse.Body.String())
	require.Equal(t, "unauthorized_client", location.Query().Get("error"))
	require.Equal(t, "client-state", location.Query().Get("state"))
	for _, form := range []url.Values{
		{"grant_type": {"authorization_code"}, "code": {"unused-code"}, "redirect_uri": {"https://client.example.test/callback"}},
		{"grant_type": {"refresh_token"}, "refresh_token": {"unused-refresh"}},
	} {
		response := matrixTokenRequest(t, harness.handler, harness.client, "private_key_jwt", form)
		require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
		require.Equal(t, "unauthorized_client", decodeErrorResponse(t, response).Error)
	}
	for _, endpoint := range []string{server.EndpointPathRevoke, server.EndpointPathIntrospect} {
		response := matrixClientRequest(t, harness.handler, endpoint, harness.client, "none", url.Values{"token": {accessToken}})
		require.Equal(t, http.StatusUnauthorized, response.Code, response.Body.String())
		require.Equal(t, "invalid_client", decodeErrorResponse(t, response).Error)
		_, err := harness.handler.server.ValidateToken(t.Context(), accessToken)
		require.NoError(t, err)
	}
	response = matrixClientRequest(t, harness.handler, server.EndpointPathIntrospect, harness.client, "private_key_jwt", url.Values{"token": {accessToken}})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var introspection map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &introspection))
	require.Equal(t, true, introspection["active"])
	response = matrixClientRequest(t, harness.handler, server.EndpointPathRevoke, harness.client, "private_key_jwt", url.Values{"token": {accessToken}})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	_, err = harness.handler.server.ValidateToken(t.Context(), accessToken)
	require.Error(t, err)
}

func TestPinnedClientIDMetadataDocumentExchangesIDJAGForAccessToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientID := "https://client.example.test/oauth-client.json"
	harness := newJWTBearerHarnessWithConfig(t, true, func(config *server.Config) {
		config.EnableClientIDMetadataDocuments = true
		document := privateKeyJWTClientMetadata(t, clientID, key)
		document.TokenEndpointAuthMethod = ""
		document.TokenEndpointAuthMethodsSupported = []string{server.TokenEndpointAuthMethodPrivateKeyJWT}
		config.PreRegisteredClientIDMetadataDocuments = []server.ClientMetadata{document}
	})
	harness.client = matrixClient{client: &storage.Client{ClientID: clientID}, key: key}
	requireCIMDClientExchangesIDJAGForAccessToken(t, harness, key)
	response := matrixTokenRequest(t, harness.handler, harness.client, "private_key_jwt", url.Values{
		"grant_type": {server.GrantTypeTokenExchange}, "subject_token": {"unused-token"}, "subject_token_type": {server.SubjectTokenTypeIDToken},
	})
	require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	require.Equal(t, "unauthorized_client", decodeErrorResponse(t, response).Error)
}

func TestFetchedClientIDMetadataDocumentExchangesIDJAGForAccessToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var document server.ClientMetadata
	documentServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(document)
	}))
	t.Cleanup(documentServer.Close)
	clientID := documentServer.URL + "/oauth-client.json"
	document = privateKeyJWTClientMetadata(t, clientID, key)
	document.TokenEndpointAuthMethod = ""
	document.TokenEndpointAuthMethodsSupported = []string{server.TokenEndpointAuthMethodPrivateKeyJWT}
	document.GrantTypes = append(document.GrantTypes, "authorization_code", "refresh_token", server.GrantTypeTokenExchange)
	document.ResponseTypes = []string{"code"}
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(documentServer.Certificate())
	harness := newJWTBearerHarnessWithConfig(t, true, func(config *server.Config) {
		config.EnableClientIDMetadataDocuments = true
		config.ClientMetadataRootCAs = rootCAs
		config.ClientMetadataFetchTimeout = 5 * time.Second
		config.AllowPrivateIPClientMetadata = true //nolint:staticcheck // the document server is on loopback, which a host list does not lift
	})
	harness.client = matrixClient{client: &storage.Client{ClientID: clientID}, key: key}
	requireCIMDClientExchangesIDJAGForAccessToken(t, harness, key)
	response := matrixTokenRequest(t, harness.handler, harness.client, "private_key_jwt", url.Values{
		"grant_type": {server.GrantTypeTokenExchange}, "subject_token": {"unused-token"}, "subject_token_type": {server.SubjectTokenTypeIDToken},
	})
	require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	require.Equal(t, "invalid_client", decodeErrorResponse(t, response).Error)
}

func TestFetchedCIMDClientKeyRotation(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var document atomic.Pointer[server.ClientMetadata]
	documentServer := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(writer).Encode(document.Load())
	}))
	t.Cleanup(documentServer.Close)
	clientID := documentServer.URL + "/oauth-client.json"
	metadata := privateKeyJWTClientMetadata(t, clientID, oldKey)
	document.Store(&metadata)
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(documentServer.Certificate())
	harness := newJWTBearerHarnessWithConfig(t, true, func(config *server.Config) {
		config.EnableClientIDMetadataDocuments = true
		config.AllowPrivateIPClientMetadata = true //nolint:staticcheck // the test metadata host is on loopback
		config.ClientMetadataRootCAs = rootCAs
	})
	for _, key := range []*ecdsa.PrivateKey{oldKey, newKey} {
		harness.client = matrixClient{client: &storage.Client{ClientID: clientID}, key: key}
		response := harness.request(t, "private_key_jwt", url.Values{"assertion": {harness.idJAG(t)}})
		if key == oldKey {
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		} else {
			require.Equal(t, http.StatusUnauthorized, response.Code, response.Body.String())
		}
	}
	rotated := privateKeyJWTClientMetadata(t, clientID, newKey)
	document.Store(&rotated)
	response := harness.request(t, "private_key_jwt", url.Values{"assertion": {harness.idJAG(t)}})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	harness.client.key = oldKey
	response = harness.request(t, "private_key_jwt", url.Values{"assertion": {harness.idJAG(t)}})
	require.Equal(t, http.StatusUnauthorized, response.Code, response.Body.String())
}

func TestRegisteredURLClientExchangesIDJAGForAccessToken(t *testing.T) {
	for _, enableCIMD := range []bool{false, true} {
		t.Run(map[bool]string{false: "CIMD disabled", true: "CIMD enabled"}[enableCIMD], func(t *testing.T) {
			var fetches atomic.Int32
			documentServer := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				fetches.Add(1)
				writer.WriteHeader(http.StatusForbidden)
			}))
			t.Cleanup(documentServer.Close)
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			clientID := documentServer.URL + "/client.json"
			harness := newJWTBearerHarnessWithConfig(t, true, func(config *server.Config) {
				config.EnableClientIDMetadataDocuments = enableCIMD
				if enableCIMD {
					config.RestrictClientMetadata = true
					config.ClientMetadataHosts = []string{"other.example.test"}
				}
				config.AllowPrivateIPClientMetadata = true //nolint:staticcheck // the test metadata host is on loopback
				config.ClientMetadataRootCAs = x509.NewCertPool()
				config.ClientMetadataRootCAs.AddCert(documentServer.Certificate())
			})
			metadata := privateKeyJWTClientMetadata(t, clientID, key)
			harness.client = matrixClient{client: &storage.Client{
				ClientID: clientID, ClientType: server.ClientTypeConfidential,
				TokenEndpointAuthMethod:     server.TokenEndpointAuthMethodPrivateKeyJWT,
				TokenEndpointAuthSigningAlg: "ES256", JWKS: metadata.JWKS,
				GrantTypes: []string{server.GrantTypeJWTBearer},
			}, key: key}
			require.NoError(t, harness.handler.server.SaveClient(t.Context(), harness.client.client))
			response := harness.request(t, "private_key_jwt", url.Values{"assertion": {harness.idJAG(t)}})
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			require.Zero(t, fetches.Load())
		})
	}
}
