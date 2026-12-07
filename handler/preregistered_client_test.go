package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

func TestPreRegisteredClientAuthenticatesAtTheTokenEndpoint(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "matrix", Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	store := memory.New()
	t.Cleanup(store.Stop)
	exchanger := &stubExchanger{result: happyDownstreamResult()}
	srv, err := server.New(mock.NewProvider(), store, store, store, &server.Config{
		Issuer:                       "https://broker.example.com",
		TokenExchangeClientAudiences: map[string][]string{"gateway": {"gaggle"}},
		PreRegisteredClients: []server.ClientMetadata{{
			ClientID:                    "gateway",
			GrantTypes:                  []string{server.GrantTypeTokenExchange},
			TokenEndpointAuthMethod:     server.TokenEndpointAuthMethodPrivateKeyJWT,
			TokenEndpointAuthSigningAlg: "ES256",
			JWKS:                        jwks,
		}},
	}, nil,
		server.WithSubjectTokenValidator(server.SubjectTokenTypeIDToken, &fakeSubjectValidator{identity: server.SubjectIdentity{Subject: "user@example.com", Issuer: "https://dex.example.com"}}),
		server.WithExchanger(exchanger),
	)
	require.NoError(t, err)
	handler := New(srv, nil)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	response := matrixTokenRequest(t, handler, matrixClient{client: &storage.Client{ClientID: "gateway"}, key: otherKey}, "private_key_jwt", brokeredExchangeForm())
	require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	require.Equal(t, "invalid_client", decodeErrorResponse(t, response).Error)
	require.Nil(t, exchanger.gotReq)

	response = matrixTokenRequest(t, handler, matrixClient{client: &storage.Client{ClientID: "gateway"}, key: key}, "private_key_jwt", brokeredExchangeForm())
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Equal(t, "gateway", exchanger.gotReq.ClientID)
}

func TestPreRegisteredClientExchangesIDJAGForAccessToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "matrix", Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	harness := newJWTBearerHarness(t, true, server.ClientMetadata{
		ClientID: "id-jag-client", GrantTypes: []string{server.GrantTypeJWTBearer},
		RedirectURIs:                []string{"http://localhost:3000/callback"},
		TokenEndpointAuthMethod:     server.TokenEndpointAuthMethodPrivateKeyJWT,
		TokenEndpointAuthSigningAlg: "ES256", JWKS: jwks,
	})
	harness.client = matrixClient{client: &storage.Client{ClientID: "id-jag-client"}, key: key}
	trustClient(harness.handler.server, harness.client.client.ClientID)
	authorizationResponse := httptest.NewRecorder()
	authorizationRequest := httptest.NewRequest(http.MethodGet, "/authorize?"+url.Values{
		"response_type": {"code"}, "client_id": {harness.client.client.ClientID},
		"redirect_uri": {"http://localhost:3000/callback"}, "state": {"client-state"},
	}.Encode(), nil)
	harness.handler.ServeAuthorization(authorizationResponse, authorizationRequest)
	require.Equal(t, http.StatusFound, authorizationResponse.Code, authorizationResponse.Body.String())
	errorRedirect, err := url.Parse(authorizationResponse.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "unauthorized_client", errorRedirect.Query().Get("error"))
	require.Equal(t, "client-state", errorRedirect.Query().Get("state"))
	for _, form := range []url.Values{
		{"grant_type": {"authorization_code"}, "code": {"unused-code"}, "redirect_uri": {"https://client.example.test/callback"}},
		{"grant_type": {"refresh_token"}, "refresh_token": {"unused-refresh"}},
	} {
		response := matrixTokenRequest(t, harness.handler, harness.client, "private_key_jwt", form)
		require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
		require.Equal(t, "unauthorized_client", decodeErrorResponse(t, response).Error)
	}
	grant := harness.idJAG(t)
	response := harness.request(t, "private_key_jwt", url.Values{"assertion": {grant}})
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	accessToken, ok := body["access_token"].(string)
	require.True(t, ok)
	_, err = harness.handler.server.ValidateToken(t.Context(), accessToken)
	require.NoError(t, err)
	require.NotContains(t, body, "refresh_token")
	response = harness.request(t, "private_key_jwt", url.Values{"assertion": {grant}})
	require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
	require.Equal(t, "invalid_grant", decodeErrorResponse(t, response).Error)
}
