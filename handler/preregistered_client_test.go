package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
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
