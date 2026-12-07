package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

func TestClientMetadataPrivateKeyJWT(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "client", Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	assertionClient := func() ClientMetadata {
		return ClientMetadata{
			ClientID:                    "https://client.example.com/oauth-client-id-jag.json",
			ClientName:                  "Example client",
			GrantTypes:                  []string{GrantTypeJWTBearer},
			TokenEndpointAuthMethod:     TokenEndpointAuthMethodPrivateKeyJWT,
			TokenEndpointAuthSigningAlg: SigningAlgorithmES256,
			JWKS:                        keys,
		}
	}
	for _, testCase := range []struct {
		name     string
		mutate   func(*ClientMetadata)
		expected string
	}{
		{name: "jwt-bearer client without redirect URIs"},
		{name: "jwt-bearer client with redirect URIs", mutate: func(metadata *ClientMetadata) {
			metadata.RedirectURIs = []string{"https://client.example.com/callback"}
		}},
		{name: "invalid redirect URI", mutate: func(metadata *ClientMetadata) {
			metadata.RedirectURIs = []string{"http://client.example.com/callback"}
		}, expected: "redirect_uri"},
		{name: "default grant", mutate: func(metadata *ClientMetadata) { metadata.GrantTypes = nil }, expected: GrantTypeJWTBearer},
		{name: "authorization code grant", mutate: func(metadata *ClientMetadata) {
			metadata.GrantTypes = []string{grantTypeAuthorizationCode, "refresh_token"}
			metadata.RedirectURIs = []string{"https://client.example.com/callback"}
		}, expected: GrantTypeJWTBearer},
		{name: "additional token exchange grant", mutate: func(metadata *ClientMetadata) {
			metadata.GrantTypes = append(metadata.GrantTypes, GrantTypeTokenExchange)
		}, expected: GrantTypeJWTBearer},
		{name: "response types", mutate: func(metadata *ClientMetadata) {
			metadata.ResponseTypes = []string{responseTypeCode}
		}, expected: GrantTypeJWTBearer},
		{name: "missing keys", mutate: func(metadata *ClientMetadata) { metadata.JWKS = nil }, expected: "jwks"},
		{name: "keys by reference", mutate: func(metadata *ClientMetadata) {
			metadata.JWKS = nil
			metadata.JWKSURI = "https://client.example.com/jwks.json"
		}, expected: "jwks_uri"},
		{name: "missing signing algorithm", mutate: func(metadata *ClientMetadata) {
			metadata.TokenEndpointAuthSigningAlg = ""
		}, expected: "signing algorithm"},
		{name: "missing name", mutate: func(metadata *ClientMetadata) { metadata.ClientName = "" }, expected: "client_name"},
		{name: "symmetric JWT authentication", mutate: func(metadata *ClientMetadata) {
			metadata.TokenEndpointAuthMethod = "client_secret_jwt"
		}, expected: "token_endpoint_auth_method"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			metadata := assertionClient()
			if testCase.mutate != nil {
				testCase.mutate(&metadata)
			}
			err := validateClientMetadata(&metadata)
			if testCase.expected != "" {
				require.ErrorContains(t, err, testCase.expected)
				return
			}
			require.NoError(t, err)
			client := metadataToClient(&metadata)
			require.True(t, client.IsConfidential())
			require.NotEmpty(t, client.JWKS)
		})
	}
}

func TestPublicClientMetadataStillRequiresRedirectURIs(t *testing.T) {
	err := validateClientMetadata(&ClientMetadata{
		ClientID:                "https://client.example.com/oauth-client.json",
		ClientName:              "Example client",
		TokenEndpointAuthMethod: TokenEndpointAuthMethodNone,
	})
	require.ErrorContains(t, err, "redirect_uri")
}
