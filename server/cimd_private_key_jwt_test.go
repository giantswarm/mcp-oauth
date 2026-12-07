package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	storagemock "github.com/giantswarm/mcp-oauth/storage/mock"
)

func TestClientMetadataPrivateKeyJWT(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keys, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "client", Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	privateKeyJWTClient := func() ClientMetadata {
		return ClientMetadata{
			ClientID:                    "https://client.example.com/oauth-client.json",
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
		{name: "advertised authentication method", mutate: func(metadata *ClientMetadata) {
			metadata.TokenEndpointAuthMethod = ""
			metadata.TokenEndpointAuthMethodsSupported = []string{TokenEndpointAuthMethodPrivateKeyJWT}
		}},
		{name: "prefer asymmetric authentication over none", mutate: func(metadata *ClientMetadata) {
			metadata.TokenEndpointAuthMethod = TokenEndpointAuthMethodNone
			metadata.TokenEndpointAuthMethodsSupported = []string{TokenEndpointAuthMethodNone, "unsupported", TokenEndpointAuthMethodPrivateKeyJWT}
		}},
		{name: "inconsistent authentication methods", mutate: func(metadata *ClientMetadata) {
			metadata.TokenEndpointAuthMethodsSupported = []string{TokenEndpointAuthMethodNone}
		}, expected: "must be included"},
		{name: "shared-secret authentication choice", mutate: func(metadata *ClientMetadata) {
			metadata.TokenEndpointAuthMethodsSupported = []string{TokenEndpointAuthMethodPrivateKeyJWT, TokenEndpointAuthMethodBasic, TokenEndpointAuthMethodPost, "client_secret_jwt"}
		}, expected: "shared-secret methods"},
		{name: "empty authentication methods", mutate: func(metadata *ClientMetadata) {
			metadata.TokenEndpointAuthMethod = ""
			metadata.TokenEndpointAuthMethodsSupported = []string{}
		}, expected: "no supported authentication method"},
		{name: "unsupported authentication methods", mutate: func(metadata *ClientMetadata) {
			metadata.TokenEndpointAuthMethod = ""
			metadata.TokenEndpointAuthMethodsSupported = []string{"unsupported"}
		}, expected: "no supported authentication method"},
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
		}},
		{name: "additional authorization code grant", mutate: func(metadata *ClientMetadata) {
			metadata.GrantTypes = append(metadata.GrantTypes, grantTypeAuthorizationCode, "refresh_token", "unsupported")
			metadata.ResponseTypes = []string{responseTypeCode, "token"}
		}},
		{name: "response types", mutate: func(metadata *ClientMetadata) {
			metadata.ResponseTypes = []string{responseTypeCode}
		}},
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
			metadata := privateKeyJWTClient()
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
			require.Equal(t, []string{GrantTypeJWTBearer}, client.GrantTypes)
			require.Empty(t, client.ResponseTypes)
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

func TestURLClientLookupStorageUnavailable(t *testing.T) {
	for _, fault := range storageFaults {
		t.Run(fault.name, func(t *testing.T) {
			fixture := newFaultyGrantFixture(t)
			fixture.srv.Config.EnableClientIDMetadataDocuments = true
			fixture.faulty.Fail(storagemock.OnOperation("get_client", fault.fault))
			_, err := fixture.srv.GetClient(t.Context(), "https://client.example.test/oauth-client.json")
			require.ErrorIs(t, err, ErrStorageUnavailable)
		})
	}
}
