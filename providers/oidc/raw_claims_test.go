package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"log/slog"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

func TestValidateIDTokenKeepsEveryClaim(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := publicJWKS(t, privateKey, "RS256", testKeyID)
	const jwksURL = "https://jwks.example.test/keys"
	client := &JWKSClient{cacheTTL: time.Minute, timeProvider: realTime{}, logger: slog.Default()}
	client.cache.Store(jwksURL, &cachedJWKS{keys: &jwks, fetchedAt: time.Now()})

	token := signTestToken(t, privateKey, jose.RS256, testKeyID, map[string]any{
		"iss":              "https://auth.example.com",
		"sub":              "user123",
		"aud":              "client-a",
		"exp":              time.Now().Add(time.Hour).Unix(),
		"federated_claims": map[string]any{"connector_id": "agents"},
		"actor.ate.dev":    map[string]any{"atespace": "team-a"},
	})

	claims, err := ValidateIDToken(t.Context(), token, client, jwksURL, "https://auth.example.com", []string{"client-a"})
	require.NoError(t, err)
	require.Equal(t, "user123", claims.Subject)
	require.Equal(t, map[string]any{"connector_id": "agents"}, claims.Raw["federated_claims"])
	require.Equal(t, map[string]any{"atespace": "team-a"}, claims.Raw["actor.ate.dev"])
	require.Equal(t, "user123", claims.Raw["sub"])
}
