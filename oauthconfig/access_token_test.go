package oauthconfig_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
)

// thumbprint is the RFC 7638 JWK thumbprint of the public key of signer.
func thumbprint(t *testing.T, signer crypto.Signer) string {
	t.Helper()
	sum, err := (&jose.JSONWebKey{Key: signer.Public()}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(sum)
}

func jwtSettings(encryptor *security.Encryptor) oauthconfig.Settings {
	settings := resolvedGoogleSettings()
	settings.Server.AccessTokenFormat = server.AccessTokenFormatJWT
	settings.Encryptor = encryptor
	return settings
}

func setupConfig(t *testing.T, settings oauthconfig.Settings) *server.Config {
	t.Helper()
	runtime, cleanup, err := oauthconfig.Setup(settings)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cleanup(context.WithoutCancel(t.Context()))) })
	return runtime.Server.Config
}

func newEncryptor(t *testing.T) *security.Encryptor {
	t.Helper()
	key, err := security.GenerateKey()
	require.NoError(t, err)
	encryptor, err := security.NewEncryptor(key)
	require.NoError(t, err)
	return encryptor
}

func TestSetupDerivesTheAccessTokenSigningKeyFromTheEncryptionKey(t *testing.T) {
	encryptor := newEncryptor(t)
	derived, ok := encryptor.AccessTokenSigningKey()
	require.True(t, ok)

	config := setupConfig(t, jwtSettings(encryptor))

	require.True(t, derived.Equal(config.AccessTokenSigningKey))
	require.Equal(t, thumbprint(t, derived), config.AccessTokenSigningKeyID)
	require.Equal(t, server.SigningAlgorithmES256, config.AccessTokenSigningAlgorithm)
}

func TestSetupGeneratesTheAccessTokenSigningKeyWithMemoryStorage(t *testing.T) {
	first := setupConfig(t, jwtSettings(nil))
	second := setupConfig(t, jwtSettings(nil))

	key, ok := first.AccessTokenSigningKey.(*ecdsa.PrivateKey)
	require.True(t, ok)
	require.Equal(t, elliptic.P256(), key.Curve)
	require.Equal(t, thumbprint(t, key), first.AccessTokenSigningKeyID)
	require.Equal(t, server.SigningAlgorithmES256, first.AccessTokenSigningAlgorithm)
	require.False(t, key.Equal(second.AccessTokenSigningKey), "each start generates a key")
}

func TestSetupKeepsAConfiguredAccessTokenSigningKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	settings := jwtSettings(newEncryptor(t))
	settings.Server.AccessTokenSigningKey = key

	config := setupConfig(t, settings)

	require.Same(t, key, config.AccessTokenSigningKey)
	require.Equal(t, thumbprint(t, key), config.AccessTokenSigningKeyID)
	require.Equal(t, server.SigningAlgorithmRS256, config.AccessTokenSigningAlgorithm)
}

func TestSetupLeavesOpaqueAccessTokensWithoutAKey(t *testing.T) {
	settings := resolvedGoogleSettings()
	settings.Encryptor = newEncryptor(t)

	config := setupConfig(t, settings)

	require.Nil(t, config.AccessTokenSigningKey)
	require.Empty(t, config.AccessTokenSigningKeyID)
}

func writeKeyFile(t *testing.T, block *pem.Block) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "signing-key.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(block), 0o600))
	return path
}

func TestFromEnvAccessTokenSigningKey(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	sec1, err := x509.MarshalECPrivateKey(ecKey)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	tests := []struct {
		name    string
		block   *pem.Block
		key     crypto.Signer
		wantAlg string
	}{
		{name: "PKCS #8 ECDSA", block: &pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}, key: ecKey, wantAlg: server.SigningAlgorithmES384},
		{name: "SEC 1 ECDSA", block: &pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}, key: ecKey, wantAlg: server.SigningAlgorithmES384},
		{name: "PKCS #1 RSA", block: &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}, key: rsaKey, wantAlg: server.SigningAlgorithmRS256},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OAUTH_ISSUER", "https://auth.example.test")
			t.Setenv("OAUTH_ACCESS_TOKEN_FORMAT", "jwt")
			t.Setenv("OAUTH_ACCESS_TOKEN_SIGNING_KEY_FILE", writeKeyFile(t, tt.block))

			config, err := oauthconfig.FromEnv()
			require.NoError(t, err)

			require.Equal(t, server.AccessTokenFormatJWT, config.AccessTokenFormat)
			require.True(t, tt.key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(config.AccessTokenSigningKey.Public()))
			require.Equal(t, thumbprint(t, tt.key), config.AccessTokenSigningKeyID)
			require.Equal(t, tt.wantAlg, config.AccessTokenSigningAlgorithm)
		})
	}
}

func TestFromEnvRefusesAnUnusableAccessTokenSigningKey(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sec1, err := x509.MarshalECPrivateKey(ecKey)
	require.NoError(t, err)

	tests := []struct {
		name    string
		format  string
		key     string
		wantErr string
	}{
		{name: "opaque access tokens", format: "opaque", key: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})), wantErr: "OAUTH_ACCESS_TOKEN_FORMAT=jwt"},
		{name: "not PEM", format: "jwt", key: "not a key", wantErr: "OAUTH_ACCESS_TOKEN_SIGNING_KEY"},
		{name: "public key", format: "jwt", key: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{0}})), wantErr: "OAUTH_ACCESS_TOKEN_SIGNING_KEY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OAUTH_ISSUER", "https://auth.example.test")
			t.Setenv("OAUTH_ACCESS_TOKEN_FORMAT", tt.format)
			t.Setenv("OAUTH_ACCESS_TOKEN_SIGNING_KEY", tt.key)

			_, err := oauthconfig.FromEnv()
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}
