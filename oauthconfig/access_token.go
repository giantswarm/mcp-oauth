package oauthconfig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"

	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
)

// loadAccessTokensFromEnv loads ACCESS_TOKEN_FORMAT and the PEM private key of
// ACCESS_TOKEN_SIGNING_KEY[_FILE] into configuration.
func (env environment) loadAccessTokensFromEnv(prefix string, configuration *server.Config) error {
	configuration.AccessTokenFormat = server.AccessTokenFormat(env.get(prefix + "ACCESS_TOKEN_FORMAT"))
	raw, err := env.optionalSecret(prefix + "ACCESS_TOKEN_SIGNING_KEY")
	if err != nil || raw == "" {
		return err
	}
	if !configuration.IsJWTAccessTokenFormat() {
		return fmt.Errorf("%sACCESS_TOKEN_SIGNING_KEY requires %sACCESS_TOKEN_FORMAT=jwt", prefix, prefix)
	}
	if configuration.AccessTokenSigningKey, err = parsePrivateKey([]byte(raw)); err != nil {
		return fmt.Errorf("%sACCESS_TOKEN_SIGNING_KEY: %w", prefix, err)
	}
	return completeAccessTokenSigningKey(configuration)
}

// parsePrivateKey decodes a PEM PKCS #8, SEC 1 or PKCS #1 private key.
func parsePrivateKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	var (
		key any
		err error
	)
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("PEM block %q is not a private key", block.Type)
	}
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported private key type %T", key)
	}
	return signer, nil
}

// applyAccessTokenSigningKey gives JWT access tokens a signing key when the
// configuration has none: the key derived from the encryption key, so replicas
// sharing it sign alike, else, as only in-memory storage runs without
// encryption, a key generated at startup.
func applyAccessTokenSigningKey(encryptor *security.Encryptor, configuration *server.Config) error {
	if !configuration.IsJWTAccessTokenFormat() {
		return nil
	}
	if configuration.AccessTokenSigningKey == nil {
		if key, ok := encryptor.AccessTokenSigningKey(); ok {
			configuration.AccessTokenSigningKey = key
		} else {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return fmt.Errorf("generate access token signing key: %w", err)
			}
			configuration.AccessTokenSigningKey = key
		}
	}
	return completeAccessTokenSigningKey(configuration)
}

// completeAccessTokenSigningKey defaults the kid to the RFC 7638 thumbprint of
// the signing key and the alg to the one its type and curve call for.
func completeAccessTokenSigningKey(configuration *server.Config) error {
	if configuration.AccessTokenSigningKeyID == "" {
		sum, err := (&jose.JSONWebKey{Key: configuration.AccessTokenSigningKey.Public()}).Thumbprint(crypto.SHA256)
		if err != nil {
			return fmt.Errorf("access token signing key thumbprint: %w", err)
		}
		configuration.AccessTokenSigningKeyID = base64.RawURLEncoding.EncodeToString(sum)
	}
	if configuration.AccessTokenSigningAlgorithm != "" {
		return nil
	}
	switch key := configuration.AccessTokenSigningKey.(type) {
	case *rsa.PrivateKey:
		configuration.AccessTokenSigningAlgorithm = server.SigningAlgorithmRS256
	case *ecdsa.PrivateKey:
		switch key.Curve {
		case elliptic.P256():
			configuration.AccessTokenSigningAlgorithm = server.SigningAlgorithmES256
		case elliptic.P384():
			configuration.AccessTokenSigningAlgorithm = server.SigningAlgorithmES384
		default:
			return fmt.Errorf("access token signing key: unsupported curve %s", key.Curve.Params().Name)
		}
	default:
		return fmt.Errorf("access token signing key: unsupported type %T", key)
	}
	return nil
}
