package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"
	"github.com/go-jose/go-jose/v4/jwt"
)

// ClientAssertionPublicJWK returns the public JWK of an ES256 client assertion
// signing key, for the client's registered jwks (RFC 7591 section 2) or its
// Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03
// section 4.1). Its kid is the key's RFC 7638 SHA-256 thumbprint, the kid of
// every client assertion the key signs.
func ClientAssertionPublicJWK(signer crypto.Signer) (jose.JSONWebKey, error) {
	if signer == nil {
		return jose.JSONWebKey{}, errors.New("client assertion signing key is required")
	}
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return jose.JSONWebKey{}, errors.New("client assertion signing key must be an ES256 P-256 key")
	}
	key := jose.JSONWebKey{Key: public, Algorithm: string(jose.ES256), Use: "sig"}
	thumbprint, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	key.KeyID = base64.RawURLEncoding.EncodeToString(thumbprint)
	return key, nil
}

// signClientAssertion signs an RFC 7523 section 3 client assertion for issuer.
func signClientAssertion(signer crypto.Signer, keyID, clientID, issuer string) (string, error) {
	jwsSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: cryptosigner.Opaque(signer), KeyID: keyID}}, (&jose.SignerOptions{}).WithType("client-authentication+jwt"))
	if err != nil {
		return "", err
	}
	now := time.Now()
	return jwt.Signed(jwsSigner).Claims(map[string]any{
		"iss": clientID, "sub": clientID, "aud": issuer,
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": rand.Text(),
	}).Serialize()
}
