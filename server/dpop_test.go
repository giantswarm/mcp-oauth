package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

func newDPoPKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func signDPoPProof(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	pubJWK := jose.JSONWebKey{Key: key.Public(), Algorithm: string(jose.ES256)}
	sig, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", pubJWK),
	)
	require.NoError(t, err)
	raw, err := josejwt.Signed(sig).Claims(claims).Serialize()
	require.NoError(t, err)
	return raw
}

func dpopJKTFor(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	jwk := &jose.JSONWebKey{Key: key.Public()}
	thumb, err := jwk.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(thumb)
}

func TestValidateDPoPProof_Valid(t *testing.T) {
	key := newDPoPKey(t)
	cache := NewMemoryDPoPReplayCache()
	now := time.Now().UTC()

	proof := signDPoPProof(t, key, map[string]any{
		"jti": "unique-jti-1",
		"htm": "POST",
		"htu": "https://auth.example.com/oauth/token",
		"iat": now.Unix(),
	})

	got, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, nil, now)
	require.NoError(t, err)
	require.Equal(t, dpopJKTFor(t, key), got.JKT)
}

func TestValidateDPoPProof_RejectsJSONSerialization(t *testing.T) {
	key := newDPoPKey(t)
	now := time.Now().UTC()
	proof := signDPoPProof(t, key, map[string]any{
		"jti": "json-serialization",
		"htm": "POST",
		"htu": "https://auth.example.com/oauth/token",
		"iat": now.Unix(),
	})
	signed, err := jose.ParseSignedCompact(proof, []jose.SignatureAlgorithm{jose.ES256})
	require.NoError(t, err)

	_, err = ValidateDPoPProof(t.Context(), signed.FullSerialize(), "POST", "https://auth.example.com/oauth/token", "", NewMemoryDPoPReplayCache(), nil, now)
	require.ErrorContains(t, err, "dpop: parse proof")
}

func TestValidateDPoPProof_WrongMethod(t *testing.T) {
	key := newDPoPKey(t)
	cache := NewMemoryDPoPReplayCache()
	now := time.Now().UTC()

	proof := signDPoPProof(t, key, map[string]any{
		"jti": "jti-wrong-method",
		"htm": "GET",
		"htu": "https://auth.example.com/oauth/token",
		"iat": now.Unix(),
	})

	_, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, nil, now)
	require.Error(t, err)
	require.Contains(t, err.Error(), "htm")
}

func TestValidateDPoPProof_WrongURI(t *testing.T) {
	key := newDPoPKey(t)
	cache := NewMemoryDPoPReplayCache()
	now := time.Now().UTC()

	proof := signDPoPProof(t, key, map[string]any{
		"jti": "jti-wrong-uri",
		"htm": "POST",
		"htu": "https://auth.example.com/oauth/token",
		"iat": now.Unix(),
	})

	_, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://other.example.com/oauth/token", "", cache, nil, now)
	require.Error(t, err)
	require.Contains(t, err.Error(), "htu")
}

func TestValidateDPoPProof_Expired(t *testing.T) {
	key := newDPoPKey(t)
	cache := NewMemoryDPoPReplayCache()
	now := time.Now().UTC()
	stale := now.Add(-(dpopMaxClockSkew + time.Second))

	proof := signDPoPProof(t, key, map[string]any{
		"jti": "jti-expired",
		"htm": "POST",
		"htu": "https://auth.example.com/oauth/token",
		"iat": stale.Unix(),
	})

	_, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, nil, now)
	require.Error(t, err)
	require.Contains(t, err.Error(), "clock skew")
}

func TestValidateDPoPProof_Replay(t *testing.T) {
	key := newDPoPKey(t)
	cache := NewMemoryDPoPReplayCache()
	now := time.Now().UTC()

	proof := signDPoPProof(t, key, map[string]any{
		"jti": "jti-replay",
		"htm": "POST",
		"htu": "https://auth.example.com/oauth/token",
		"iat": now.Unix(),
	})

	_, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, nil, now)
	require.NoError(t, err)

	// Second call with the same proof must fail.
	_, err = ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, nil, now)
	require.Error(t, err)
	require.Contains(t, err.Error(), "replay")
}

func TestValidateDPoPProof_MissingJWK(t *testing.T) {
	key := newDPoPKey(t)
	cache := NewMemoryDPoPReplayCache()
	now := time.Now().UTC()

	// Build a proof without the jwk header (use a plain ES256 signer, no jwk header).
	sig, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("dpop+jwt"),
	)
	require.NoError(t, err)
	proof, err := josejwt.Signed(sig).Claims(map[string]any{
		"jti": "jti-no-jwk",
		"htm": "POST",
		"htu": "https://auth.example.com/oauth/token",
		"iat": now.Unix(),
	}).Serialize()
	require.NoError(t, err)

	_, err = ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, nil, now)
	require.Error(t, err)
	require.Contains(t, err.Error(), "jwk")
}

func TestValidateDPoPProof_ATH(t *testing.T) {
	key := newDPoPKey(t)
	cache := NewMemoryDPoPReplayCache()
	now := time.Now().UTC()
	accessToken := "some-access-token"

	hash := sha256.Sum256([]byte(accessToken))
	ath := base64.RawURLEncoding.EncodeToString(hash[:])

	t.Run("correct ath", func(t *testing.T) {
		proof := signDPoPProof(t, key, map[string]any{
			"jti": "jti-ath-ok",
			"htm": "GET",
			"htu": "https://api.example.com/resource",
			"iat": now.Unix(),
			"ath": ath,
		})
		_, err := ValidateDPoPProof(t.Context(), proof, "GET", "https://api.example.com/resource", accessToken, cache, nil, now)
		require.NoError(t, err)
	})

	t.Run("wrong ath", func(t *testing.T) {
		proof := signDPoPProof(t, key, map[string]any{
			"jti": "jti-ath-bad",
			"htm": "GET",
			"htu": "https://api.example.com/resource",
			"iat": now.Unix(),
			"ath": "wrong-hash",
		})
		_, err := ValidateDPoPProof(t.Context(), proof, "GET", "https://api.example.com/resource", accessToken, cache, nil, now)
		require.Error(t, err)
		require.Contains(t, err.Error(), "ath")
	})
}

func TestValidateDPoPProof_Nonce(t *testing.T) {
	key := newDPoPKey(t)
	now := time.Now().UTC()
	provider := NewHMACNonceProvider([]byte("test-secret"), time.Minute, func() time.Time { return now })

	t.Run("valid nonce accepted", func(t *testing.T) {
		cache := NewMemoryDPoPReplayCache()
		nonce := provider.Nonce(t.Context())
		proof := signDPoPProof(t, key, map[string]any{
			"jti":   "jti-nonce-ok",
			"htm":   "POST",
			"htu":   "https://auth.example.com/oauth/token",
			"iat":   now.Unix(),
			"nonce": nonce,
		})
		_, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, provider, now)
		require.NoError(t, err)
	})

	t.Run("missing nonce returns ErrDPoPNonceInvalid", func(t *testing.T) {
		cache := NewMemoryDPoPReplayCache()
		proof := signDPoPProof(t, key, map[string]any{
			"jti": "jti-nonce-absent",
			"htm": "POST",
			"htu": "https://auth.example.com/oauth/token",
			"iat": now.Unix(),
		})
		_, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, provider, now)
		require.ErrorIs(t, err, ErrDPoPNonceInvalid)
	})

	t.Run("stale nonce returns ErrDPoPNonceInvalid", func(t *testing.T) {
		cache := NewMemoryDPoPReplayCache()
		// Nonce from two windows ago is no longer valid (only cur and cur-1 accepted).
		staleProvider := NewHMACNonceProvider([]byte("test-secret"), time.Minute, func() time.Time {
			return now.Add(-2 * time.Minute)
		})
		staleNonce := staleProvider.Nonce(t.Context())
		proof := signDPoPProof(t, key, map[string]any{
			"jti":   "jti-nonce-stale",
			"htm":   "POST",
			"htu":   "https://auth.example.com/oauth/token",
			"iat":   now.Unix(),
			"nonce": staleNonce,
		})
		_, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, provider, now)
		require.ErrorIs(t, err, ErrDPoPNonceInvalid)
	})

	t.Run("bad nonce does not consume JTI", func(t *testing.T) {
		// If a proof is rejected for a bad nonce, the client retries with a new
		// nonce — but may reuse the same JTI. Confirm the JTI is not recorded.
		cache := NewMemoryDPoPReplayCache()
		proof := signDPoPProof(t, key, map[string]any{
			"jti":   "jti-nonce-retry",
			"htm":   "POST",
			"htu":   "https://auth.example.com/oauth/token",
			"iat":   now.Unix(),
			"nonce": "bad-nonce",
		})
		_, err := ValidateDPoPProof(t.Context(), proof, "POST", "https://auth.example.com/oauth/token", "", cache, provider, now)
		require.ErrorIs(t, err, ErrDPoPNonceInvalid)

		// Retry with the correct nonce; must succeed (JTI not burned).
		nonce := provider.Nonce(t.Context())
		proof2 := signDPoPProof(t, key, map[string]any{
			"jti":   "jti-nonce-retry",
			"htm":   "POST",
			"htu":   "https://auth.example.com/oauth/token",
			"iat":   now.Unix(),
			"nonce": nonce,
		})
		_, err = ValidateDPoPProof(t.Context(), proof2, "POST", "https://auth.example.com/oauth/token", "", cache, provider, now)
		require.NoError(t, err)
	})
}

// recordingReplayCache counts Seen calls so a test can prove that a proof was
// rejected before the replay cache was consulted.
type recordingReplayCache struct{ calls int }

func (c *recordingReplayCache) Seen(context.Context, string, time.Duration) (bool, error) {
	c.calls++
	return false, nil
}

func TestValidateDPoPProof_JTILength(t *testing.T) {
	key := newDPoPKey(t)
	now := time.Now().UTC()
	proofWithJTI := func(jti string) string {
		return signDPoPProof(t, key, map[string]any{
			"jti": jti,
			"htm": "POST",
			"htu": "https://auth.example.com/oauth/token",
			"iat": now.Unix(),
		})
	}

	t.Run("jti at the limit is accepted", func(t *testing.T) {
		cache := &recordingReplayCache{}
		_, err := ValidateDPoPProof(t.Context(), proofWithJTI(strings.Repeat("a", dpopMaxJTILength)), "POST", "https://auth.example.com/oauth/token", "", cache, nil, now)
		require.NoError(t, err)
		require.Equal(t, 1, cache.calls)
	})

	t.Run("jti over the limit is rejected before the replay cache", func(t *testing.T) {
		cache := &recordingReplayCache{}
		_, err := ValidateDPoPProof(t.Context(), proofWithJTI(strings.Repeat("a", dpopMaxJTILength+1)), "POST", "https://auth.example.com/oauth/token", "", cache, nil, now)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrStorageUnavailable)
		require.Contains(t, err.Error(), "jti")
		require.Zero(t, cache.calls)
	})
}
