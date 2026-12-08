package oauthconfig_test

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/internal/seal"
	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/security"
)

// clearGrantKeyEnv starts each test from no encryption key at all.
func clearGrantKeyEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"OAUTH_ENCRYPTION_KEY", "OAUTH_ENCRYPTION_PREVIOUS_KEY"} {
		t.Setenv(name, "")
		t.Setenv(name+"_FILE", "")
	}
}

func grantKeyID(t *testing.T, keyB64 string) byte {
	t.Helper()
	secret, err := base64.StdEncoding.DecodeString(keyB64)
	require.NoError(t, err)
	key, err := security.DeriveThirdPartyGrantKey(secret)
	require.NoError(t, err)
	return key.ID
}

func newGrantKeyRing(t *testing.T) security.KeyRing {
	t.Helper()
	ring, err := oauthconfig.NewThirdPartyGrantKeyRingFromEnv()
	require.NoError(t, err)
	require.NotNil(t, ring)
	return ring
}

func TestNewThirdPartyGrantKeyRingFromEnvRequiresAKey(t *testing.T) {
	clearGrantKeyEnv(t)
	ring, err := oauthconfig.NewThirdPartyGrantKeyRingFromEnv()
	require.ErrorContains(t, err, "OAUTH_ENCRYPTION_KEY")
	require.Nil(t, ring)
}

func TestNewThirdPartyGrantKeyRingFromEnvDerivesTheGrantKey(t *testing.T) {
	clearGrantKeyEnv(t)
	for _, useFile := range []bool{false, true} {
		t.Run(fmt.Sprintf("file=%t", useFile), func(t *testing.T) {
			if useFile {
				t.Setenv("OAUTH_ENCRYPTION_KEY_FILE", writeSecretFile(t, validKeyB64+"\n"))
			} else {
				t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
			}
			ring := newGrantKeyRing(t)
			require.Equal(t, grantKeyID(t, validKeyB64), ring.ActiveKID())
		})
	}
}

func TestNewThirdPartyGrantKeyRingFromEnvOpensGrantsSealedBeforeRotation(t *testing.T) {
	clearGrantKeyEnv(t)
	t.Setenv("OAUTH_ENCRYPTION_KEY", otherKeyB64)
	sealed, err := seal.Seal(newGrantKeyRing(t), []byte("binding"), []byte("grant"))
	require.NoError(t, err)

	t.Setenv("OAUTH_ENCRYPTION_KEY", validKeyB64)
	t.Setenv("OAUTH_ENCRYPTION_PREVIOUS_KEY_FILE", writeSecretFile(t, otherKeyB64))
	rotated := newGrantKeyRing(t)
	require.Equal(t, grantKeyID(t, validKeyB64), rotated.ActiveKID())
	opened, err := seal.Open(rotated, []byte("binding"), sealed)
	require.NoError(t, err)
	require.Equal(t, []byte("grant"), opened)

	t.Setenv("OAUTH_ENCRYPTION_PREVIOUS_KEY_FILE", "")
	_, err = seal.Open(newGrantKeyRing(t), []byte("binding"), sealed)
	require.ErrorIs(t, err, seal.ErrInvalid, "a removed previous key no longer opens")
}

func TestNewThirdPartyGrantKeyRingFromEnvWithPrefix(t *testing.T) {
	clearGrantKeyEnv(t)
	t.Setenv("SKILL_ENCRYPTION_KEY", validKeyB64)
	ring, err := oauthconfig.NewThirdPartyGrantKeyRingFromEnvWithPrefix("SKILL_")
	require.NoError(t, err)
	require.Equal(t, grantKeyID(t, validKeyB64), ring.ActiveKID())
}

func TestNewThirdPartyGrantKeyRingFromEnvRefuses(t *testing.T) {
	clearGrantKeyEnv(t)
	for name, testCase := range map[string]struct {
		active, previous string
		want             string
	}{
		"invalid active key":      {"not-a-key", "", "OAUTH_ENCRYPTION_KEY"},
		"low-entropy active key":  {base64.StdEncoding.EncodeToString(make([]byte, 32)), "", "OAUTH_ENCRYPTION_KEY"},
		"invalid previous key":    {validKeyB64, "not-a-key", "OAUTH_ENCRYPTION_PREVIOUS_KEY"},
		"previous equals current": {validKeyB64, validKeyB64, "OAUTH_ENCRYPTION_PREVIOUS_KEY equals OAUTH_ENCRYPTION_KEY"},
		"colliding key IDs":       {validKeyB64, collidingKeyB64(t, validKeyB64), "generate a new OAUTH_ENCRYPTION_KEY"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("OAUTH_ENCRYPTION_KEY", testCase.active)
			t.Setenv("OAUTH_ENCRYPTION_PREVIOUS_KEY", testCase.previous)
			ring, err := oauthconfig.NewThirdPartyGrantKeyRingFromEnv()
			require.ErrorContains(t, err, testCase.want)
			require.Nil(t, ring)
		})
	}
}

// collidingKeyB64 returns another encryption key whose derived grant key has
// the same key ID as that of keyB64.
func collidingKeyB64(t *testing.T, keyB64 string) string {
	t.Helper()
	want := grantKeyID(t, keyB64)
	for i := range 1 << 16 {
		secret := sha256.Sum256(fmt.Appendf(nil, "collision candidate %d", i))
		candidate := base64.StdEncoding.EncodeToString(secret[:])
		if candidate != keyB64 && grantKeyID(t, candidate) == want {
			return candidate
		}
	}
	t.Fatal("no colliding key found")
	return ""
}
