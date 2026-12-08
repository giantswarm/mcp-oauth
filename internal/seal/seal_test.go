package seal

import (
	"bytes"
	"crypto/cipher"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/security"
)

func testKey(id byte) security.Key {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i*7) + id
	}
	return security.Key{ID: id, Secret: secret}
}

func testRing(t *testing.T, active security.Key, previous ...security.Key) security.KeyRing {
	t.Helper()
	ring, err := security.NewKeyRing(active, previous...)
	require.NoError(t, err)
	return ring
}

var binding = []byte("owner|client")

func TestSealOpenRoundTrip(t *testing.T) {
	ring := testRing(t, testKey(1))
	sealed, err := Seal(ring, binding, []byte("refresh token"))
	require.NoError(t, err)
	require.False(t, bytes.Contains(sealed, []byte("refresh token")))
	require.Equal(t, []byte{formatVersion, 1}, sealed[:headerSize])

	opened, err := Open(ring, binding, sealed)
	require.NoError(t, err)
	require.Equal(t, []byte("refresh token"), opened)
}

func TestSealUsesFreshNonces(t *testing.T) {
	ring := testRing(t, testKey(1))
	first, err := Seal(ring, binding, []byte("same"))
	require.NoError(t, err)
	second, err := Seal(ring, binding, []byte("same"))
	require.NoError(t, err)
	require.NotEqual(t, first, second)
}

func TestOpenRefuses(t *testing.T) {
	ring := testRing(t, testKey(1))
	sealed, err := Seal(ring, binding, []byte("refresh token"))
	require.NoError(t, err)
	foreign, err := Seal(testRing(t, testKey(2)), binding, []byte("refresh token"))
	require.NoError(t, err)

	flip := func(i int) []byte {
		changed := bytes.Clone(sealed)
		changed[i] ^= 0x01
		return changed
	}
	for name, testCase := range map[string]struct {
		additionalData []byte
		sealed         []byte
	}{
		"other binding":  {[]byte("owner|other"), sealed},
		"no binding":     {nil, sealed},
		"format version": {binding, flip(0)},
		"key id":         {binding, flip(1)},
		"nonce":          {binding, flip(headerSize)},
		"ciphertext":     {binding, flip(len(sealed) - 1)},
		"truncated":      {binding, sealed[:headerSize+4]},
		"header only":    {binding, sealed[:headerSize]},
		"empty":          {binding, nil},
		"unknown key":    {binding, foreign},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Open(ring, testCase.additionalData, testCase.sealed)
			require.ErrorIs(t, err, ErrInvalid)
		})
	}
}

func TestOpenAfterRotation(t *testing.T) {
	before := testRing(t, testKey(1))
	sealed, err := Seal(before, binding, []byte("refresh token"))
	require.NoError(t, err)

	after := testRing(t, testKey(2), testKey(1))
	opened, err := Open(after, binding, sealed)
	require.NoError(t, err)
	require.Equal(t, []byte("refresh token"), opened)

	resealed, err := Seal(after, binding, opened)
	require.NoError(t, err)
	require.Equal(t, byte(2), resealed[1])

	_, err = Open(testRing(t, testKey(2)), binding, sealed)
	require.ErrorIs(t, err, ErrInvalid, "a retired key no longer opens")
}

func TestNilRingRefused(t *testing.T) {
	_, err := Seal(nil, binding, []byte("x"))
	require.ErrorIs(t, err, ErrNoKeyRing)
	_, err = Open(nil, binding, []byte("x"))
	require.ErrorIs(t, err, ErrNoKeyRing)
}

func TestSealRefusesRingWithoutActiveKey(t *testing.T) {
	_, err := Seal(missingActive{}, binding, []byte("x"))
	require.Error(t, err)
}

// missingActive is a ring whose active key does not resolve.
type missingActive struct{}

func (missingActive) ActiveKID() byte { return 9 }

func (missingActive) AEAD(kid byte) (cipher.AEAD, error) {
	return nil, fmt.Errorf("unknown key id %d", kid)
}
