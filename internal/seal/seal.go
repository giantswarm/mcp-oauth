// Package seal encrypts and authenticates values with AES-256-GCM under a
// [security.KeyRing]. Seal uses the ring's active key and records its key ID;
// Open accepts any key the ring holds, so the ring decides which keys still
// open a value.
//
// A sealed value is formatVersion || kid || nonce || ciphertext. The caller's
// additional data binds the value to its context, such as the identity it
// belongs to: it is authenticated together with the header but not stored,
// so Open needs the same additional data.
//
// A ring serves one purpose. Each purpose gets its own key, derived with its
// own HKDF label in package security, so a value sealed for one purpose never
// opens as another whatever its additional data.
package seal

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/giantswarm/mcp-oauth/security"
)

const formatVersion byte = 1

const headerSize = 2 // format version, key ID

var (
	// ErrInvalid is a value that is malformed, was changed, or was sealed
	// with other additional data or a key the ring does not hold.
	ErrInvalid = errors.New("seal: invalid sealed value")
	// ErrNoKeyRing is returned for a nil ring: nothing is sealed or opened
	// without a key.
	ErrNoKeyRing = errors.New("seal: a key ring is required")
)

// Seal returns plaintext sealed with ring's active key and bound to
// additionalData.
func Seal(ring security.KeyRing, additionalData, plaintext []byte) ([]byte, error) {
	if ring == nil {
		return nil, ErrNoKeyRing
	}
	kid := ring.ActiveKID()
	aead, err := ring.AEAD(kid)
	if err != nil {
		return nil, fmt.Errorf("seal: active key: %w", err)
	}
	header := []byte{formatVersion, kid}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("seal: nonce: %w", err)
	}
	out := append(header, nonce...)
	return aead.Seal(out, nonce, plaintext, authenticated(header, additionalData)), nil
}

// Open returns the plaintext of a value Seal returned for the same
// additionalData, under any key ring resolves. Every failure is ErrInvalid,
// except a nil ring.
func Open(ring security.KeyRing, additionalData, sealed []byte) ([]byte, error) {
	if ring == nil {
		return nil, ErrNoKeyRing
	}
	if len(sealed) < headerSize || sealed[0] != formatVersion {
		return nil, ErrInvalid
	}
	aead, err := ring.AEAD(sealed[1])
	if err != nil {
		return nil, ErrInvalid
	}
	nonceEnd := headerSize + aead.NonceSize()
	if len(sealed) < nonceEnd+aead.Overhead() {
		return nil, ErrInvalid
	}
	header, nonce, ciphertext := sealed[:headerSize], sealed[headerSize:nonceEnd], sealed[nonceEnd:]
	plaintext, err := aead.Open(nil, nonce, ciphertext, authenticated(header, additionalData))
	if err != nil {
		return nil, ErrInvalid
	}
	return plaintext, nil
}

func authenticated(header, additionalData []byte) []byte {
	return append(append(make([]byte, 0, len(header)+len(additionalData)), header...), additionalData...)
}
