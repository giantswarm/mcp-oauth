// Package requeststate seals the requestState an MCP server returns in an
// InputRequiredResult and the client echoes back on its retry (MCP
// 2026-07-28, multi round-trip requests).
//
// MCP treats an echoed requestState as attacker-controlled input: the server
// must protect its integrity and should bind it to the authenticated
// principal, a short expiry and the originating request. A server must also
// bind an elicitation to the client and user identity. A sealed value is
// encrypted and authenticated with AES-256-GCM under a [security.KeyRing],
// and bound to:
//
//   - the user and OAuth client of the validated token: the Issuer, ID and
//     ClientID of its [providers.UserInfo], and its current actor
//     (ActorIssuer, ActorSubject) when the token is delegated;
//   - the originating request, such as the method, the tool name and a
//     digest of its arguments;
//   - an expiry.
//
// Seal and Open return [ErrIncompleteIdentity] for a missing user, issuer or
// subject, and [ErrMissingClientID] for a user without a ClientID. These are
// local validation errors, not OAuth error codes. Both prevent the sealer
// from satisfying its binding requirements. An operation that requires
// sealed state must propagate them. A missing client ID does not by itself
// mean the user is unauthenticated. The consumer validates credentials and
// decides whether an operation requires a sealed continuation; MCP permits
// requestState to be omitted.
//
// Open refuses a value that was changed, sealed for another user, client,
// actor or request, expired, or sealed with a key the ring does not hold.
// A value can be opened more than once until it expires; a server whose
// state must be consumed at most once records that itself.
//
// Each server seals with its own key ring, and a value is only ever opened
// by the server that sealed it.
package requeststate

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/giantswarm/mcp-oauth/internal/seal"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/security"
)

// MaxSealedLength bounds what Open decodes, so a client cannot make the
// server decode an arbitrarily large value.
const MaxSealedLength = 16 << 10

var (
	// ErrInvalid is a value that is malformed, was changed, or was sealed
	// for another user, client, actor or request or with a key the ring
	// does not hold.
	ErrInvalid = errors.New("requeststate: invalid state")
	// ErrExpired is an authentic value past its expiry. It reports Expired()
	// true, so a caller that does not import this package can tell a lapsed
	// value from an invalid one by behaviour, as with os.IsTimeout.
	ErrExpired error = expiredError{}
	// ErrIncompleteIdentity means the validated user is absent or lacks an
	// Issuer or ID. Client identity is checked separately.
	ErrIncompleteIdentity = errors.New("requeststate: a validated user with Issuer and ID is required")
	// ErrMissingClientID means the user has an Issuer and ID but no ClientID.
	ErrMissingClientID = errors.New("requeststate: the validated user's ClientID is required")
)

// Sealer seals with its ring's active key and opens with any key the ring
// resolves.
type Sealer struct {
	ring security.KeyRing
}

// New returns a Sealer over ring. ring must resolve its active key.
func New(ring security.KeyRing) (*Sealer, error) {
	if ring == nil {
		return nil, errors.New("requeststate: a key ring is required")
	}
	if _, err := ring.AEAD(ring.ActiveKID()); err != nil {
		return nil, fmt.Errorf("requeststate: active key: %w", err)
	}
	return &Sealer{ring: ring}, nil
}

// Seal returns payload sealed for user and request, valid for ttl. user is
// the validated caller; request identifies the originating request. Open
// must be given the same user and request. Missing identity fields return
// ErrIncompleteIdentity or ErrMissingClientID.
func (s *Sealer) Seal(user *providers.UserInfo, request string, payload []byte, ttl time.Duration) (string, error) {
	if err := checkBinding(user, request); err != nil {
		return "", err
	}
	if ttl <= 0 {
		return "", errors.New("requeststate: ttl must be positive")
	}
	plaintext := binary.AppendVarint(nil, time.Now().Add(ttl).Unix())
	plaintext = append(plaintext, payload...)
	out, err := seal.Seal(s.ring, binding(user, request), plaintext)
	if err != nil {
		return "", fmt.Errorf("requeststate: %w", err)
	}
	sealed := base64.RawURLEncoding.EncodeToString(out)
	if len(sealed) > MaxSealedLength {
		return "", fmt.Errorf("requeststate: sealed state is %d bytes, over %d", len(sealed), MaxSealedLength)
	}
	return sealed, nil
}

// Open returns the payload of a value Seal returned for the same user and
// request. Missing identity fields return ErrIncompleteIdentity or
// ErrMissingClientID. A value that fails verification returns ErrInvalid;
// an authentic value past its expiry returns ErrExpired.
func (s *Sealer) Open(user *providers.UserInfo, request, sealed string) ([]byte, error) {
	if err := checkBinding(user, request); err != nil {
		return nil, err
	}
	if len(sealed) > MaxSealedLength {
		return nil, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return nil, ErrInvalid
	}
	plaintext, err := seal.Open(s.ring, binding(user, request), raw)
	if err != nil {
		return nil, ErrInvalid
	}
	expiry, n := binary.Varint(plaintext)
	if n <= 0 {
		return nil, ErrInvalid
	}
	if !time.Now().Before(time.Unix(expiry, 0)) {
		return nil, ErrExpired
	}
	return plaintext[n:], nil
}

func checkBinding(user *providers.UserInfo, request string) error {
	if user == nil || user.Issuer == "" || user.ID == "" {
		return ErrIncompleteIdentity
	}
	if request == "" {
		return errors.New("requeststate: the originating request is required")
	}
	if user.ClientID == "" {
		return ErrMissingClientID
	}
	return nil
}

// binding encodes the user, client and actor, and the request, which Seal
// authenticates with the ciphertext. Each field is length-prefixed so no two
// bindings encode alike.
func binding(user *providers.UserInfo, request string) []byte {
	var ad []byte
	for _, field := range []string{user.Issuer, user.ID, user.ClientID, user.ActorIssuer, user.ActorSubject, request} {
		ad = binary.AppendUvarint(ad, uint64(len(field)))
		ad = append(ad, field...)
	}
	return ad
}

type expiredError struct{}

func (expiredError) Error() string { return "requeststate: expired state" }

// Expired reports that the value lapsed.
func (expiredError) Expired() bool { return true }
