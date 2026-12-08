package oauthconfig

import (
	"bytes"
	"fmt"

	"github.com/giantswarm/mcp-oauth/security"
)

// NewThirdPartyGrantKeyRingFromEnv returns the key ring that seals the grants
// a server holds as the client of a third-party authorization server. Its
// active key is derived from OAUTH_ENCRYPTION_KEY
// ([security.ThirdPartyGrantKey]). OAUTH_ENCRYPTION_PREVIOUS_KEY, when
// set, adds the key derived from the encryption key in use before a
// rotation, so grants sealed with it still open. Both accept a _FILE variant.
//
// Only this loader reads OAUTH_ENCRYPTION_PREVIOUS_KEY, because a grant lives
// as long as its refresh token, months at GitHub, and losing it means the
// person connects again. Everything else OAUTH_ENCRYPTION_KEY protects, such
// as stored provider tokens, still ends when the key changes.
//
// An unset encryption key is an error: a grant is never stored unsealed.
func NewThirdPartyGrantKeyRingFromEnv() (security.KeyRing, error) {
	return NewThirdPartyGrantKeyRingFromEnvWithPrefix("OAUTH_")
}

// NewThirdPartyGrantKeyRingFromEnvWithPrefix is
// [NewThirdPartyGrantKeyRingFromEnv] with a caller-supplied prefix. See
// [FromEnvWithPrefix] for the convention.
func NewThirdPartyGrantKeyRingFromEnvWithPrefix(prefix string) (security.KeyRing, error) {
	activeName, previousName := prefix+"ENCRYPTION_KEY", prefix+"ENCRYPTION_PREVIOUS_KEY"
	active, activeSecret, err := thirdPartyGrantKey(activeName)
	if err != nil {
		return nil, err
	}
	if active == nil {
		return nil, fmt.Errorf("%s is required to seal third-party grants", activeName)
	}
	previous, previousSecret, err := thirdPartyGrantKey(previousName)
	if err != nil {
		return nil, err
	}
	if previous == nil {
		return security.NewKeyRing(*active)
	}
	if bytes.Equal(activeSecret, previousSecret) {
		return nil, fmt.Errorf("%s equals %s: set it to the encryption key in use before the rotation", previousName, activeName)
	}
	if active.ID == previous.ID {
		return nil, fmt.Errorf("the third-party grant keys derived from %s and %s share key ID %d: generate a new %s", activeName, previousName, active.ID, activeName)
	}
	return security.NewKeyRing(*active, *previous)
}

// thirdPartyGrantKey returns the grant key derived from the encryption key
// in variable name, and that encryption key; both are nil when name is unset.
func thirdPartyGrantKey(name string) (*security.Key, []byte, error) {
	raw, err := optionalSecret(name)
	if err != nil || raw == "" {
		return nil, nil, err
	}
	secret, err := decodeSymmetricKey(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	key, err := security.ThirdPartyGrantKey(secret)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return &key, secret, nil
}
