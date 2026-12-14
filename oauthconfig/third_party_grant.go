package oauthconfig

import (
	"fmt"

	"github.com/giantswarm/mcp-oauth/security"
)

// NewThirdPartyGrantKeyRingFromEnv derives a grant key ring from
// OAUTH_ENCRYPTION_KEY or OAUTH_ENCRYPTION_KEY_FILE. The key is required.
func NewThirdPartyGrantKeyRingFromEnv() (security.KeyRing, error) {
	return NewThirdPartyGrantKeyRingFromEnvWithPrefix("OAUTH_")
}

// NewThirdPartyGrantKeyRingFromEnvWithPrefix uses the caller's environment prefix.
func NewThirdPartyGrantKeyRingFromEnvWithPrefix(prefix string) (security.KeyRing, error) {
	key, err := processEnvironment.encryptionKey(prefix)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY or %sENCRYPTION_KEY_FILE is required for third-party grants", prefix, prefix)
	}
	grantKey, err := security.ThirdPartyGrantKey(key)
	if err != nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY: %w", prefix, err)
	}
	return security.NewKeyRing(grantKey)
}

// NewThirdPartyConnectKeyRingFromEnv derives the key ring of a third-party
// connect flow (connect.Config.KeyRing) from OAUTH_ENCRYPTION_KEY or
// OAUTH_ENCRYPTION_KEY_FILE. The key is required.
func NewThirdPartyConnectKeyRingFromEnv() (security.KeyRing, error) {
	return NewThirdPartyConnectKeyRingFromEnvWithPrefix("OAUTH_")
}

// NewThirdPartyConnectKeyRingFromEnvWithPrefix uses the caller's environment
// prefix.
func NewThirdPartyConnectKeyRingFromEnvWithPrefix(prefix string) (security.KeyRing, error) {
	key, err := processEnvironment.encryptionKey(prefix)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY or %sENCRYPTION_KEY_FILE is required for third-party connect flows", prefix, prefix)
	}
	connectKey, err := security.ThirdPartyConnectKey(key)
	if err != nil {
		return nil, fmt.Errorf("%sENCRYPTION_KEY: %w", prefix, err)
	}
	return security.NewKeyRing(connectKey)
}
