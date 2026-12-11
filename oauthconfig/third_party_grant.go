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
