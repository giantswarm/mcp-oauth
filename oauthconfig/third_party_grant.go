package oauthconfig

import (
	"fmt"

	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/thirdparty/connect"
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

// NewThirdPartyConnectKeyRingsFromEnv derives the key rings of a third-party
// connect flow from OAUTH_ENCRYPTION_KEY or OAUTH_ENCRYPTION_KEY_FILE, one
// key per purpose. The key is required.
func NewThirdPartyConnectKeyRingsFromEnv() (connect.KeyRings, error) {
	return NewThirdPartyConnectKeyRingsFromEnvWithPrefix("OAUTH_")
}

// NewThirdPartyConnectKeyRingsFromEnvWithPrefix uses the caller's environment
// prefix.
func NewThirdPartyConnectKeyRingsFromEnvWithPrefix(prefix string) (connect.KeyRings, error) {
	key, err := processEnvironment.encryptionKey(prefix)
	if err != nil {
		return connect.KeyRings{}, err
	}
	if key == nil {
		return connect.KeyRings{}, fmt.Errorf("%sENCRYPTION_KEY or %sENCRYPTION_KEY_FILE is required for third-party connect flows", prefix, prefix)
	}
	var rings connect.KeyRings
	for _, part := range []struct {
		derive func([]byte) (security.Key, error)
		ring   *security.KeyRing
	}{
		{security.ThirdPartyConnectLinkKey, &rings.Link},
		{security.ThirdPartyIdentityCookieKey, &rings.IdentityCookie},
		{security.ThirdPartyAuthorizationCookieKey, &rings.AuthorizationCookie},
	} {
		derived, err := part.derive(key)
		if err != nil {
			return connect.KeyRings{}, fmt.Errorf("%sENCRYPTION_KEY: %w", prefix, err)
		}
		if *part.ring, err = security.NewKeyRing(derived); err != nil {
			return connect.KeyRings{}, err
		}
	}
	return rings, nil
}
