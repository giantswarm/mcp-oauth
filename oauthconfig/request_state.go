package oauthconfig

import (
	"fmt"

	"github.com/giantswarm/mcp-oauth/requeststate"
	"github.com/giantswarm/mcp-oauth/security"
)

// NewRequestStateSealerFromEnv returns a *requeststate.Sealer that seals with
// the requestState key of the encryptor [NewEncryptorFromEnv] returns
// ([security.Encryptor.RequestStateKey]), so OAUTH_ENCRYPTION_KEY (or _FILE)
// is the only secret it needs. Changing that key invalidates requestState in
// flight.
//
// Returns (nil, nil) when no encryption key is configured: a server that
// returns no requestState needs none.
func NewRequestStateSealerFromEnv() (*requeststate.Sealer, error) {
	return NewRequestStateSealerFromEnvWithPrefix("OAUTH_")
}

// NewRequestStateSealerFromEnvWithPrefix is [NewRequestStateSealerFromEnv]
// with a caller-supplied prefix. See [FromEnvWithPrefix] for the convention.
func NewRequestStateSealerFromEnvWithPrefix(prefix string) (*requeststate.Sealer, error) {
	encryptor, err := NewEncryptorFromEnvWithPrefix(prefix)
	if err != nil {
		return nil, err
	}
	key, ok := encryptor.RequestStateKey()
	if !ok {
		return nil, nil
	}
	ring, err := security.NewKeyRing(key)
	if err != nil {
		return nil, fmt.Errorf("requestState key: %w", err)
	}
	return requeststate.New(ring)
}
