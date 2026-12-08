package oauthconfig

import (
	"fmt"
	"log/slog"

	"github.com/giantswarm/mcp-oauth/requeststate"
	"github.com/giantswarm/mcp-oauth/security"
)

// NewRequestStateSealerFromEnv returns a *requeststate.Sealer that seals with
// the requestState key of the encryptor [NewEncryptorFromEnv] returns
// ([security.Encryptor.RequestStateKey]), so OAUTH_ENCRYPTION_KEY (or _FILE)
// is the only secret it needs. Changing that key invalidates requestState in
// flight.
//
// Returns (nil, nil) when neither an encryption key nor an explicit
// request-state key is configured. Deprecated REQUEST_STATE_KEY and
// REQUEST_STATE_PREVIOUS_KEY settings (including _FILE) take precedence
// when REQUEST_STATE_KEY is configured, preserving existing sealed values.
func NewRequestStateSealerFromEnv() (*requeststate.Sealer, error) {
	return NewRequestStateSealerFromEnvWithPrefix("OAUTH_")
}

// NewRequestStateSealerFromEnvWithPrefix is [NewRequestStateSealerFromEnv]
// with a caller-supplied prefix. See [FromEnvWithPrefix] for the convention.
func NewRequestStateSealerFromEnvWithPrefix(prefix string) (*requeststate.Sealer, error) {
	env := processEnvironment
	sealer, err := env.deprecatedRequestStateSealerFromEnv(prefix)
	if err != nil || sealer != nil {
		return sealer, err
	}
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

func (env environment) deprecatedRequestStateSealerFromEnv(prefix string) (*requeststate.Sealer, error) {
	activeName, previousName := prefix+"REQUEST_STATE_KEY", prefix+"REQUEST_STATE_PREVIOUS_KEY"
	active, err := env.requestStateKey(activeName)
	if err != nil || active == nil {
		return nil, err
	}
	slog.Default().Warn("DEPRECATED: "+activeName+" is set; migrate to "+prefix+"ENCRYPTION_KEY after pending operations finish", "replacement", prefix+"ENCRYPTION_KEY")
	previous, err := env.requestStateKey(previousName)
	if err != nil {
		return nil, err
	}
	var previousKeys []security.Key
	if previous != nil {
		previousKeys = append(previousKeys, *previous)
	}
	ring, err := security.NewKeyRing(*active, previousKeys...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", activeName, err)
	}
	return requeststate.New(ring)
}

func (env environment) requestStateKey(name string) (*security.Key, error) {
	raw, err := env.optionalSecret(name)
	if err != nil || raw == "" {
		return nil, err
	}
	secret, err := decodeSymmetricKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return &security.Key{ID: security.KeyID(secret), Secret: secret}, nil
}
