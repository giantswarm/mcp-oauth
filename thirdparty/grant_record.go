package thirdparty

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/seal"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/thirdparty/internal/grantaudit"
)

type grantKey GrantKey

func (key grantKey) String() string {
	return helpers.EncodeStringTuple(key.Owner.Issuer, key.Owner.Subject, key.Client)
}

func (key grantKey) LogValue() slog.Value {
	return slog.StringValue(helpers.HashForLogging(key.String()))
}

type grantCredentials struct {
	AccountID string       `json:"account_id"`
	Token     oauth2.Token `json:"token"`
	// ClientID is the client_id the grant was issued to, when the
	// registration's provider reports it. A record written before it was
	// recorded has none and takes the client_id at its next refresh.
	ClientID string `json:"client_id,omitempty"`
}

type grantRecord struct {
	credentials grantCredentials
	sealed      []byte
	refreshed   bool
}

type grantRepository struct {
	store   GrantStore
	ring    security.KeyRing
	auditor *security.Auditor
}

func (r grantRepository) Load(ctx context.Context, key grantKey) (grantRecord, string, error) {
	sealed, err := r.store.Get(ctx, GrantKey(key))
	if errors.Is(err, ErrGrantNotFound) {
		return grantRecord{}, "", nil
	}
	if err != nil {
		return grantRecord{}, "", err
	}
	return r.open(key, sealed)
}

func (r grantRepository) open(key grantKey, sealed []byte) (grantRecord, string, error) {
	plaintext, err := seal.Open(r.ring, []byte(key.String()), sealed)
	if err != nil {
		return grantRecord{}, "", err
	}
	var credentials grantCredentials
	if err := json.Unmarshal(plaintext, &credentials); err != nil {
		return grantRecord{}, "", errors.New("thirdparty: invalid grant record")
	}
	if credentials.AccountID == "" || credentials.Token.AccessToken == "" {
		return grantRecord{}, "", errors.New("thirdparty: incomplete grant record")
	}
	return grantRecord{credentials: credentials, sealed: sealed}, string(sealed), nil
}

func (r grantRepository) seal(key grantKey, credentials grantCredentials) (grantRecord, error) {
	plaintext, err := json.Marshal(credentials)
	if err != nil {
		return grantRecord{}, err
	}
	sealed, err := seal.Seal(r.ring, []byte(key.String()), plaintext)
	if err != nil {
		return grantRecord{}, err
	}
	return grantRecord{credentials: credentials, sealed: sealed}, nil
}

func (r grantRepository) CompareAndSwap(ctx context.Context, key grantKey, version string, next grantRecord) (grantRecord, string, bool, error) {
	var old []byte
	if version != "" {
		old = []byte(version)
	}
	current, swapped, err := r.store.CompareAndSwap(ctx, GrantKey(key), old, next.sealed, 0)
	if err != nil {
		return grantRecord{}, "", false, &grantWriteError{err}
	}
	// The same ciphertext can be the result of a write whose response was lost.
	if swapped || bytes.Equal(current, next.sealed) {
		if next.refreshed {
			grantaudit.Log(ctx, r.auditor, "grant_tokens_refreshed", key.Owner, key.Client)
		}
		return next, string(next.sealed), true, nil
	}
	if current == nil {
		return grantRecord{}, "", false, nil
	}
	record, currentVersion, err := r.open(key, current)
	return record, currentVersion, false, err
}

func (r grantRepository) CompareAndDelete(ctx context.Context, key grantKey, version string) (bool, error) {
	return r.store.CompareAndDelete(ctx, GrantKey(key), []byte(version))
}

func (r grantRepository) Acquire(ctx context.Context, key grantKey, ttl time.Duration) (string, bool, error) {
	return r.store.AcquireRefreshLock(ctx, GrantKey(key), ttl)
}

func (r grantRepository) Release(ctx context.Context, key grantKey, lockValue string) error {
	return r.store.ReleaseRefreshLock(ctx, GrantKey(key), lockValue)
}

type grantWriteError struct{ err error }

func (e *grantWriteError) Error() string { return "thirdparty: failed to store grant" }
func (e *grantWriteError) Unwrap() error { return e.err }
