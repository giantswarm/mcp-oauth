package valkey

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	vk "github.com/valkey-io/valkey-go"

	"github.com/giantswarm/mcp-oauth/thirdparty"
)

// Third-party grants live under {prefix}thirdparty:, keyed by
// sha256(owner):sha256(client). The owner comes first so that every grant of
// one resource owner shares a key prefix. Values are the sealed grants as
// given: this store neither seals nor reads them.

// thirdPartyGrantStore is the Valkey thirdparty.GrantStore. It shares its
// Store's client, ACL user and key prefix.
type thirdPartyGrantStore struct {
	store *Store
}

// ThirdPartyGrantStore returns a thirdparty.GrantStore on this store's
// Valkey, shared by every replica using the same key prefix.
func (s *Store) ThirdPartyGrantStore() thirdparty.GrantStore {
	return thirdPartyGrantStore{store: s}
}

func (g thirdPartyGrantStore) keys(key thirdparty.GrantKey) (grant, lock string, err error) {
	if err := key.Validate(); err != nil {
		return "", "", err
	}
	for _, field := range []string{key.Owner.Issuer, key.Owner.Subject, key.Client} {
		if err := validateInputLength(field); err != nil {
			return "", "", err
		}
	}
	owner := hashKeyComponent(lengthPrefixed(key.Owner.Issuer, key.Owner.Subject))
	client := hashKeyComponent(key.Client)
	return g.store.keyOf("thirdparty", "grant", owner, client), g.store.keyOf("thirdparty", "lock", owner, client), nil
}

// lengthPrefixed encodes fields so that no two field lists encode alike.
func lengthPrefixed(fields ...string) string {
	var b []byte
	for _, field := range fields {
		b = binary.AppendUvarint(b, uint64(len(field)))
		b = append(b, field...)
	}
	return string(b)
}

func validateSealedGrant(sealed []byte, ttl time.Duration) error {
	if len(sealed) == 0 {
		return errors.New("sealed grant cannot be empty")
	}
	if len(sealed) > maxInputValueLength {
		return ErrInputTooLarge
	}
	if ttl < 0 {
		return errors.New("grant ttl cannot be negative")
	}
	return nil
}

func (g thirdPartyGrantStore) Get(ctx context.Context, key thirdparty.GrantKey) (sealed []byte, err error) {
	op := g.store.startTracedOp(ctx, "get_third_party_grant")
	defer op.end(&err)

	grantKey, _, err := g.keys(key)
	if err != nil {
		return nil, err
	}
	sealed, err = g.store.client.Do(op.ctx, g.store.client.B().Get().Key(grantKey).Build()).AsBytes()
	if vk.IsValkeyNil(err) {
		return nil, thirdparty.ErrGrantNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get third-party grant: %w", err)
	}
	return sealed, nil
}

func (g thirdPartyGrantStore) Save(ctx context.Context, key thirdparty.GrantKey, sealed []byte, ttl time.Duration) (err error) {
	op := g.store.startTracedOp(ctx, "save_third_party_grant")
	defer op.end(&err)

	grantKey, _, err := g.keys(key)
	if err != nil {
		return err
	}
	if err = validateSealedGrant(sealed, ttl); err != nil {
		return err
	}
	set := g.store.client.B().Set().Key(grantKey).Value(vk.BinaryString(sealed))
	if ttl > 0 {
		err = g.store.client.Do(op.ctx, set.PxMilliseconds(max(ttl.Milliseconds(), 1)).Build()).Error()
	} else {
		err = g.store.client.Do(op.ctx, set.Build()).Error()
	}
	if err != nil {
		return fmt.Errorf("failed to save third-party grant: %w", err)
	}
	return nil
}

func (g thirdPartyGrantStore) CompareAndSwap(ctx context.Context, key thirdparty.GrantKey, old, next []byte, ttl time.Duration) (current []byte, swapped bool, err error) {
	op := g.store.startTracedOp(ctx, "compare_and_swap_third_party_grant")
	defer op.end(&err)

	grantKey, _, err := g.keys(key)
	if err != nil {
		return nil, false, err
	}
	if err = validateSealedGrant(next, ttl); err != nil {
		return nil, false, err
	}
	stored, swapped, err := g.store.compareAndSwap(op.ctx, grantKey, string(old), string(next), ttl, false)
	if err != nil {
		return nil, false, fmt.Errorf("failed to compare and swap third-party grant: %w", err)
	}
	if stored == "" {
		return nil, swapped, nil
	}
	return []byte(stored), swapped, nil
}

func (g thirdPartyGrantStore) CompareAndDelete(ctx context.Context, key thirdparty.GrantKey, expected []byte) (deleted bool, err error) {
	op := g.store.startTracedOp(ctx, "compare_and_delete_third_party_grant")
	defer op.end(&err)

	grantKey, _, err := g.keys(key)
	if err != nil {
		return false, err
	}
	deleted, err = g.store.compareAndDelete(op.ctx, grantKey, vk.BinaryString(expected))
	if err != nil {
		return false, fmt.Errorf("failed to compare and delete third-party grant: %w", err)
	}
	return deleted, nil
}

func (g thirdPartyGrantStore) Delete(ctx context.Context, key thirdparty.GrantKey) (err error) {
	op := g.store.startTracedOp(ctx, "delete_third_party_grant")
	defer op.end(&err)

	grantKey, _, err := g.keys(key)
	if err != nil {
		return err
	}
	if err = g.store.client.Do(op.ctx, g.store.client.B().Del().Key(grantKey).Build()).Error(); err != nil {
		return fmt.Errorf("failed to delete third-party grant: %w", err)
	}
	return nil
}

func (g thirdPartyGrantStore) AcquireRefreshLock(ctx context.Context, key thirdparty.GrantKey, ttl time.Duration) (lockValue string, acquired bool, err error) {
	op := g.store.startTracedOp(ctx, "acquire_third_party_refresh_lock")
	defer op.end(&err)

	_, lockKey, err := g.keys(key)
	if err != nil {
		return "", false, err
	}
	lockValue, acquired, err = g.store.acquireLock(op.ctx, lockKey, ttl)
	if err != nil {
		return "", false, fmt.Errorf("failed to acquire third-party refresh lock: %w", err)
	}
	return lockValue, acquired, nil
}

func (g thirdPartyGrantStore) ReleaseRefreshLock(ctx context.Context, key thirdparty.GrantKey, lockValue string) (err error) {
	op := g.store.startTracedOp(ctx, "release_third_party_refresh_lock")
	defer op.end(&err)

	_, lockKey, err := g.keys(key)
	if err != nil {
		return err
	}
	if _, err = g.store.compareAndDelete(op.ctx, lockKey, lockValue); err != nil {
		return fmt.Errorf("failed to release third-party refresh lock: %w", err)
	}
	return nil
}
