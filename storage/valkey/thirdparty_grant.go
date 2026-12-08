package valkey

import (
	"bytes"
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

// luaScriptCompareAndSwapGrant replaces a grant only while it holds the
// expected value, in one atomic script, and otherwise returns the value it
// holds.
//
// KEYS[1] = grant key, ARGV[1] = expected value, ARGV[2] = new value,
// ARGV[3] = TTL in milliseconds, 0 for none.
// Returns {1} when swapped, {0, current} when the key holds another value,
// {0} when it holds none.
const luaScriptCompareAndSwapGrant = `
local current = redis.call('GET', KEYS[1])
if current == ARGV[1] then
    if tonumber(ARGV[3]) > 0 then
        redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
    else
        redis.call('SET', KEYS[1], ARGV[2])
    end
    return {1}
end
if current then
    return {0, current}
end
return {0}
`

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
	var millis int64
	if ttl > 0 {
		millis = max(ttl.Milliseconds(), 1)
	}
	result, err := g.store.client.Do(op.ctx, g.store.client.B().Eval().Script(luaScriptCompareAndSwapGrant).
		Numkeys(1).Key(grantKey).
		Arg(vk.BinaryString(old), vk.BinaryString(next), fmt.Sprint(millis)).
		Build()).ToArray()
	if err != nil {
		return nil, false, fmt.Errorf("failed to compare and swap third-party grant: %w", err)
	}
	if len(result) == 0 {
		return nil, false, errors.New("failed to compare and swap third-party grant: empty script result")
	}
	if status, statusErr := result[0].AsInt64(); statusErr != nil {
		return nil, false, fmt.Errorf("failed to compare and swap third-party grant: %w", statusErr)
	} else if status == 1 {
		return bytes.Clone(next), true, nil
	}
	if len(result) < 2 {
		return nil, false, nil
	}
	current, err = result[1].AsBytes()
	if err != nil {
		return nil, false, fmt.Errorf("failed to compare and swap third-party grant: %w", err)
	}
	return current, false, nil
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
