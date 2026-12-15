package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/refresh"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/storage"
)

// Provider tokens use one coordinator per server and one refresh lock per
// stored entry. Replicas sharing an entry must share the same lock store.

const (
	// providerRefreshWaitTimeout bounds a caller's wait for a usable provider
	// token, and the refresh request and write-back once sent. Sized to the
	// provider HTTP timeout (providers/oidc.DefaultHTTPTimeout).
	providerRefreshWaitTimeout = 10 * time.Second

	// providerRefreshLockTTL leaves time for refresh and save while allowing
	// an abandoned lock to expire. Their context deadlines precede expiry.
	providerRefreshLockTTL = providerRefreshWaitTimeout + 15*time.Second

	// providerRefreshPollInterval is how often a session that lost the race
	// re-checks the shared entry / retries the lock while a refresh is
	// in-flight elsewhere.
	providerRefreshPollInterval = 25 * time.Millisecond
)

// providerRefreshLocker returns the per-user refresh lock store when the
// configured backend implements storage.ProviderRefreshLockStore.
func (s *Server) providerRefreshLocker() (storage.ProviderRefreshLockStore, bool) {
	locker, ok := s.tokenStore.(storage.ProviderRefreshLockStore)
	return locker, ok
}

// isProviderTokenFresh reports whether the user's shared provider-token entry
// is already fresh — i.e. adopting it needs no provider call — relative to
// what the caller observed when it decided a refresh was needed.
//
// Three independent signals, any one suffices:
//
//   - Rotation identity: the shared entry's refresh token has rotated past
//     the one the caller observed. A sibling session refreshed in the
//     meantime; the entry is the newest credential there is. An entry with
//     no refresh token has not rotated: its refresh token was dropped after
//     the provider rejected it (rejectedProviderToken).
//   - Write-back identity: the shared entry's expiry differs from the one the
//     caller observed. Every winner write-back (and every login re-issue)
//     stamps the provider's new expiry, so a changed expiry means the entry
//     was rewritten with a newer credential since the caller's read — even
//     when the provider does NOT rotate refresh tokens and issues access
//     tokens shorter than the proactive threshold, where neither of the
//     other signals can ever fire. Guarded on both expiries being non-zero
//     so an unchanged snapshot, a nil/zero observation, or a zero-expiry
//     entry never reads as fresh through this signal.
//   - Real expiry: the entry's expiry is comfortably beyond the
//     proactive-refresh threshold. This relies on the shared entry carrying
//     the provider's REAL expiry (guaranteed since the unified layout —
//     never the storage-TTL-inflated expiry the legacy copies carried).
func (s *Server) isProviderTokenFresh(shared, observed *oauth2.Token) bool {
	if shared == nil {
		return false
	}
	if observed != nil && observed.RefreshToken != "" && shared.RefreshToken != "" && shared.RefreshToken != observed.RefreshToken {
		return true
	}
	if observed != nil && !observed.Expiry.IsZero() && !shared.Expiry.IsZero() &&
		!shared.Expiry.Equal(observed.Expiry) {
		return true
	}
	if shared.Expiry.IsZero() {
		return false
	}
	threshold := time.Duration(s.Config.TokenRefreshThreshold) * time.Second
	return time.Until(shared.Expiry) > threshold
}

// isContextError reports whether err is (or wraps) a context cancellation or
// deadline error.
func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// coordinatedRefreshByIssuedToken resolves the user behind an issued token
// (access or refresh) and returns that user's usable provider token through
// the coordinator. It is the entry point for the validation-time refresh
// paths, which hold an issued token rather than a user ID.
//
// The caller MUST have already established that the backend is unified (upts
// non-nil). The coordinator stores the rotated token, so callers MUST NOT
// write it back themselves: a second write outside the lock could overwrite
// a token another session just rotated in.
func (s *Server) coordinatedRefreshByIssuedToken(ctx context.Context, upts storage.UserProviderTokenStore, issuedToken string, observed *oauth2.Token) (*oauth2.Token, error) {
	userID, err := upts.GetProviderTokenRef(ctx, issuedToken)
	if err != nil {
		return nil, fmt.Errorf("resolve issued token to user for coordinated refresh: %w", err)
	}
	return s.refreshUserProviderToken(ctx, userID, observed)
}

// refreshUserProviderToken coordinates refresh of the shared per-user entry.
// observed feeds isProviderTokenFresh so callers can adopt a stored result.
func (s *Server) refreshUserProviderToken(ctx context.Context, userID string, observed *oauth2.Token) (*oauth2.Token, error) {
	if _, unified := s.userProviderTokenStore(); !unified {
		return nil, fmt.Errorf("coordinated provider refresh requires a storage.UserProviderTokenStore backend")
	}
	return s.coordinatedProviderToken(ctx, providerTokenKey{userID: userID}, observed)
}

// coordinatedProviderToken reports storage failures through storageUnavailable.
func (s *Server) coordinatedProviderToken(ctx context.Context, key providerTokenKey, observed *oauth2.Token) (*oauth2.Token, error) {
	coordinator, err := s.providerTokenCoordinator()
	if err != nil {
		return nil, err
	}
	token, err := coordinator.Token(ctx, key, observed)
	var storeErr *providerTokenStorageError
	if errors.As(err, &storeErr) {
		return nil, s.storageUnavailable(ctx, storeErr.operation, "", key.String(), storeErr.err)
	}
	if errors.Is(err, refresh.ErrEntryNotFound) {
		return nil, fmt.Errorf("failed to read shared provider token: %w", storage.ErrTokenNotFound)
	}
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, errors.New("coordinated provider refresh returned no token")
	}
	return token, nil
}

// providerTokenCoordinator returns the server's provider token coordinator,
// built on first use from the token store.
func (s *Server) providerTokenCoordinator() (*refresh.Coordinator[providerTokenKey, *oauth2.Token], error) {
	s.providerRefreshOnce.Do(func() {
		config := refresh.Config[providerTokenKey, *oauth2.Token]{
			Store:                 providerTokenStore{server: s},
			Refresh:               s.sendProviderRefreshRequest,
			Rejected:              rejectedProviderToken,
			IsRetryableWriteError: isRetryableProviderTokenWriteError,
			Usable:                s.isProviderTokenFresh,
			WaitTimeout:           providerRefreshWaitTimeout,
			LockTTL:               providerRefreshLockTTL,
			PollInterval:          providerRefreshPollInterval,
			Logger:                s.Logger,
		}
		if locker, ok := s.providerRefreshLocker(); ok {
			config.Locker = providerRefreshLock{locker: locker}
		}
		s.providerRefreshCoordinator, s.providerRefreshInitErr = refresh.New(config)
	})
	return s.providerRefreshCoordinator, s.providerRefreshInitErr
}

// sendProviderRefreshRequest sends the refresh request for the stored
// provider token. RFC 6749 section 6: the previous refresh token is carried
// forward when the provider omits a new one, since an empty refresh token on
// the shared entry would break every session of the user.
func (s *Server) sendProviderRefreshRequest(ctx context.Context, _ providerTokenKey, stored *oauth2.Token) (*oauth2.Token, error) {
	if stored == nil || stored.RefreshToken == "" {
		return nil, errProviderRefreshTokenMissing
	}
	next, err := s.provider.RefreshToken(ctx, stored.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token with provider: %w", err)
	}
	if next == nil {
		return nil, errors.New("provider refresh returned no token")
	}
	return preserveRefreshToken(next, stored.RefreshToken), nil
}

// errProviderRefreshTokenMissing means the stored provider token has no
// refresh token: the provider issued none, or rejected the last one for good
// and rejectedProviderToken dropped it. Only a new sign-in stores a provider
// token that can be refreshed again.
var errProviderRefreshTokenMissing = errors.New("provider token has no refresh token, the user has to sign in again")

// rejectedProviderToken is the coordinator's Rejected hook. A refresh token
// the provider rejected for good (isRefreshTokenRejected) is dropped from the
// stored provider token, so no session of the user, on any replica, sends it
// to the provider again: validation keeps using the access token until it
// expires and skips the proactive refresh, and a refresh grant fails with
// errProviderRefreshTokenMissing without a provider call. An entry whose
// access token has expired too is useless and is removed. A new sign-in
// stores a new provider token in either case. Any other failure, such as a
// provider outage, leaves the entry alone.
func rejectedProviderToken(stored *oauth2.Token, err error) *refresh.Rejection[*oauth2.Token] {
	if stored == nil || stored.RefreshToken == "" || !isRefreshTokenRejected(err) {
		return nil
	}
	if !stored.Expiry.IsZero() && !time.Now().Before(stored.Expiry) {
		return &refresh.Rejection[*oauth2.Token]{Remove: true}
	}
	return &refresh.Rejection[*oauth2.Token]{Replacement: withoutRefreshToken(stored)}
}

// isRefreshTokenRejected reports whether a provider refresh failed because the
// provider rejected the refresh token for good: the in-tree providers return
// providers.ErrRefreshTokenRejected, and a token endpoint error another
// provider returns unclassified is classified here.
func isRefreshTokenRejected(err error) bool {
	return errors.Is(providers.ClassifyRefreshError(err), providers.ErrRefreshTokenRejected)
}

// withoutRefreshToken returns a copy of token without its refresh token.
func withoutRefreshToken(token *oauth2.Token) *oauth2.Token {
	copied := *token
	copied.RefreshToken = ""
	return &copied
}

// providerTokenKey names one provider token entry: the user's shared entry,
// or in the legacy layout the copy stored under one issued token.
type providerTokenKey struct {
	userID        string
	legacyTokenID string
}

// String keys the in-process run and the refresh lock.
func (k providerTokenKey) String() string {
	if k.legacyTokenID != "" {
		return fmt.Sprintf("legacy:%x", sha256.Sum256([]byte(k.legacyTokenID)))
	}
	return k.userID
}

// LogValue keeps the user ID and issued tokens out of logs.
func (k providerTokenKey) LogValue() slog.Value {
	return slog.StringValue(helpers.HashForLogging(k.String()))
}

// providerTokenStorageError preserves the failed operation for storageUnavailable.
type providerTokenStorageError struct {
	operation string
	err       error
}

func (e *providerTokenStorageError) Error() string { return e.operation + ": " + e.err.Error() }
func (e *providerTokenStorageError) Unwrap() error { return e.err }

func isRetryableProviderTokenWriteError(err error) bool {
	var storageErr *providerTokenStorageError
	return errors.As(err, &storageErr) && storage.IsTransientError(storageErr.err)
}

// providerTokenStore uses the backend's atomic operations for versioned
// shared entries. Legacy and custom stores compare under the refresh lock.
type providerTokenStore struct{ server *Server }

func (p providerTokenStore) Load(ctx context.Context, key providerTokenKey) (*oauth2.Token, string, error) {
	if store := p.versionedStore(key); store != nil {
		token, version, err := store.LoadUserProviderToken(ctx, key.userID)
		return token, version, providerTokenReadError(err)
	}
	token, err := p.load(ctx, key)
	if errors.Is(err, storage.ErrTokenNotFound) {
		return nil, "", nil
	}
	if err := providerTokenReadError(err); err != nil {
		return nil, "", err
	}
	version, err := providerTokenVersion(token)
	return token, version, err
}

func providerTokenReadError(err error) error {
	if storage.IsTransientError(err) {
		return &providerTokenStorageError{operation: "read shared provider token", err: err}
	}
	if err != nil {
		return fmt.Errorf("failed to read shared provider token: %w", err)
	}
	return nil
}

func (p providerTokenStore) versionedStore(key providerTokenKey) storage.VersionedUserProviderTokenStore {
	if key.legacyTokenID != "" {
		return nil
	}
	store, _ := p.server.tokenStore.(storage.VersionedUserProviderTokenStore)
	return store
}

func (p providerTokenStore) load(ctx context.Context, key providerTokenKey) (*oauth2.Token, error) {
	if key.legacyTokenID != "" {
		return p.server.tokenStore.GetToken(ctx, key.legacyTokenID)
	}
	upts, unified := p.server.userProviderTokenStore()
	if !unified {
		return nil, errors.New("token store has no shared provider token entries")
	}
	return upts.GetUserProviderToken(ctx, key.userID)
}

func (p providerTokenStore) CompareAndSwap(ctx context.Context, key providerTokenKey, version string, next *oauth2.Token) (*oauth2.Token, string, bool, error) {
	if store := p.versionedStore(key); store != nil {
		current, currentVersion, swapped, err := store.CompareAndSwapUserProviderToken(ctx, key.userID, version, next)
		if err != nil {
			return nil, "", false, &providerTokenStorageError{operation: "save refreshed provider token", err: err}
		}
		return current, currentVersion, swapped, nil
	}
	current, currentVersion, err := p.Load(ctx, key)
	if err != nil || currentVersion != version {
		return current, currentVersion, false, err
	}
	nextVersion, err := providerTokenVersion(next)
	if err != nil {
		return nil, "", false, err
	}
	if err := ctx.Err(); err != nil {
		return nil, "", false, err
	}
	if err := p.save(ctx, key, next); err != nil {
		return nil, "", false, &providerTokenStorageError{operation: "save refreshed provider token", err: err}
	}
	return next, nextVersion, true, nil
}

func (p providerTokenStore) CompareAndDelete(ctx context.Context, key providerTokenKey, version string) (bool, error) {
	if store := p.versionedStore(key); store != nil {
		deleted, err := store.CompareAndDeleteUserProviderToken(ctx, key.userID, version)
		if err != nil {
			return false, &providerTokenStorageError{operation: "delete provider token", err: err}
		}
		return deleted, nil
	}
	if version == "" {
		return false, nil
	}
	_, currentVersion, err := p.Load(ctx, key)
	if err != nil || currentVersion != version {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if key.legacyTokenID != "" {
		err = p.server.tokenStore.DeleteToken(ctx, key.legacyTokenID)
	} else if store, unified := p.server.userProviderTokenStore(); unified {
		err = store.DeleteUserProviderToken(ctx, key.userID)
	} else {
		err = errors.New("token store has no shared provider token entries")
	}
	if err != nil {
		return false, &providerTokenStorageError{operation: "delete provider token", err: err}
	}
	return true, nil
}

func providerTokenVersion(token *oauth2.Token) (string, error) {
	if token == nil {
		return "", nil
	}
	digest := sha256.New()
	var size [8]byte
	// Length prefixes distinguish adjacent fields with the same concatenation.
	for _, field := range []string{token.AccessToken, token.RefreshToken, token.TokenType, token.Expiry.UTC().Format(time.RFC3339Nano)} {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = digest.Write(size[:])
		_, _ = io.WriteString(digest, field)
	}
	if err := json.NewEncoder(digest).Encode(storage.ExtractTokenExtra(token)); err != nil {
		return "", fmt.Errorf("encode provider token version: %w", err)
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func (p providerTokenStore) save(ctx context.Context, key providerTokenKey, next *oauth2.Token) error {
	if key.legacyTokenID != "" {
		return p.server.tokenStore.SaveToken(ctx, key.legacyTokenID, next)
	}
	upts, unified := p.server.userProviderTokenStore()
	if !unified {
		return errors.New("token store has no shared provider token entries")
	}
	return upts.SaveUserProviderToken(ctx, key.userID, next)
}

// providerRefreshLock is the storage refresh lock, keyed by the key's String.
type providerRefreshLock struct {
	locker storage.ProviderRefreshLockStore
}

func (l providerRefreshLock) Acquire(ctx context.Context, key providerTokenKey, ttl time.Duration) (string, bool, error) {
	lockValue, acquired, err := l.locker.AcquireProviderRefreshLock(ctx, key.String(), ttl)
	if err != nil {
		return "", false, &providerTokenStorageError{operation: "acquire provider refresh lock", err: err}
	}
	return lockValue, acquired, nil
}

func (l providerRefreshLock) Release(ctx context.Context, key providerTokenKey, lockValue string) error {
	return l.locker.ReleaseProviderRefreshLock(ctx, key.String(), lockValue)
}
