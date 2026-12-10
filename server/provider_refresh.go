package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/refresh"
	"github.com/giantswarm/mcp-oauth/storage"
)

// Coordinated refresh of the provider token: providers such as Dex rotate
// refresh tokens on first use, so every session of a user, on every replica,
// goes through one refresh.Coordinator. It sends at most one refresh request
// per refresh token and lets everyone else adopt the stored result. The
// refresh lock (storage.ProviderRefreshLockStore) coordinates replicas when
// the backend provides it.

const (
	// providerRefreshWaitTimeout bounds a caller's wait for a usable provider
	// token, and the refresh request and write-back once sent. Sized to the
	// provider HTTP timeout (providers/oidc.DefaultHTTPTimeout).
	providerRefreshWaitTimeout = 10 * time.Second

	// providerRefreshLockTTL is the refresh lock's lifetime: it outlives a
	// live holder's refresh request and write-back, which end before it,
	// and still expires when a holder stops.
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
//     meantime; the entry is the newest credential there is.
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
	if observed != nil && observed.RefreshToken != "" && shared.RefreshToken != observed.RefreshToken {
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

// refreshUserProviderToken returns the user's usable provider token from the
// shared entry, sending at most one refresh request across the user's
// sessions and the server's replicas. observed is the provider token the
// caller read before deciding a refresh was needed; it feeds
// isProviderTokenFresh. The returned token is the shared entry's current
// value.
func (s *Server) refreshUserProviderToken(ctx context.Context, userID string, observed *oauth2.Token) (*oauth2.Token, error) {
	if _, unified := s.userProviderTokenStore(); !unified {
		return nil, fmt.Errorf("coordinated provider refresh requires a storage.UserProviderTokenStore backend")
	}
	return s.coordinatedProviderToken(ctx, providerTokenKey{userID: userID}, observed)
}

// coordinatedProviderToken runs key through the provider token coordinator
// and reports a storage failure it met once, as storageUnavailable.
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
	s.providerTokensOnce.Do(func() {
		cfg := refresh.Config[providerTokenKey, *oauth2.Token]{
			Store:        providerTokenStore{server: s},
			Refresh:      s.sendProviderRefreshRequest,
			Usable:       s.isProviderTokenFresh,
			WaitTimeout:  providerRefreshWaitTimeout,
			LockTTL:      providerRefreshLockTTL,
			PollInterval: providerRefreshPollInterval,
			Logger:       s.Logger,
		}
		if locker, ok := s.providerRefreshLocker(); ok {
			cfg.Locker = providerRefreshLock{locker: locker}
		}
		s.providerTokens, s.providerTokensErr = refresh.New(cfg)
	})
	return s.providerTokens, s.providerTokensErr
}

// sendProviderRefreshRequest sends the refresh request for the stored
// provider token. RFC 6749 section 5.1: the previous refresh token is carried
// forward when the provider omits a new one, since an empty refresh token on
// the shared entry would break every session of the user.
func (s *Server) sendProviderRefreshRequest(ctx context.Context, _ providerTokenKey, stored *oauth2.Token) (*oauth2.Token, error) {
	if stored == nil || stored.RefreshToken == "" {
		return nil, errors.New("shared provider token for user has no refresh token")
	}
	next, err := s.provider.RefreshToken(ctx, stored.RefreshToken)
	if err != nil {
		return nil, fmt.Errorf("failed to refresh token with provider: %w", err)
	}
	return preserveRefreshToken(next, stored.RefreshToken), nil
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

// providerTokenStorageError is a storage failure the coordinator met,
// reported once by coordinatedProviderToken.
type providerTokenStorageError struct {
	operation string
	err       error
}

func (e *providerTokenStorageError) Error() string { return e.operation + ": " + e.err.Error() }
func (e *providerTokenStorageError) Unwrap() error { return e.err }

// providerTokenStore reads and writes provider token entries for the
// coordinator. It saves unconditionally: the refresh lock is the only guard
// against a concurrent write.
type providerTokenStore struct{ server *Server }

func (p providerTokenStore) Load(ctx context.Context, key providerTokenKey) (*oauth2.Token, error) {
	token, err := p.load(ctx, key)
	if storage.IsTransientError(err) {
		return nil, &providerTokenStorageError{operation: "read shared provider token", err: err}
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read shared provider token: %w", err)
	}
	return token, nil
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

func (p providerTokenStore) Save(ctx context.Context, key providerTokenKey, _, next *oauth2.Token) (*oauth2.Token, error) {
	if err := p.save(ctx, key, next); err != nil {
		return nil, &providerTokenStorageError{operation: "save refreshed provider token", err: err}
	}
	return next, nil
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
