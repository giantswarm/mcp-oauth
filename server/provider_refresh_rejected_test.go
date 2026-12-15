package server

// Tests for a provider refresh token the provider refused for good
// (invalid_grant), as Dex refuses one a newer sign-in of the same user and
// client replaced. Only a new sign-in can fix it, so the refused refresh token
// is sent to the provider once and never again: neither validation's
// proactive or expired-token refresh, on any replica, nor a refresh grant
// (see handler's TestServeToken_RefreshGrant_ProviderRejects_CallsProviderOnce).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

const rejectedTestAccessToken = "issued-access-token" // nolint:gosec // G101: test token, not a credential

// refusingProvider answers every refresh with err and counts the calls.
type refusingProvider struct {
	calls atomic.Int32
	err   error
}

func (p *refusingProvider) refresh(context.Context, string) (*oauth2.Token, error) {
	p.calls.Add(1)
	return nil, p.err
}

// dexInvalidGrant is Dex's answer to a refresh token a newer sign-in replaced.
func dexInvalidGrant() error {
	return &oauth2.RetrieveError{
		Response:         &http.Response{StatusCode: http.StatusBadRequest},
		ErrorCode:        "invalid_grant",
		ErrorDescription: "Refresh token is invalid or has already been claimed by another client.",
	}
}

// newValidatingRefreshTestServer is newRefreshTestServer with a provider that
// accepts every access token.
func newValidatingRefreshTestServer(t *testing.T, store storage.Combined, refresh func(context.Context, string) (*oauth2.Token, error)) *Server {
	t.Helper()
	srv := newRefreshTestServer(t, store, refresh)
	srv.provider.(*mock.Provider).ValidateTokenFunc = func(context.Context, string) (*providers.UserInfo, error) {
		return &providers.UserInfo{ID: refreshTestUserID, Email: "user@example.com"}, nil
	}
	return srv
}

func newRejectedTestStore(t *testing.T) *memory.Store {
	t.Helper()
	store := memory.New(memory.WithCleanupInterval(time.Hour))
	t.Cleanup(store.Stop)
	return store
}

// TestValidateToken_ProactiveRefreshRejected_CallsProviderOnce: validations of
// a token inside the proactive threshold send the refused refresh token once.
// The access token keeps validating until it expires, on the replica that met
// the refusal and on one that did not.
func TestValidateToken_ProactiveRefreshRejected_CallsProviderOnce(t *testing.T) {
	ctx := context.Background()
	store := newRejectedTestStore(t)
	dex := &refusingProvider{err: dexInvalidGrant()}
	replicaA := newValidatingRefreshTestServer(t, store, dex.refresh)
	replicaB := newValidatingRefreshTestServer(t, store, dex.refresh)
	seedProviderToken(t, store, rejectedTestAccessToken, refreshTestUserID, &oauth2.Token{
		AccessToken: "dex-at", TokenType: "Bearer", RefreshToken: "dex-rt", Expiry: time.Now().Add(2 * time.Minute),
	})

	_, err := replicaA.ValidateToken(ctx, rejectedTestAccessToken)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		shared, err := store.GetUserProviderToken(ctx, refreshTestUserID)
		return err == nil && shared.RefreshToken == ""
	}, 5*time.Second, 5*time.Millisecond, "the refused refresh token must be dropped from the shared entry")

	for range 10 {
		for _, replica := range []*Server{replicaA, replicaB} {
			_, err := replica.ValidateToken(ctx, rejectedTestAccessToken)
			require.NoError(t, err, "the access token works until it expires")
		}
	}
	require.EqualValues(t, 1, dex.calls.Load())

	shared, err := store.GetUserProviderToken(ctx, refreshTestUserID)
	require.NoError(t, err)
	require.Equal(t, "dex-at", shared.AccessToken, "the access token is kept")
}

// TestValidateToken_ExpiredRefreshRejected_CallsProviderOnce: validations of
// a token past expiry send the refused refresh token once; the useless entry
// is removed and later validations fail without a provider call.
func TestValidateToken_ExpiredRefreshRejected_CallsProviderOnce(t *testing.T) {
	ctx := context.Background()
	store := newRejectedTestStore(t)
	dex := &refusingProvider{err: dexInvalidGrant()}
	srv := newValidatingRefreshTestServer(t, store, dex.refresh)
	seedProviderToken(t, store, rejectedTestAccessToken, refreshTestUserID, &oauth2.Token{
		AccessToken: "dex-at", TokenType: "Bearer", RefreshToken: "dex-rt", Expiry: time.Now().Add(-time.Minute),
	})

	for range 10 {
		_, err := srv.ValidateToken(ctx, rejectedTestAccessToken)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrProviderUnavailable, "a refusal is no outage")
	}
	require.EqualValues(t, 1, dex.calls.Load())

	_, err := store.GetUserProviderToken(ctx, refreshTestUserID)
	require.ErrorIs(t, err, storage.ErrTokenNotFound)
}

// TestRefreshUserProviderToken_RejectedThenSignIn: after a refusal the shared
// entry is not refreshed again, and a sign-in that replaces it ends that.
func TestRefreshUserProviderToken_RejectedThenSignIn(t *testing.T) {
	srv, store, dex := newRefreshTestMemoryServer(t)
	ctx := context.Background()
	provider := srv.provider.(*mock.Provider)
	refusing := &refusingProvider{err: fmt.Errorf("failed to refresh token: %w", providers.ClassifyRefreshError(dexInvalidGrant()))}
	provider.RefreshTokenFunc = refusing.refresh

	observed := staleProviderToken(dex)
	require.NoError(t, store.SaveUserProviderToken(ctx, refreshTestUserID, observed))

	_, err := srv.refreshUserProviderToken(ctx, refreshTestUserID, observed)
	require.ErrorIs(t, err, providers.ErrRefreshTokenRejected)

	retired, err := store.GetUserProviderToken(ctx, refreshTestUserID)
	require.NoError(t, err)
	for range 5 {
		_, err = srv.refreshUserProviderToken(ctx, refreshTestUserID, retired)
		require.ErrorIs(t, err, errProviderRefreshTokenMissing)
		_, err = srv.refreshUserProviderToken(ctx, refreshTestUserID, observed)
		require.ErrorIs(t, err, errProviderRefreshTokenMissing, "a retired entry is not a rotated one")
	}
	require.EqualValues(t, 1, refusing.calls.Load())

	// A sign-in stores a new provider token, which refreshes again.
	provider.RefreshTokenFunc = dex.refresh
	signedIn := staleProviderToken(dex)
	require.NoError(t, store.SaveUserProviderToken(ctx, refreshTestUserID, signedIn))
	got, err := srv.refreshUserProviderToken(ctx, refreshTestUserID, signedIn)
	require.NoError(t, err)
	require.Equal(t, "dex-rt-1", got.RefreshToken)
}

// TestValidateToken_ProactiveRefreshRejected_LegacyLayout: in the legacy
// layout the access token's own provider token copy drops the refused refresh
// token.
func TestValidateToken_ProactiveRefreshRejected_LegacyLayout(t *testing.T) {
	ctx := context.Background()
	mem := newRejectedTestStore(t)
	store := legacyLayoutStore{
		Combined: mem, RefreshTokenFamilyStore: mem, TokenRevocationStore: mem,
		TokenFamilyRevocationStore: mem, TokenMetadataStore: mem, TokenMetadataGetter: mem,
		ProviderRefreshLockStore: mem,
	}
	dex := &refusingProvider{err: dexInvalidGrant()}
	srv := newValidatingRefreshTestServer(t, store, dex.refresh)
	_, unified := srv.userProviderTokenStore()
	require.False(t, unified, "the fixture must use the legacy layout")

	registerTestClient(t, mem, "test-client")
	require.NoError(t, mem.SaveToken(ctx, rejectedTestAccessToken, &oauth2.Token{
		AccessToken: "dex-at", TokenType: "Bearer", RefreshToken: "dex-rt", Expiry: time.Now().Add(2 * time.Minute),
	}))
	require.NoError(t, mem.SaveTokenMetadata(ctx, rejectedTestAccessToken, storage.TokenMetadata{
		UserID: refreshTestUserID, ClientID: "test-client", TokenType: "access",
		ExpiresAt: time.Now().Add(time.Hour), Audience: "https://auth.example.com",
	}))

	_, err := srv.ValidateToken(ctx, rejectedTestAccessToken)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		copied, err := mem.GetToken(ctx, rejectedTestAccessToken)
		return err == nil && copied.RefreshToken == ""
	}, 5*time.Second, 5*time.Millisecond, "the refused refresh token must be dropped from the access token's copy")

	srv.proactiveRefreshBackoff = proactiveRefreshBackoff{}
	for range 5 {
		_, err := srv.ValidateToken(ctx, rejectedTestAccessToken)
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, dex.calls.Load())
}

// TestValidateToken_ProactiveRefreshOutage_Backoff: a provider that does not
// answer the proactive refresh is asked again only after
// proactiveRefreshRetryInterval, and keeps its refresh token.
func TestValidateToken_ProactiveRefreshOutage_Backoff(t *testing.T) {
	ctx := context.Background()
	store := newRejectedTestStore(t)
	dex := &refusingProvider{err: &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}}}
	srv := newValidatingRefreshTestServer(t, store, dex.refresh)
	stored := &oauth2.Token{
		AccessToken: "dex-at", TokenType: "Bearer", RefreshToken: "dex-rt", Expiry: time.Now().Add(2 * time.Minute),
	}
	seedProviderToken(t, store, rejectedTestAccessToken, refreshTestUserID, stored)

	_, err := srv.ValidateToken(ctx, rejectedTestAccessToken)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return !srv.proactiveRefreshBackoff.due(stored, time.Now())
	}, 5*time.Second, 5*time.Millisecond, "the failed proactive refresh must pause the next one")

	for range 10 {
		_, err := srv.ValidateToken(ctx, rejectedTestAccessToken)
		require.NoError(t, err)
	}
	require.EqualValues(t, 1, dex.calls.Load())

	shared, err := store.GetUserProviderToken(ctx, refreshTestUserID)
	require.NoError(t, err)
	require.Equal(t, "dex-rt", shared.RefreshToken, "an outage keeps the refresh token")
}

func TestRejectedProviderToken(t *testing.T) {
	live := &oauth2.Token{AccessToken: "at", RefreshToken: "rt", Expiry: time.Now().Add(time.Minute)}
	expired := &oauth2.Token{AccessToken: "at", RefreshToken: "rt", Expiry: time.Now().Add(-time.Minute)}
	tests := []struct {
		name    string
		stored  *oauth2.Token
		err     error
		want    bool
		removed bool
	}{
		{"unclassified invalid_grant", live, dexInvalidGrant(), true, false},
		{"classified invalid_grant", live, fmt.Errorf("failed to refresh token: %w", providers.ClassifyRefreshError(dexInvalidGrant())), true, false},
		{"expired token", expired, dexInvalidGrant(), true, true},
		{"provider 503", live, &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}}, false, false},
		{"provider 400 temporarily_unavailable", live, &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadRequest}, ErrorCode: "temporarily_unavailable"}, false, false},
		{"provider invalid_client", live, &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusUnauthorized}, ErrorCode: "invalid_client"}, false, false},
		{"timeout", live, context.DeadlineExceeded, false, false},
		{"other error", live, errors.New("boom"), false, false},
		{"no refresh token", &oauth2.Token{AccessToken: "at", Expiry: live.Expiry}, dexInvalidGrant(), false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rejection := rejectedProviderToken(tt.stored, tt.err)
			if !tt.want {
				require.Nil(t, rejection)
				return
			}
			require.NotNil(t, rejection)
			require.Equal(t, tt.removed, rejection.Remove)
			if !tt.removed {
				require.Empty(t, rejection.Replacement.RefreshToken)
				require.Equal(t, tt.stored.AccessToken, rejection.Replacement.AccessToken)
				require.Equal(t, tt.stored.Expiry, rejection.Replacement.Expiry)
				require.Equal(t, "rt", tt.stored.RefreshToken, "the stored token is not changed")
			}
		})
	}
}

func TestProactiveRefreshBackoff(t *testing.T) {
	var backoff proactiveRefreshBackoff
	now := time.Now()
	token := &oauth2.Token{RefreshToken: "rt-1"}
	other := &oauth2.Token{RefreshToken: "rt-2"}

	require.True(t, backoff.due(token, now))
	backoff.failed(token, now)
	require.False(t, backoff.due(token, now))
	require.False(t, backoff.due(token, now.Add(proactiveRefreshRetryInterval-time.Second)))
	require.True(t, backoff.due(token, now.Add(proactiveRefreshRetryInterval)))
	require.True(t, backoff.due(other, now), "a rotated or new refresh token is due at once")

	backoff.succeeded(token)
	require.True(t, backoff.due(token, now))

	backoff.failed(token, now)
	backoff.failed(other, now.Add(proactiveRefreshRetryInterval))
	require.Len(t, backoff.until, 1, "a pause that is over is forgotten")
}
