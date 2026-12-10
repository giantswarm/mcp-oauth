package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/oauth2"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/storage/memory"
)

type cancelOnProviderTokenLoad struct {
	*memory.Store
	cancel context.CancelFunc
}

func (s cancelOnProviderTokenLoad) GetUserProviderToken(ctx context.Context, userID string) (*oauth2.Token, error) {
	s.cancel()
	return s.Store.GetUserProviderToken(ctx, userID)
}

func TestProviderRefresh_CancelledDuringLoadDoesNotRotate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := memory.New(memory.WithCleanupInterval(time.Hour))
		t.Cleanup(store.Stop)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls atomic.Int32
		server := newRefreshTestServer(t, cancelOnProviderTokenLoad{Store: store, cancel: cancel},
			func(context.Context, string) (*oauth2.Token, error) {
				calls.Add(1)
				return &oauth2.Token{AccessToken: "new", RefreshToken: "new-refresh"}, nil
			})
		observed := &oauth2.Token{AccessToken: "old", RefreshToken: "old-refresh", Expiry: time.Now()}
		require.NoError(t, store.SaveUserProviderToken(t.Context(), refreshTestUserID, observed))
		_, err := server.refreshUserProviderToken(ctx, refreshTestUserID, observed)
		require.ErrorIs(t, err, context.Canceled)
		synctest.Wait()
		require.Zero(t, calls.Load())
		stored, err := store.GetUserProviderToken(t.Context(), refreshTestUserID)
		require.NoError(t, err)
		require.Equal(t, observed.RefreshToken, stored.RefreshToken)
	})
}

func TestSendProviderRefreshRequest(t *testing.T) {
	providerFailure := errors.New("provider unavailable")
	for _, test := range []struct {
		name            string
		stored          *oauth2.Token
		next            *oauth2.Token
		providerError   error
		expectedError   string
		expectedRefresh string
		expectedCalls   int32
	}{
		{name: "missing token", expectedError: "has no refresh token"},
		{name: "missing refresh token", stored: &oauth2.Token{}, expectedError: "has no refresh token"},
		{name: "missing response", stored: &oauth2.Token{RefreshToken: "old"}, expectedError: "returned no token", expectedCalls: 1},
		{name: "omitted replacement", stored: &oauth2.Token{RefreshToken: "old"}, next: &oauth2.Token{AccessToken: "new"}, expectedRefresh: "old", expectedCalls: 1},
		{name: "rotated", stored: &oauth2.Token{RefreshToken: "old"}, next: &oauth2.Token{AccessToken: "new", RefreshToken: "new-refresh"}, expectedRefresh: "new-refresh", expectedCalls: 1},
		{name: "provider error", stored: &oauth2.Token{RefreshToken: "old"}, providerError: providerFailure, expectedError: "failed to refresh token with provider", expectedCalls: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := memory.New()
			t.Cleanup(store.Stop)
			var calls atomic.Int32
			server := newRefreshTestServer(t, store, func(context.Context, string) (*oauth2.Token, error) {
				calls.Add(1)
				return test.next, test.providerError
			})
			result, err := server.sendProviderRefreshRequest(t.Context(), providerTokenKey{userID: refreshTestUserID}, test.stored)
			if test.expectedError != "" {
				require.ErrorContains(t, err, test.expectedError)
				require.Nil(t, result)
			} else {
				require.NoError(t, err)
				require.Equal(t, test.expectedRefresh, result.RefreshToken)
			}
			if test.providerError != nil {
				require.ErrorIs(t, err, test.providerError)
			}
			require.Equal(t, test.expectedCalls, calls.Load())
		})
	}
}
