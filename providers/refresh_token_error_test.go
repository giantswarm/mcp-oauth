package providers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

func TestClassifyRefreshError(t *testing.T) {
	retrieveError := func(code string, status int) error {
		return fmt.Errorf("refresh: %w", &oauth2.RetrieveError{Response: &http.Response{StatusCode: status}, ErrorCode: code})
	}
	tests := []struct {
		name     string
		err      error
		codes    []string
		rejected bool
	}{
		{name: "invalid_grant", err: retrieveError("invalid_grant", http.StatusBadRequest), rejected: true},
		{name: "provider code", err: retrieveError("bad_refresh_token", http.StatusOK), codes: []string{"bad_refresh_token"}, rejected: true},
		{name: "provider code not named", err: retrieveError("bad_refresh_token", http.StatusOK)},
		{name: "invalid_client", err: retrieveError("invalid_client", http.StatusUnauthorized)},
		{name: "server error", err: retrieveError("", http.StatusServiceUnavailable)},
		{name: "rate limited", err: retrieveError("", http.StatusTooManyRequests)},
		{name: "rate limited with provider code", err: retrieveError("bad_refresh_token", http.StatusTooManyRequests), codes: []string{"bad_refresh_token"}},
		{name: "outage with invalid_grant", err: retrieveError("invalid_grant", http.StatusServiceUnavailable)},
		{name: "missing HTTP response", err: &oauth2.RetrieveError{ErrorCode: "invalid_grant"}},
		{name: "deadline", err: context.DeadlineExceeded},
		{name: "nil", err: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyRefreshError(tt.err, tt.codes...)
			require.Equal(t, tt.rejected, errors.Is(got, ErrRefreshTokenRejected))
			if tt.err != nil {
				require.ErrorIs(t, got, tt.err)
			} else {
				require.NoError(t, got)
			}
		})
	}
}
