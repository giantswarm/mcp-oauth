package github

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
)

func newRefreshTestProvider(t *testing.T, handler http.HandlerFunc) *Provider {
	t.Helper()
	backend := httptest.NewServer(handler)
	t.Cleanup(backend.Close)
	provider, err := NewProvider(&Config{ClientID: testClientID, ClientSecret: testClientSecret, RedirectURL: testCallbackURL})
	require.NoError(t, err)
	provider.Endpoint.TokenURL = backend.URL + testTokenEndpoint
	return provider
}

func TestProviderRefreshTokenRotatesPair(t *testing.T) {
	provider := newRefreshTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, testTokenEndpoint, r.URL.Path)
		assert.NoError(t, r.ParseForm())
		assert.Equal(t, "refresh_token", r.PostForm.Get("grant_type"))
		assert.Equal(t, "old-refresh-token", r.PostForm.Get("refresh_token"))
		clientID, clientSecret, ok := r.BasicAuth()
		if !ok {
			clientID, clientSecret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		}
		assert.Equal(t, testClientID, clientID)
		assert.Equal(t, testClientSecret, clientSecret)
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"access_token":             "new-access-token",
			"expires_in":               28800,
			"refresh_token":            "new-refresh-token",
			"refresh_token_expires_in": 15897600,
			"scope":                    "",
			"token_type":               "bearer",
		}))
	})

	token, err := provider.RefreshToken(t.Context(), "old-refresh-token")
	require.NoError(t, err)
	require.Equal(t, "new-access-token", token.AccessToken)
	require.Equal(t, "new-refresh-token", token.RefreshToken)
	require.WithinDuration(t, time.Now().Add(8*time.Hour), token.Expiry, time.Minute)
	require.EqualValues(t, 15897600, token.Extra("refresh_token_expires_in"))
}

func TestProviderRefreshTokenClassifiesRejection(t *testing.T) {
	for _, code := range []string{"bad_refresh_token", "invalid_grant", "incorrect_client_credentials", "unauthorized_client"} {
		for _, status := range []int{http.StatusOK, http.StatusBadRequest} {
			t.Run(code+http.StatusText(status), func(t *testing.T) {
				provider := newRefreshTestProvider(t, func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{"error": code}))
				})
				_, err := provider.RefreshToken(t.Context(), "used-refresh-token")
				require.Error(t, err)
				rejected := code == "bad_refresh_token" || code == "invalid_grant"
				require.Equal(t, rejected, errors.Is(err, providers.ErrRefreshTokenRejected))
				require.NotContains(t, err.Error(), "used-refresh-token")
			})
		}
	}
}

func TestProviderRefreshTokenServerErrorIsNotRejection(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			provider := newRefreshTestProvider(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			})
			_, err := provider.RefreshToken(t.Context(), "refresh-token")
			require.Error(t, err)
			require.NotErrorIs(t, err, providers.ErrRefreshTokenRejected)
		})
	}
}

func TestProviderRefreshTokenWithoutRefreshToken(t *testing.T) {
	provider := newRefreshTestProvider(t, func(http.ResponseWriter, *http.Request) {
		t.Error("an empty refresh token must not reach GitHub")
	})
	_, err := provider.RefreshToken(t.Context(), "")
	require.ErrorIs(t, err, ErrRefreshNotSupported)
}
