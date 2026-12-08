package github

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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

// Bodies recorded from GitHub on 2026-12-08 with a GitHub App that uses
// expiring user access tokens, tokens redacted:
// https://github.com/giantswarm/mcp-oauth/pull/843#issuecomment-7530953769
const (
	recordedRefreshSuccess      = `{"token_type":"bearer","expires_in":28800,"refresh_token_expires_in":15724800,"scope":"","access_token":"new-access-token","refresh_token":"new-refresh-token"}`
	recordedBadRefreshTokenJSON = `{"error":"bad_refresh_token","error_description":"The refresh token passed is incorrect or expired.","error_uri":"https://docs.github.com/apps/managing-oauth-apps/troubleshooting-oauth-app-access-token-request-errors/#bad-verification-code"}`
	recordedBadRefreshTokenForm = `error=bad_refresh_token&error_description=The+refresh+token+passed+is+incorrect+or+expired.&error_uri=https%3A%2F%2Fdocs.github.com%2Fapps%2Fmanaging-oauth-apps%2Ftroubleshooting-oauth-app-access-token-request-errors%2F%23bad-verification-code`
	contentTypeJSON             = "application/json"
	contentTypeFormURLEncoded   = "application/x-www-form-urlencoded"
)

func TestProviderRefreshTokenRotatesPair(t *testing.T) {
	provider := newRefreshTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, testTokenEndpoint, r.URL.Path)
		assert.NoError(t, r.ParseForm())
		assert.Equal(t, "refresh_token", r.PostForm.Get("grant_type"))
		assert.Equal(t, "old-refresh-token", r.PostForm.Get("refresh_token"))
		_, _, basic := r.BasicAuth()
		assert.False(t, basic, "GitHub documents the client credentials as request parameters")
		assert.Equal(t, testClientID, r.PostForm.Get("client_id"))
		assert.Equal(t, testClientSecret, r.PostForm.Get("client_secret"))
		w.Header().Set("Content-Type", contentTypeJSON)
		_, err := w.Write([]byte(recordedRefreshSuccess))
		assert.NoError(t, err)
	})

	token, err := provider.RefreshToken(t.Context(), "old-refresh-token")
	require.NoError(t, err)
	require.Equal(t, "new-access-token", token.AccessToken)
	require.Equal(t, "new-refresh-token", token.RefreshToken)
	require.WithinDuration(t, time.Now().Add(8*time.Hour), token.Expiry, time.Minute)
	require.EqualValues(t, 15724800, token.Extra("refresh_token_expires_in"))
}

func TestProviderRefreshTokenClassifiesRejection(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		status      int
		body        string
		rejected    bool
	}{
		{name: "recorded bad_refresh_token JSON", contentType: contentTypeJSON, status: http.StatusOK, body: recordedBadRefreshTokenJSON, rejected: true},
		{name: "recorded bad_refresh_token form", contentType: contentTypeFormURLEncoded, status: http.StatusOK, body: recordedBadRefreshTokenForm, rejected: true},
		{name: "RFC 6749 invalid_grant", contentType: contentTypeJSON, status: http.StatusBadRequest, body: `{"error":"invalid_grant"}`, rejected: true},
		{name: "incorrect_client_credentials", contentType: contentTypeJSON, status: http.StatusOK, body: `{"error":"incorrect_client_credentials"}`},
		{name: "unauthorized_client", contentType: contentTypeJSON, status: http.StatusBadRequest, body: `{"error":"unauthorized_client"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newRefreshTestProvider(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.status)
				_, err := w.Write([]byte(tt.body))
				assert.NoError(t, err)
			})
			_, err := provider.RefreshToken(t.Context(), "used-refresh-token")
			require.Error(t, err)
			require.Equal(t, tt.rejected, errors.Is(err, providers.ErrRefreshTokenRejected))
			require.NotContains(t, err.Error(), "used-refresh-token")
		})
	}
}

func TestProviderRefreshTokenServerErrorIsNotRejection(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			provider := newRefreshTestProvider(t, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(status)
			})
			_, err := provider.RefreshToken(t.Context(), "refresh-token")
			require.Error(t, err)
			require.NotErrorIs(t, err, providers.ErrRefreshTokenRejected)
			require.Equal(t, int32(1), calls.Load(), "a single-use refresh token is sent once")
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
