package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/constants"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/server"
)

// providerRefreshFailures are the provider answers a refresh grant meets when
// the identity provider is briefly unavailable, as Dex's evicted pods answer.
var providerRefreshFailures = []struct {
	name string
	err  error
}{
	{"provider 503", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}}},
	{"provider 429", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusTooManyRequests}}},
	{"provider timeout", context.DeadlineExceeded},
	{"provider 400 temporarily_unavailable", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadRequest}, ErrorCode: "temporarily_unavailable"}},
}

// loginWithStaleProviderToken logs in with a provider token inside the refresh
// threshold, so the next refresh grant calls the provider.
func (e *outageEnv) loginWithStaleProviderToken(t *testing.T) string {
	t.Helper()
	e.provider.ExchangeCodeFunc = func(context.Context, string, string) (*oauth2.Token, error) {
		return &oauth2.Token{
			AccessToken: "provider-at", TokenType: "Bearer", RefreshToken: "provider-rt",
			Expiry: time.Now().Add(time.Minute),
		}, nil
	}
	return e.login(t).RefreshToken
}

// TestServeToken_RefreshGrant_ProviderUnavailable: a refresh grant whose
// provider-token refresh meets a provider 5xx, 429 or timeout answers 503
// with Retry-After, and the same refresh token
// refreshes once the provider answers again.
func TestServeToken_RefreshGrant_ProviderUnavailable(t *testing.T) {
	for _, failure := range providerRefreshFailures {
		t.Run(failure.name, func(t *testing.T) {
			e := newOutageEnv(t)
			rt := e.loginWithStaleProviderToken(t)

			var down atomic.Bool
			down.Store(true)
			e.provider.RefreshTokenFunc = func(context.Context, string) (*oauth2.Token, error) {
				if down.Load() {
					return nil, failure.err
				}
				return &oauth2.Token{
					AccessToken: "provider-at-2", TokenType: "Bearer", RefreshToken: "provider-rt-2",
					Expiry: time.Now().Add(time.Hour),
				}, nil
			}

			w := e.postToken(e.refreshForm(rt))
			requireUnavailableResponse(t, w)
			require.Contains(t, e.logs.String(), "provider_unavailable", "the transient failure is audited as such")
			require.NotContains(t, e.logs.String(), "provider_refresh_failed")

			down.Store(false)
			w = e.postToken(e.refreshForm(rt))
			require.Equal(t, http.StatusOK, w.Code, "the same refresh token must work once the provider answers: %s", w.Body.String())
		})
	}
}

// TestServeToken_RefreshGrant_ProviderRejects: a provider that rejects the
// refresh (its own invalid_grant) still ends the grant with 400 invalid_grant.
func TestServeToken_RefreshGrant_ProviderRejects(t *testing.T) {
	e := newOutageEnv(t)
	rt := e.loginWithStaleProviderToken(t)
	e.provider.RefreshTokenFunc = func(context.Context, string) (*oauth2.Token, error) {
		return nil, &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadRequest}, ErrorCode: "invalid_grant"}
	}

	w := e.postToken(e.refreshForm(rt))
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	var body map[string]string
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, constants.ErrorCodeInvalidGrant, body["error"])
	require.Empty(t, w.Header().Get("Retry-After"))
	require.Contains(t, e.logs.String(), "provider_refresh_failed")
}

// TestServeToken_RefreshGrant_ProviderRejects_CallsProviderOnce: once the
// provider answered invalid_grant for the user's provider refresh token, a
// client that keeps presenting its refresh token is answered 400
// invalid_grant at once, without another provider call, until a new sign-in
// stores a provider token that works.
func TestServeToken_RefreshGrant_ProviderRejects_CallsProviderOnce(t *testing.T) {
	e := newOutageEnv(t)
	rt := e.loginWithStaleProviderToken(t)
	var calls atomic.Int32
	e.provider.RefreshTokenFunc = func(context.Context, string) (*oauth2.Token, error) {
		calls.Add(1)
		return nil, &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusBadRequest}, ErrorCode: "invalid_grant"}
	}

	for attempt := range 5 {
		w := e.postToken(e.refreshForm(rt))
		require.Equal(t, http.StatusBadRequest, w.Code, "attempt %d: %s", attempt, w.Body.String())
		var body map[string]string
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		require.Equal(t, constants.ErrorCodeInvalidGrant, body["error"], "attempt %d", attempt)
		require.Empty(t, w.Header().Get("Retry-After"), "attempt %d", attempt)
	}
	require.EqualValues(t, 1, calls.Load(), "only the first refresh grant reaches the provider")

	// A new sign-in replaces the user's provider token; the client's refresh
	// token works again with it.
	e.provider.ExchangeCodeFunc = func(context.Context, string, string) (*oauth2.Token, error) {
		return &oauth2.Token{
			AccessToken: "provider-at-relogin", TokenType: "Bearer", RefreshToken: "provider-rt-relogin",
			Expiry: time.Now().Add(time.Hour),
		}, nil
	}
	e.login(t)
	w := e.postToken(e.refreshForm(rt))
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	require.EqualValues(t, 1, calls.Load())
}

// TestServeTokenIntrospection_ProviderUnavailable: introspecting an opaque
// token whose userinfo check the provider did not serve is 503
// not {"active": false}; the same token introspects
// active once the provider answers again.
func TestServeTokenIntrospection_ProviderUnavailable(t *testing.T) {
	e := newOutageEnvWithFormat(t, server.AccessTokenFormatOpaque)
	at := e.login(t).AccessToken

	var down atomic.Bool
	down.Store(true)
	e.provider.ValidateTokenFunc = func(context.Context, string) (*providers.UserInfo, error) {
		if down.Load() {
			return nil, &providers.UserInfoStatusError{StatusCode: http.StatusServiceUnavailable}
		}
		return &providers.UserInfo{ID: "user-1", Email: "user@example.com"}, nil
	}

	w := e.postIntrospect(at)
	requireUnavailableResponse(t, w)
	require.NotContains(t, w.Body.String(), `"active"`, "an outage is not an inactive token")

	down.Store(false)
	w = e.postIntrospect(at)
	require.Equal(t, http.StatusOK, w.Code, "body: %s", w.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, true, body["active"], "the token must introspect active once the provider answers")
}
