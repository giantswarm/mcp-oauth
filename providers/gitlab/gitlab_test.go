package gitlab_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/gitlab"
)

const (
	clientID     = "application-id"
	clientSecret = "application-secret"
	callbackURL  = "https://manager.example.com/connect/gitlab/callback"
	basePath     = "/gitlab"
)

// newProvider serves a GitLab below a base path on a private port and
// certificate authority.
func newProvider(t *testing.T, handler http.HandlerFunc) *gitlab.Provider {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	provider, err := gitlab.NewProvider(&gitlab.Config{
		URL: server.URL + basePath + "/", ClientID: clientID, ClientSecret: clientSecret, RedirectURL: callbackURL, HTTPClient: server.Client(),
	})
	require.NoError(t, err)
	return provider
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, body any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	assert.NoError(t, json.NewEncoder(w).Encode(body))
}

func TestNewProviderRefusesIncompleteConfiguration(t *testing.T) {
	valid := gitlab.Config{URL: "https://gitlab.example.com", ClientID: clientID, ClientSecret: clientSecret}
	_, err := gitlab.NewProvider(&valid)
	require.NoError(t, err)
	_, err = gitlab.NewProvider(nil)
	require.Error(t, err)

	for name, change := range map[string]func(*gitlab.Config){
		"no client ID":     func(c *gitlab.Config) { c.ClientID = "" },
		"no client secret": func(c *gitlab.Config) { c.ClientSecret = "" },
		"no URL":           func(c *gitlab.Config) { c.URL = "" },
		"http":             func(c *gitlab.Config) { c.URL = "http://gitlab.example.com" },
		"no host":          func(c *gitlab.Config) { c.URL = "https:///gitlab" },
		"user information": func(c *gitlab.Config) { c.URL = "https://user:pass@gitlab.example.com" },
		"query":            func(c *gitlab.Config) { c.URL = "https://gitlab.example.com?x=1" },
		"empty query":      func(c *gitlab.Config) { c.URL = "https://gitlab.example.com?" },
		"fragment":         func(c *gitlab.Config) { c.URL = "https://gitlab.example.com#x" },
		"scope":            func(c *gitlab.Config) { c.Scopes = []string{""} },
	} {
		t.Run(name, func(t *testing.T) {
			config := valid
			change(&config)
			_, err := gitlab.NewProvider(&config)
			require.Error(t, err)
			require.NotContains(t, err.Error(), clientSecret)
			require.NotContains(t, err.Error(), "pass")
		})
	}
}

func TestAuthorizationURL(t *testing.T) {
	provider, err := gitlab.NewProvider(&gitlab.Config{
		URL: "https://gitlab.example.com:8443/gitlab/", ClientID: clientID, ClientSecret: clientSecret, RedirectURL: callbackURL,
		Scopes: []string{gitlab.ScopeReadAPI},
	})
	require.NoError(t, err)

	parsed, err := url.Parse(provider.AuthorizationURL("state", "challenge", "S256", nil, nil))
	require.NoError(t, err)
	require.Equal(t, "gitlab.example.com:8443", parsed.Host)
	require.Equal(t, "/gitlab/oauth/authorize", parsed.Path)
	require.Equal(t, url.Values{
		"client_id": {clientID}, "redirect_uri": {callbackURL}, "response_type": {"code"}, "scope": {"read_api"},
		"state": {"state"}, "code_challenge": {"challenge"}, "code_challenge_method": {"S256"},
	}, parsed.Query())

	for name, options := range map[string]*providers.AuthorizationURLOptions{
		gitlab.ScopeReadUser: {IdentityOnly: true},
		"api":                {ResolvedScopes: []string{"api"}},
	} {
		parsed, err := url.Parse(provider.AuthorizationURL("state", "", "", nil, options))
		require.NoError(t, err)
		require.Equal(t, []string{name}, parsed.Query()["scope"])
	}

	provider.DefaultScopes()[0] = "changed"
	require.Equal(t, []string{gitlab.ScopeReadAPI}, provider.DefaultScopes())
	metadata := provider.AuthorizationServerMetadata()
	require.Equal(t, "https://gitlab.example.com:8443/gitlab", metadata.Issuer)
	require.Equal(t, "https://gitlab.example.com:8443/gitlab/oauth/token", metadata.TokenEndpoint)
}

func TestExchangeAndRefresh(t *testing.T) {
	provider := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, basePath+"/oauth/token", r.URL.Path)
		assert.NoError(t, r.ParseForm())
		assert.Equal(t, clientID, r.PostForm.Get("client_id"))
		assert.Equal(t, clientSecret, r.PostForm.Get("client_secret"))
		answer := map[string]any{"token_type": "Bearer", "expires_in": 7200, "scope": "read_api", "created_at": time.Now().Unix()}
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			assert.Equal(t, "code", r.PostForm.Get("code"))
			assert.Equal(t, "verifier", r.PostForm.Get("code_verifier"))
			assert.Equal(t, callbackURL, r.PostForm.Get("redirect_uri"))
			answer["access_token"], answer["refresh_token"] = "access-1", "refresh-1"
		case "refresh_token":
			assert.Equal(t, "refresh-1", r.PostForm.Get("refresh_token"))
			answer["access_token"], answer["refresh_token"] = "access-2", "refresh-2"
		}
		writeJSON(t, w, http.StatusOK, answer)
	})

	token, err := provider.ExchangeCode(t.Context(), "code", "verifier")
	require.NoError(t, err)
	require.Equal(t, "access-1", token.AccessToken)
	require.WithinDuration(t, time.Now().Add(2*time.Hour), token.Expiry, time.Minute)

	token, err = provider.RefreshToken(t.Context(), token.RefreshToken)
	require.NoError(t, err)
	require.Equal(t, "access-2", token.AccessToken)
	require.Equal(t, "refresh-2", token.RefreshToken)
}

func TestRefreshTokenClassifiesTheAnswer(t *testing.T) {
	for name, test := range map[string]struct {
		status   int
		code     string
		rejected bool
	}{
		"used or revoked":      {status: http.StatusBadRequest, code: "invalid_grant", rejected: true},
		"wrong client":         {status: http.StatusUnauthorized, code: "invalid_client"},
		"rate limit":           {status: http.StatusTooManyRequests, code: "slow_down"},
		"temporary failure":    {status: http.StatusBadGateway, code: "server_error"},
		"redirect is no token": {status: http.StatusFound},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			provider := newProvider(t, func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				writeJSON(t, w, test.status, map[string]string{"error": test.code})
			})
			_, err := provider.RefreshToken(t.Context(), "used-refresh-token")
			require.Error(t, err)
			if test.rejected {
				require.ErrorIs(t, err, providers.ErrRefreshTokenRejected)
			} else {
				require.NotErrorIs(t, err, providers.ErrRefreshTokenRejected)
			}
			require.NotContains(t, err.Error(), "used-refresh-token")
			require.EqualValues(t, 1, calls.Load(), "a single-use refresh token is sent once")
		})
	}
	provider := newProvider(t, func(http.ResponseWriter, *http.Request) { t.Error("an empty refresh token reached GitLab") })
	_, err := provider.RefreshToken(t.Context(), "")
	require.Error(t, err)
}

// A redirect, 307 above all, would repeat the credentials in the body or the
// Authorization header at the new location.
func TestCredentialsNeverFollowARedirect(t *testing.T) {
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("followed a redirect to %s", r.URL)
	}))
	t.Cleanup(elsewhere.Close)
	provider := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	})

	_, err := provider.ExchangeCode(t.Context(), "code", "verifier")
	require.Error(t, err)
	_, err = provider.RefreshToken(t.Context(), "refresh")
	require.Error(t, err)
	_, err = provider.ValidateToken(t.Context(), "access")
	require.Error(t, err)
	require.Error(t, provider.RevokeToken(t.Context(), "refresh"))
	require.Error(t, provider.HealthCheck(t.Context()))
}

func TestValidateToken(t *testing.T) {
	provider := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, basePath+"/api/v4/user", r.URL.Path)
		switch r.Header.Get("Authorization") {
		case "Bearer access":
			writeJSON(t, w, http.StatusOK, map[string]any{"id": 42, "username": "jane", "name": "Jane", "email": "jane@example.com", "avatar_url": "https://gitlab.example.com/a.png"})
		case "Bearer nobody":
			writeJSON(t, w, http.StatusOK, map[string]any{})
		default:
			writeJSON(t, w, http.StatusUnauthorized, map[string]string{"message": "401 Unauthorized"})
		}
	})
	user, err := provider.ValidateToken(t.Context(), "access")
	require.NoError(t, err)
	require.Equal(t, &providers.UserInfo{ID: "42", Name: "Jane", Email: "jane@example.com", Picture: "https://gitlab.example.com/a.png"}, user)

	_, err = provider.ValidateToken(t.Context(), "nobody")
	require.ErrorContains(t, err, "no ID")
	_, err = provider.ValidateToken(t.Context(), "expired")
	var status *providers.UserInfoStatusError
	require.ErrorAs(t, err, &status)
	require.Equal(t, http.StatusUnauthorized, status.StatusCode)
}

func TestRevokeToken(t *testing.T) {
	provider := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, basePath+"/oauth/revoke", r.URL.Path)
		id, secret, ok := r.BasicAuth()
		assert.True(t, ok)
		assert.Equal(t, clientID, id)
		assert.Equal(t, clientSecret, secret)
		assert.NoError(t, r.ParseForm())
		if r.PostForm.Get("token") != "refresh" {
			w.WriteHeader(http.StatusForbidden)
		}
	})
	require.NoError(t, provider.RevokeToken(t.Context(), "refresh"))
	require.Error(t, provider.RevokeToken(t.Context(), "another client's"))
	require.Error(t, provider.RevokeToken(t.Context(), ""))
}

func TestHealthCheck(t *testing.T) {
	status := http.StatusOK
	provider := newProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, basePath+"/.well-known/openid-configuration", r.URL.Path)
		assert.Empty(t, r.Header.Get("Authorization"))
		w.WriteHeader(status)
	})
	require.NoError(t, provider.HealthCheck(t.Context()))
	status = http.StatusBadGateway
	require.Error(t, provider.HealthCheck(t.Context()))
}
