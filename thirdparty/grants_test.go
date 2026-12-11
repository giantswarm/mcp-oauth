package thirdparty_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/github"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage/memory"
	"github.com/giantswarm/mcp-oauth/storage/valkey"
	"github.com/giantswarm/mcp-oauth/thirdparty"
)

func TestGrantsLifecycle(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		store := memory.New()
		t.Cleanup(store.Stop)
		grants := store.ThirdPartyGrantStore()
		testGrantsLifecycle(t, grants, grants)
	})
	t.Run("valkey", func(t *testing.T) {
		addr := os.Getenv("VALKEY_TEST_ADDR")
		if addr == "" {
			t.Skip("VALKEY_TEST_ADDR is required")
		}
		config := valkey.Config{Address: addr, KeyPrefix: "grant-lifecycle:" + oauth2.GenerateVerifier() + ":", StartupTimeout: time.Second}
		first, err := valkey.New(config)
		require.NoError(t, err)
		t.Cleanup(first.Close)
		second, err := valkey.New(config)
		require.NoError(t, err)
		t.Cleanup(second.Close)
		testGrantsLifecycle(t, first.ThirdPartyGrantStore(), second.ThirdPartyGrantStore())
	})
}

func testGrantsLifecycle(t *testing.T, first, second thirdparty.GrantStore) {
	t.Helper()
	ctx := t.Context()
	testProvider := &githubGrantServer{refreshStarted: make(chan struct{}), continueRefresh: make(chan struct{})}
	continueRefresh := sync.OnceFunc(func() { close(testProvider.continueRefresh) })
	provider := newGitHubGrantProvider(t, testProvider)
	t.Cleanup(continueRefresh)
	key := thirdparty.GrantKey{
		Owner:  providers.SubjectIdentifier{Issuer: "https://dex.example", Subject: "owner"},
		Client: "github",
	}
	root, err := security.GenerateKey()
	require.NoError(t, err)
	derived, err := security.ThirdPartyGrantKey(root)
	require.NoError(t, err)
	ring, err := security.NewKeyRing(derived)
	require.NoError(t, err)

	firstStore := &faultyGrantStore{GrantStore: first}
	grants := newGrants(t, firstStore, ring, provider)
	replica := newGrants(t, second, ring, provider)
	t.Cleanup(func() { _ = first.Delete(context.WithoutCancel(ctx), key) })
	_, err = grants.Token(ctx, key)
	var required *thirdparty.AuthorizationRequiredError
	require.ErrorAs(t, err, &required)
	require.Equal(t, "https://server.example/connect", required.AuthorizationURL)

	firstStore.loseWriteResponse.Store(true)
	require.NoError(t, grants.ExchangeCode(ctx, key, "grant-code", oauth2.GenerateVerifier()))
	require.EqualValues(t, 1, testProvider.exchanges.Load())
	token, err := replica.TokenSource(ctx, key).Token()
	require.NoError(t, err)
	require.Equal(t, "initial-access", token.AccessToken)
	require.Empty(t, token.RefreshToken)
	sealed, err := first.Get(ctx, key)
	require.NoError(t, err)
	require.NotContains(t, string(sealed), "initial-refresh")

	other := key
	other.Owner.Subject = "someone-else"
	require.NoError(t, first.Save(ctx, other, sealed, 0))
	t.Cleanup(func() { _ = first.Delete(context.WithoutCancel(ctx), other) })
	_, err = replica.Token(ctx, other)
	require.Error(t, err)
	require.NotErrorAs(t, err, &required)
	require.NoError(t, first.Delete(ctx, other))

	unavailableKey := derived
	unavailableKey.ID ^= 1
	otherRing, err := security.NewKeyRing(unavailableKey)
	require.NoError(t, err)
	_, err = newGrants(t, second, otherRing, provider).Token(ctx, key)
	require.Error(t, err)
	require.NotErrorAs(t, err, &required)

	testProvider.rejectWithOutage.Store(true)
	require.Eventually(t, func() bool { return !token.Valid() }, 5*time.Second, 25*time.Millisecond)
	_, err = grants.Token(ctx, key)
	require.Error(t, err)
	require.NotErrorAs(t, err, &required)
	retained, err := second.Get(ctx, key)
	require.NoError(t, err)
	require.Equal(t, sealed, retained)

	testProvider.rejectWithOutage.Store(false)
	firstStore.loseWriteResponse.Store(true)
	type result struct {
		token *oauth2.Token
		err   error
	}
	results := make(chan result, 2)
	start := func(manager *thirdparty.Grants, ctx context.Context) {
		go func() { token, err := manager.Token(ctx, key); results <- result{token, err} }()
	}
	leaderCtx, cancelLeader := context.WithCancel(ctx)
	defer cancelLeader()
	start(grants, leaderCtx)
	select {
	case <-testProvider.refreshStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("provider did not receive refresh")
	}
	start(replica, ctx)
	cancelLeader()
	require.ErrorIs(t, (<-results).err, context.Canceled)
	continueRefresh()
	res := <-results
	require.NoError(t, res.err)
	require.Equal(t, "rotated-access", res.token.AccessToken)
	require.Empty(t, res.token.RefreshToken)
	require.EqualValues(t, 1, testProvider.refreshes.Load())

	testProvider.failRevocation.Store(true)
	require.ErrorIs(t, grants.Revoke(ctx, key), thirdparty.ErrGrantRevocationUnconfirmed)
	_, err = second.Get(ctx, key)
	require.NoError(t, err)
	testProvider.failRevocation.Store(false)
	require.NoError(t, replica.Revoke(ctx, key))
	_, err = second.Get(ctx, key)
	require.ErrorIs(t, err, thirdparty.ErrGrantNotFound)

	require.NoError(t, grants.ExchangeCode(ctx, key, "grant-code", oauth2.GenerateVerifier()))
	firstStore.failDelete.Store(true)
	require.ErrorIs(t, grants.Revoke(ctx, key), thirdparty.ErrGrantCleanupFailed)
	_, err = second.Get(ctx, key)
	require.NoError(t, err)
	firstStore.failDelete.Store(false)
	require.ErrorIs(t, replica.Revoke(ctx, key), thirdparty.ErrGrantRevocationUnconfirmed)
	require.NoError(t, first.Delete(ctx, key))
	_, err = grants.Token(ctx, key)
	require.ErrorAs(t, err, &required)
}

func newGrants(t *testing.T, store thirdparty.GrantStore, ring security.KeyRing, provider providers.Provider) *thirdparty.Grants {
	t.Helper()
	grants, err := thirdparty.NewGrants(thirdparty.GrantsConfig{
		Store: store, KeyRing: ring, Clients: []thirdparty.Client{{Name: "github", Provider: provider}},
		AuthorizationURL: func(thirdparty.GrantKey) (string, error) { return "https://server.example/connect", nil },
	})
	require.NoError(t, err)
	return grants
}

type faultyGrantStore struct {
	thirdparty.GrantStore
	loseWriteResponse atomic.Bool
	failDelete        atomic.Bool
}

func (s *faultyGrantStore) CompareAndSwap(ctx context.Context, key thirdparty.GrantKey, old, next []byte, ttl time.Duration) ([]byte, bool, error) {
	current, swapped, err := s.GrantStore.CompareAndSwap(ctx, key, old, next, ttl)
	if err == nil && swapped && s.loseWriteResponse.Swap(false) {
		return nil, false, errors.New("lost write response")
	}
	return current, swapped, err
}

func (s *faultyGrantStore) CompareAndDelete(ctx context.Context, key thirdparty.GrantKey, expected []byte) (bool, error) {
	if s.failDelete.Load() {
		return false, errors.New("storage unavailable")
	}
	return s.GrantStore.CompareAndDelete(ctx, key, expected)
}

type githubGrantServer struct {
	exchanges        atomic.Int32
	refreshes        atomic.Int32
	rejectWithOutage atomic.Bool
	failRevocation   atomic.Bool
	revoked          atomic.Bool
	refreshStarted   chan struct{}
	continueRefresh  chan struct{}
}

func (s *githubGrantServer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	switch {
	case request.Method == http.MethodPost && request.URL.Path == "/login/oauth/access_token":
		if err := request.ParseForm(); err != nil {
			http.Error(writer, "invalid form", http.StatusBadRequest)
			return
		}
		switch request.Form.Get("grant_type") {
		case "authorization_code":
			s.exchanges.Add(1)
			if request.Form.Get("code") != "grant-code" || request.Form.Get("code_verifier") == "" {
				http.Error(writer, "missing code or verifier", http.StatusBadRequest)
				return
			}
			s.revoked.Store(false)
			_, _ = fmt.Fprint(writer, `{"access_token":"initial-access","refresh_token":"initial-refresh","token_type":"bearer","expires_in":12}`)
		case "refresh_token":
			if s.rejectWithOutage.Load() {
				writer.WriteHeader(http.StatusServiceUnavailable)
				_, _ = fmt.Fprint(writer, `{"error":"bad_refresh_token"}`)
				return
			}
			if s.refreshes.Add(1) != 1 || request.Form.Get("refresh_token") != "initial-refresh" {
				writer.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprint(writer, `{"error":"invalid_grant"}`)
				return
			}
			close(s.refreshStarted)
			select {
			case <-s.continueRefresh:
			case <-request.Context().Done():
				return
			}
			_, _ = fmt.Fprint(writer, `{"access_token":"rotated-access","refresh_token":"rotated-refresh","token_type":"bearer","expires_in":3600}`)
		default:
			http.Error(writer, "unknown grant type", http.StatusBadRequest)
		}
	case request.Method == http.MethodGet && request.URL.Path == "/user":
		if request.Header.Get("Authorization") != "Bearer initial-access" {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprint(writer, `{"id":42,"login":"account","email":"owner@example.com"}`)
	case request.Method == http.MethodDelete && strings.HasSuffix(request.URL.Path, "/grant"):
		client, secret, ok := request.BasicAuth()
		var body struct {
			AccessToken string `json:"access_token"`
		}
		if !ok || client != "test-client" || secret != "test-secret" ||
			json.NewDecoder(request.Body).Decode(&body) != nil ||
			(body.AccessToken != "initial-access" && body.AccessToken != "rotated-access") {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if s.failRevocation.Load() || !s.revoked.CompareAndSwap(false, true) {
			writer.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(writer, request)
	}
}

type githubTestTransport struct {
	baseURL   *url.URL
	transport http.RoundTripper
}

func (t githubTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	rewritten := request.Clone(request.Context())
	rewritten.URL.Scheme = t.baseURL.Scheme
	rewritten.URL.Host = t.baseURL.Host
	rewritten.Host = t.baseURL.Host
	return t.transport.RoundTrip(rewritten)
}

func newGitHubGrantProvider(t *testing.T, handler http.Handler) *github.Provider {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	baseURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	provider, err := github.NewProvider(&github.Config{
		ClientID: "test-client", ClientSecret: "test-secret", RedirectURL: "https://server.example/callback",
		HTTPClient: &http.Client{Transport: githubTestTransport{baseURL, server.Client().Transport}},
	})
	require.NoError(t, err)
	return provider
}
