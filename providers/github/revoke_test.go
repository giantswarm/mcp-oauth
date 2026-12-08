package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProviderRevokeToken(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusUnauthorized, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				if request.Method != http.MethodDelete || request.URL.Path != "/applications/"+testClientID+"/token" || request.URL.RawQuery != "" {
					t.Errorf("unexpected revocation destination: %s %s", request.Method, request.URL)
				}
				clientID, clientSecret, ok := request.BasicAuth()
				if !ok || clientID != testClientID || clientSecret != testClientSecret {
					t.Error("revocation must authenticate the application")
				}
				if request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Accept") != "application/vnd.github+json" || request.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
					t.Error("missing GitHub API headers")
				}
				var body map[string]string
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if len(body) != 1 || body["access_token"] != testAccessToken {
					t.Error("revocation must contain only the target access token")
				}
				writer.WriteHeader(status)
				if status != http.StatusNoContent {
					_, _ = fmt.Fprint(writer, testAccessToken+testClientSecret)
				}
			}))
			t.Cleanup(backend.Close)
			provider, err := NewProvider(&Config{
				ClientID: testClientID, ClientSecret: testClientSecret,
				HTTPClient: &http.Client{Transport: &mockUserTransport{server: backend}},
			})
			require.NoError(t, err)
			err = provider.RevokeToken(t.Context(), testAccessToken)
			require.Equal(t, int32(1), calls.Load())
			if status == http.StatusNoContent {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, fmt.Sprintf("HTTP %d", status))
				require.NotContains(t, err.Error(), testAccessToken)
				require.NotContains(t, err.Error(), testClientSecret)
			}
		})
	}
}

func TestProviderRevokeTokenRefusesRedirect(t *testing.T) {
	var forwarded atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		forwarded.Add(1)
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Location", target.URL)
				writer.WriteHeader(status)
			}))
			t.Cleanup(backend.Close)
			provider, err := NewProvider(&Config{
				ClientID: testClientID, ClientSecret: testClientSecret,
				HTTPClient: &http.Client{Transport: &mockUserTransport{server: backend}},
			})
			require.NoError(t, err)
			require.ErrorContains(t, provider.RevokeToken(t.Context(), testAccessToken), fmt.Sprintf("HTTP %d", status))
			require.Zero(t, forwarded.Load())
			require.Nil(t, provider.httpClient.CheckRedirect)
		})
	}
}

func TestProviderRevokeTokenCancellationAndTimeout(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		<-request.Context().Done()
	}))
	t.Cleanup(backend.Close)
	provider, err := NewProvider(&Config{
		ClientID: testClientID, ClientSecret: testClientSecret,
		HTTPClient: &http.Client{Transport: &mockUserTransport{server: backend}}, RequestTimeout: 20 * time.Millisecond,
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, provider.RevokeToken(ctx, testAccessToken), context.Canceled)
	require.ErrorIs(t, provider.RevokeToken(t.Context(), testAccessToken), context.DeadlineExceeded)
	require.ErrorContains(t, provider.RevokeToken(t.Context(), ""), "access token is required")
}

func TestProviderRevokeGrant(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusUnprocessableEntity, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				if request.Method != http.MethodDelete || request.URL.Path != "/applications/"+testClientID+"/grant" {
					t.Errorf("unexpected grant revocation destination: %s %s", request.Method, request.URL)
				}
				clientID, clientSecret, ok := request.BasicAuth()
				if !ok || clientID != testClientID || clientSecret != testClientSecret {
					t.Error("grant revocation must authenticate the application")
				}
				var body map[string]string
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if len(body) != 1 || body["access_token"] != testAccessToken {
					t.Error("grant revocation must contain only the access token naming the user")
				}
				writer.WriteHeader(status)
			}))
			t.Cleanup(backend.Close)
			provider, err := NewProvider(&Config{
				ClientID: testClientID, ClientSecret: testClientSecret,
				HTTPClient: &http.Client{Transport: &mockUserTransport{server: backend}},
			})
			require.NoError(t, err)
			err = provider.RevokeGrant(t.Context(), testAccessToken)
			require.Equal(t, int32(1), calls.Load())
			if status == http.StatusNoContent {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, fmt.Sprintf("HTTP %d", status))
				require.NotContains(t, err.Error(), testAccessToken)
			}
			require.ErrorContains(t, provider.RevokeGrant(t.Context(), ""), "access token is required")
		})
	}
}
