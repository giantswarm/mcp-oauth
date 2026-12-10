package handler

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	oauth "github.com/giantswarm/mcp-oauth"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

const checksSource = "192.0.2.10"

func setupSecretChecksHandler(t *testing.T) (*Handler, string, string) {
	t.Helper()
	store := memory.New()
	t.Cleanup(store.Stop)
	srv, err := server.New(mock.NewProvider(), store, store, store, &server.Config{Issuer: testIssuer}, nil,
		server.WithClientSecretCache(0, 0),
		server.WithClientSecretFailureLimit(1, 3),
	)
	require.NoError(t, err)
	client, secret, err := srv.RegisterClient(t.Context(), "basic-client", "confidential", "client_secret_basic", []string{"testapp://callback"}, []string{"mcp"}, "192.0.2.1", 10)
	require.NoError(t, err)
	return New(srv, nil), client.ClientID, secret
}

func authenticateBasic(t *testing.T, h *Handler, clientID, secret string) error {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/oauth/token", http.NoBody)
	request.SetBasicAuth(clientID, secret)
	require.NoError(t, request.ParseForm())
	_, err := h.authenticateClient(request, clientID, checksSource)
	return err
}

func statusOf(err error) int {
	var oauthError *oauth.Error
	if errors.As(err, &oauthError) {
		return oauthError.Status
	}
	return 0
}

func TestASourceOutOfFailureBudgetIsRefusedBeforeBcrypt(t *testing.T) {
	h, clientID, secret := setupSecretChecksHandler(t)
	for range 3 {
		require.Equal(t, http.StatusUnauthorized, statusOf(authenticateBasic(t, h, clientID, "wrong")))
	}

	err := authenticateBasic(t, h, clientID, secret)

	require.Equal(t, http.StatusTooManyRequests, statusOf(err), "an uncached secret from a limited source is not checked")
}

func TestACachedSecretStillAuthenticatesFromALimitedSource(t *testing.T) {
	h, clientID, secret := setupSecretChecksHandler(t)
	require.NoError(t, authenticateBasic(t, h, clientID, secret))
	for range 3 {
		require.Error(t, authenticateBasic(t, h, clientID, "wrong"))
	}
	require.Equal(t, http.StatusTooManyRequests, statusOf(authenticateBasic(t, h, clientID, "wrong")))

	require.NoError(t, authenticateBasic(t, h, clientID, secret))
}

func TestFailuresAgainstOneClientDoNotRefuseAnother(t *testing.T) {
	h, clientID, _ := setupSecretChecksHandler(t)
	other, otherSecret, err := h.server.RegisterClient(t.Context(), "other-client", "confidential", "client_secret_basic", []string{"testapp://callback"}, []string{"mcp"}, "192.0.2.1", 10)
	require.NoError(t, err)
	for range 4 {
		require.Error(t, authenticateBasic(t, h, clientID, "wrong"))
	}

	require.NoError(t, authenticateBasic(t, h, other.ClientID, otherSecret))
}
