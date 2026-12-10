package handler

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"

	oauth "github.com/giantswarm/mcp-oauth"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

const checksSource = "192.0.2.10"

func setupSecretChecksHandler(t *testing.T) (*Handler, string, string) {
	t.Helper()
	return setupSecretChecksHandlerWith(t, server.WithClientSecretCache(0, 0), server.WithClientSecretFailureLimit(0.001, 3))
}

func setupSecretChecksHandlerWith(t *testing.T, opts ...server.Option) (*Handler, string, string) {
	t.Helper()
	store := memory.New()
	t.Cleanup(store.Stop)
	srv, err := server.New(mock.NewProvider(), store, store, store, &server.Config{Issuer: testIssuer}, nil, opts...)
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

func TestAnEncodedBasicSecretAuthenticatesWithABurstOfOne(t *testing.T) {
	h, _, _ := setupSecretChecksHandlerWith(t, server.WithClientSecretFailureLimit(0.001, 1))
	const clientID, secret = "encoded-client", "x+y/z=0123456789abcdefghijklmnopqrstuv" // gitleaks:allow
	_, err := h.server.EnsureConfidentialClient(t.Context(), clientID, secret, []string{"mcp"})
	require.NoError(t, err)

	for range 3 {
		require.NoError(t, authenticateBasic(t, h, clientID, url.QueryEscape(secret)))
	}
}

func TestAColdBurstOfValidRequestsSharesItsChecks(t *testing.T) {
	h, clientID, secret := setupSecretChecksHandlerWith(t,
		server.WithClientSecretCache(0, 0),
		server.WithClientSecretFailureLimit(0.001, 2),
	)
	var wg sync.WaitGroup
	errs := make([]error, 22)
	for i := range errs {
		wg.Go(func() { errs[i] = authenticateBasic(t, h, clientID, secret) })
	}
	wg.Wait()

	for i, err := range errs {
		require.NoError(t, err, "request %d", i)
	}
}

func TestARefusedCheckAnswers429WithRetryAfter(t *testing.T) {
	h, clientID, _ := setupSecretChecksHandler(t)
	for range 3 {
		require.Error(t, authenticateBasic(t, h, clientID, "wrong"))
	}
	err := authenticateBasic(t, h, clientID, "wrong")
	request := httptest.NewRequest(http.MethodPost, "/oauth/token", http.NoBody)
	recorder := httptest.NewRecorder()

	h.writeClientAuthenticationError(recorder, request, "", trace.SpanFromContext(request.Context()), time.Now(), err)

	require.Equal(t, http.StatusTooManyRequests, recorder.Code)
	require.Equal(t, "1", recorder.Header().Get("Retry-After"))
	require.Contains(t, recorder.Body.String(), "rate_limit_exceeded")
}

func TestAnAuthMethodChangedAfterCachingIsEnforced(t *testing.T) {
	h, clientID, secret := setupSecretChecksHandler(t)
	require.NoError(t, authenticateBasic(t, h, clientID, secret))
	client, err := h.server.GetClient(t.Context(), clientID)
	require.NoError(t, err)
	changed := *client
	changed.TokenEndpointAuthMethod = "client_secret_post"
	require.NoError(t, h.server.UpdateClientRegistration(t.Context(), &changed, client))

	require.Equal(t, http.StatusUnauthorized, statusOf(authenticateBasic(t, h, clientID, secret)), "a cached secret sent with the old method")
}

func TestBothBasicSpellingsHitTheCacheWhileLimited(t *testing.T) {
	h, _, _ := setupSecretChecksHandlerWith(t, server.WithClientSecretCache(0, 0), server.WithClientSecretFailureLimit(0.001, 2))
	const clientID, secret = "spelling-client", "x+y/z=0123456789abcdefghijklmnopqrstuv" // gitleaks:allow
	_, err := h.server.EnsureConfidentialClient(t.Context(), clientID, secret, []string{"mcp"})
	require.NoError(t, err)
	encoded, raw := url.QueryEscape(secret), secret
	require.NoError(t, authenticateBasic(t, h, clientID, encoded))
	require.NoError(t, authenticateBasic(t, h, clientID, raw))
	require.Error(t, authenticateBasic(t, h, clientID, "wrong"))
	require.Error(t, authenticateBasic(t, h, clientID, "wrong"))
	require.Equal(t, http.StatusTooManyRequests, statusOf(authenticateBasic(t, h, clientID, "wrong")))

	require.NoError(t, authenticateBasic(t, h, clientID, encoded), "the encoded spelling from the cache")
	require.NoError(t, authenticateBasic(t, h, clientID, raw), "the spelling as sent from the cache")
}

func TestTheRevocationEndpointAnswers429AndAuditsIt(t *testing.T) {
	h, clientID, _ := setupSecretChecksHandler(t)
	var audit bytes.Buffer
	h.server.Auditor = security.NewAuditor(slog.New(slog.NewJSONHandler(&audit, nil)), true)
	revoke := func() *httptest.ResponseRecorder {
		form := url.Values{"token": {"unknown"}}
		request := httptest.NewRequest(http.MethodPost, server.EndpointPathRevoke, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth(clientID, "wrong")
		response := httptest.NewRecorder()
		h.ServeTokenRevocation(response, request)
		return response
	}
	for range 3 {
		require.Equal(t, http.StatusUnauthorized, revoke().Code)
	}
	audit.Reset()

	response := revoke()

	require.Equal(t, http.StatusTooManyRequests, response.Code)
	require.Equal(t, "1", response.Header().Get("Retry-After"))
	reasons := []any{}
	for _, event := range auditEvents(t, &audit) {
		reasons = append(reasons, event["details"].(map[string]any)["reason"])
	}
	require.Contains(t, reasons, "client_secret_checks_limited")
}
