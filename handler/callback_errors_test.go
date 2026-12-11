package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

type callbackFailureStore struct {
	*memory.Store
	operation string
	failure   error
}

func (s *callbackFailureStore) GetAuthorizationStateByProviderState(ctx context.Context, state string) (*storage.AuthorizationState, error) {
	if s.operation == "get_state" {
		return nil, s.failure
	}
	return s.Store.GetAuthorizationStateByProviderState(ctx, state)
}

func (s *callbackFailureStore) ConsumeAuthorizationState(ctx context.Context, state string) (*storage.AuthorizationState, error) {
	if s.operation == "consume_state" {
		return nil, s.failure
	}
	return s.Store.ConsumeAuthorizationState(ctx, state)
}

func (s *callbackFailureStore) GetClient(ctx context.Context, clientID string) (*storage.Client, error) {
	if s.operation == "get_client" {
		return nil, s.failure
	}
	return s.Store.GetClient(ctx, clientID)
}

func (s *callbackFailureStore) SaveUserInfo(ctx context.Context, userID string, user *storage.UserInfo) error {
	if s.operation == "save_user" {
		return s.failure
	}
	return s.Store.SaveUserInfo(ctx, userID, user)
}

func (s *callbackFailureStore) SaveUserProviderToken(ctx context.Context, userID string, token *oauth2.Token) error {
	if s.operation == "save_provider_token" {
		return s.failure
	}
	return s.Store.SaveUserProviderToken(ctx, userID, token)
}

func (s *callbackFailureStore) CompareAndSwapUserProviderToken(ctx context.Context, userID, version string, token *oauth2.Token) (*oauth2.Token, string, bool, error) {
	if s.operation == "save_provider_token" {
		return nil, "", false, s.failure
	}
	return s.Store.CompareAndSwapUserProviderToken(ctx, userID, version, token)
}

func (s *callbackFailureStore) SaveAuthorizationCode(ctx context.Context, code *storage.AuthorizationCode) error {
	if s.operation == "save_code" {
		return s.failure
	}
	return s.Store.SaveAuthorizationCode(ctx, code)
}

func (s *callbackFailureStore) GetUserProviderToken(ctx context.Context, userID string) (*oauth2.Token, error) {
	if s.operation == "read_provider_token" {
		return nil, s.failure
	}
	return s.Store.GetUserProviderToken(ctx, userID)
}

func (s *callbackFailureStore) LoadUserProviderToken(ctx context.Context, userID string) (*oauth2.Token, string, error) {
	if s.operation == "read_provider_token" {
		return nil, "", s.failure
	}
	return s.Store.LoadUserProviderToken(ctx, userID)
}

func (s *callbackFailureStore) AcquireProviderRefreshLock(ctx context.Context, userID string, ttl time.Duration) (string, bool, error) {
	if s.operation == "acquire_lock" {
		return "", false, s.failure
	}
	return s.Store.AcquireProviderRefreshLock(ctx, userID, ttl)
}

func (s *callbackFailureStore) ReleaseProviderRefreshLock(ctx context.Context, userID, lockValue string) error {
	if s.operation == "release_lock" {
		return s.failure
	}
	return s.Store.ReleaseProviderRefreshLock(ctx, userID, lockValue)
}

func (s *callbackFailureStore) SavePendingConsent(ctx context.Context, browserID, consentID string, data []byte, expiresAt time.Time) error {
	if s.operation == "save_pending_consent" {
		return s.failure
	}
	return s.Store.SavePendingConsent(ctx, browserID, consentID, data, expiresAt)
}

func TestCallbackFailureContract(t *testing.T) {
	const sensitive = "callback-private-error-access_token-secret@example.invalid"
	retrieve := func(status int, code string) error {
		return &oauth2.RetrieveError{Response: &http.Response{StatusCode: status}, ErrorCode: code, ErrorDescription: sensitive, Body: []byte(sensitive)}
	}
	for _, test := range []struct {
		name          string
		operation     string
		clientChange  string
		exchangeError error
		userInfoError error
		storeError    error
		status        int
		reason        string
	}{
		{name: "expired provider code", exchangeError: retrieve(400, "invalid_grant"), status: 400, reason: "authorization_code_rejected"},
		{name: "provider adapter code rejection", exchangeError: errors.Join(providers.ErrAuthorizationCodeRejected, errors.New(sensitive)), status: 400, reason: "authorization_code_rejected"},
		{name: "invalid provider credentials", exchangeError: retrieve(401, "invalid_client"), status: 500, reason: "provider_error"},
		{name: "unknown provider failure", exchangeError: errors.New(sensitive), status: 500, reason: "provider_error"},
		{name: "provider timeout", exchangeError: errors.Join(context.DeadlineExceeded, errors.New(sensitive)), status: 503, reason: "provider_unavailable"},
		{name: "provider rate limit", exchangeError: retrieve(429, "slow_down"), status: 503, reason: "provider_unavailable"},
		{name: "provider outage", exchangeError: retrieve(503, "server_error"), status: 503, reason: "provider_unavailable"},
		{name: "userinfo outage", userInfoError: errors.Join(&providers.UserInfoStatusError{StatusCode: 503}, errors.New(sensitive)), status: 503, reason: "provider_unavailable"},
		{name: "userinfo rejected token", userInfoError: errors.Join(&providers.UserInfoStatusError{StatusCode: 401}, errors.New(sensitive)), status: 500},
		{name: "missing state", operation: "get_state", storeError: storage.ErrAuthorizationStateNotFound, status: 400},
		{name: "expired state", operation: "get_state", storeError: storage.ErrTokenExpired, status: 400},
		{name: "state read outage", operation: "get_state", storeError: errors.New(sensitive), status: 503, reason: "transient_storage_error"},
		{name: "state consumption outage", operation: "consume_state", storeError: errors.New(sensitive), status: 503, reason: "transient_storage_error"},
		{name: "client read outage", operation: "get_client", storeError: errors.New(sensitive), status: 503, reason: "transient_storage_error"},
		{name: "user write outage", operation: "save_user", storeError: errors.New(sensitive), status: 503, reason: "transient_storage_error"},
		{name: "provider token write outage", operation: "save_provider_token", storeError: errors.New(sensitive), status: 503, reason: "transient_storage_error"},
		{name: "authorization code write outage", operation: "save_code", storeError: errors.New(sensitive), status: 503, reason: "transient_storage_error"},
		{name: "undecryptable state", operation: "get_state", storeError: errors.Join(storage.ErrTokenUndecryptable, errors.New(sensitive)), status: 500},
		{name: "deleted client", clientChange: "delete", status: 400},
		{name: "changed redirect", clientChange: "redirect", status: 400},
		{name: "changed scope", clientChange: "scope", status: 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &callbackFailureStore{Store: memory.New()}
			provider := mock.NewProvider()
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			reader := sdkmetric.NewManualReader()
			meterProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { require.NoError(t, meterProvider.Shutdown(context.WithoutCancel(t.Context()))) })
			telemetry, err := instrumentation.New(instrumentation.Config{Enabled: true, MeterProvider: meterProvider})
			require.NoError(t, err)
			authorizationServer, err := server.New(provider, store, store, store, &server.Config{Issuer: testIssuer, DisableNonceEchoRequirement: true, DisableDNSValidation: true}, logger,
				server.WithAuditor(security.NewAuditor(logger, true)), server.WithInstrumentation(telemetry))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, authorizationServer.Shutdown(context.WithoutCancel(t.Context()))) })
			client, _, err := authorizationServer.RegisterClient(t.Context(), "callback contract", "public", "none", []string{consentTestRedirect}, nil, "203.0.113.1", 10)
			require.NoError(t, err)
			flow := &consentFlow{t: t, h: New(authorizationServer, logger), store: store.Store, jar: map[string]*http.Cookie{}, client: client.ClientID}
			page := flow.get(flow.authorizeTarget(consentTestRedirect, "client-state", nil))
			requireConsentPage(t, page)
			redirect := flow.post(consentID(t, page), "approve", nil)
			requireProviderRedirect(t, redirect)
			providerURL, err := url.Parse(redirect.Header().Get("Location"))
			require.NoError(t, err)
			providerState := providerURL.Query().Get("state")
			store.operation, store.failure = test.operation, test.storeError
			switch test.clientChange {
			case "delete":
				require.NoError(t, store.DeleteClient(t.Context(), client.ClientID))
			case "redirect":
				client.RedirectURIs = []string{"http://127.0.0.1:54321/changed"}
				require.NoError(t, store.SaveClient(t.Context(), client))
			case "scope":
				client.Scopes = []string{"different-scope"}
				require.NoError(t, store.SaveClient(t.Context(), client))
			}
			if test.exchangeError != nil {
				provider.ExchangeCodeFunc = func(context.Context, string, string) (*oauth2.Token, error) { return nil, test.exchangeError }
			}
			if test.userInfoError != nil {
				provider.ValidateTokenFunc = func(context.Context, string) (*providers.UserInfo, error) { return nil, test.userInfoError }
			}
			spans := installSpanRecorder(t, flow.h)
			response := flow.callback(redirect)
			require.Equal(t, test.status, response.Code, response.Body.String())
			require.Empty(t, response.Header().Get("Location"))
			require.NotContains(t, response.Body.String(), sensitive)
			require.NotContains(t, logs.String(), sensitive)
			require.Equal(t, codes.Error, findSpan(t, spans, "oauth.http.callback").Status.Code)
			var metrics metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(t.Context(), &metrics))
			httpCounts := map[int]int64{}
			var callbackCount int64
			for _, scope := range metrics.ScopeMetrics {
				for _, metric := range scope.Metrics {
					counter, ok := metric.Data.(metricdata.Sum[int64])
					if !ok {
						continue
					}
					for _, point := range counter.DataPoints {
						switch metric.Name {
						case "oauth.http.requests.total":
							endpoint, _ := point.Attributes.Value(attribute.Key("endpoint"))
							if endpoint.AsString() == endpointCallback {
								status, _ := point.Attributes.Value(attribute.Key("status"))
								httpCounts[int(status.AsInt64())] += point.Value
							}
						case "oauth.callback.processed":
							success, _ := point.Attributes.Value(attribute.Key("success"))
							require.False(t, success.AsBool())
							callbackCount += point.Value
						}
					}
				}
			}
			require.Equal(t, map[int]int64{test.status: 1}, httpCounts)
			require.Equal(t, int64(1), callbackCount)
			for _, span := range spans.Ended() {
				encoded, err := json.Marshal(span.Events())
				require.NoError(t, err)
				require.NotContains(t, string(encoded), sensitive)
			}
			if test.reason != "" {
				eventType := security.EventAuthFailure
				if test.exchangeError != nil {
					eventType = security.EventProviderCodeExchangeFailed
				}
				found := false
				for line := range strings.SplitSeq(logs.String(), "\n") {
					if line == "" {
						continue
					}
					var record struct {
						Audit struct {
							EventType string         `json:"event_type"`
							Details   map[string]any `json:"details"`
						} `json:"audit"`
					}
					require.NoError(t, json.Unmarshal([]byte(line), &record))
					if record.Audit.EventType == eventType && record.Audit.Details["reason"] == test.reason {
						found = true
					}
				}
				require.True(t, found, "missing %s audit with reason %s", eventType, test.reason)
			}
			if test.status == http.StatusServiceUnavailable {
				require.NotEmpty(t, response.Header().Get("Retry-After"))
				require.Contains(t, response.Body.String(), "signing in again")
				require.NotContains(t, response.Body.String(), "retry the same request")
			} else {
				require.Empty(t, response.Header().Get("Retry-After"))
			}
			store.operation = ""
			_, stateError := store.Store.GetAuthorizationStateByProviderState(t.Context(), providerState)
			if test.operation == "get_state" || test.operation == "consume_state" {
				require.NoError(t, stateError)
				require.Zero(t, provider.GetCallCount("ExchangeCode"))
			} else {
				require.ErrorIs(t, stateError, storage.ErrAuthorizationStateNotFound)
				require.Equal(t, http.StatusBadRequest, flow.callback(redirect).Code)
			}
		})
	}
}

func TestCallbackTokenPersistenceRedaction(t *testing.T) {
	const sensitive = "private-storage-error-with-token"
	const userID = "private-subject@example.invalid"
	for _, operation := range []string{"read_provider_token", "acquire_lock", "release_lock"} {
		t.Run(operation, func(t *testing.T) {
			store := &callbackFailureStore{Store: memory.New()}
			provider := mock.NewProvider()
			provider.ExchangeCodeFunc = func(context.Context, string, string) (*oauth2.Token, error) {
				return &oauth2.Token{AccessToken: "login-access-token", TokenType: "Bearer"}, nil
			}
			provider.ValidateTokenFunc = func(context.Context, string) (*providers.UserInfo, error) {
				return &providers.UserInfo{ID: userID}, nil
			}
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			authorizationServer, err := server.New(provider, store, store, store, &server.Config{Issuer: testIssuer, DisableNonceEchoRequirement: true, DisableDNSValidation: true}, logger)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, authorizationServer.Shutdown(context.WithoutCancel(t.Context()))) })
			client, _, err := authorizationServer.RegisterClient(t.Context(), "callback redaction", "public", "none", []string{consentTestRedirect}, nil, "203.0.113.1", 10)
			require.NoError(t, err)
			flow := &consentFlow{t: t, h: New(authorizationServer, logger), store: store.Store, jar: map[string]*http.Cookie{}, client: client.ClientID}
			page := flow.get(flow.authorizeTarget(consentTestRedirect, "client-state", nil))
			redirect := flow.post(consentID(t, page), "approve", nil)
			store.operation, store.failure = operation, errors.New(sensitive)
			response := flow.callback(redirect)
			status := http.StatusFound
			if operation == "read_provider_token" {
				status = http.StatusServiceUnavailable
			}
			require.Equal(t, status, response.Code, response.Body.String())
			require.NotContains(t, logs.String(), sensitive)
			require.NotContains(t, logs.String(), userID)
		})
	}
}

func TestCallbackCancellation_SanitizesProviderError(t *testing.T) {
	provider := mock.NewProvider()
	flow := newConsentFlowWithProvider(t, provider, func(config *server.Config) { config.DisableDNSValidation = true })
	var logs bytes.Buffer
	flow.h.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	page := flow.get(flow.authorizeTarget(consentTestRedirect, "state", nil))
	redirect := flow.post(consentID(t, page), "approve", nil)
	providerURL, err := url.Parse(redirect.Header().Get("Location"))
	require.NoError(t, err)
	response := flow.get("/oauth/callback?state=" + providerURL.Query().Get("state") + "&error=access_denied&error_description=private-provider-description")
	require.Equal(t, http.StatusFound, response.Code)
	require.NotContains(t, response.Header().Get("Location"), "private-provider-description")
	require.NotContains(t, logs.String(), "private-provider-description")
	require.Zero(t, provider.GetCallCount("ExchangeCode"))
}

func TestCallbackAccountSwitchPersistence(t *testing.T) {
	for _, operation := range []string{"save_pending_consent", "pending_limit", "save_code", "complete_after_consent"} {
		t.Run(operation, func(t *testing.T) {
			const sensitive = "private-consent-storage-error"
			store := &callbackFailureStore{Store: memory.New()}
			provider := mock.NewProvider()
			subject := "account-a"
			provider.ValidateTokenFunc = func(context.Context, string) (*providers.UserInfo, error) {
				return &providers.UserInfo{ID: subject}, nil
			}
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			authorizationServer, err := server.New(provider, store, store, store, &server.Config{Issuer: testIssuer, DisableNonceEchoRequirement: true, DisableDNSValidation: true}, logger)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, authorizationServer.Shutdown(context.WithoutCancel(t.Context()))) })
			client, _, err := authorizationServer.RegisterClient(t.Context(), "callback consent", "public", "none", []string{consentTestRedirect}, nil, "203.0.113.1", 10)
			require.NoError(t, err)
			flow := &consentFlow{t: t, h: New(authorizationServer, logger), store: store.Store, jar: map[string]*http.Cookie{}, client: client.ClientID}
			page := flow.get(flow.authorizeTarget(consentTestRedirect, "client-state", nil))
			redirect := flow.post(consentID(t, page), "approve", nil)
			require.Equal(t, http.StatusFound, flow.callback(redirect).Code)
			subject = "account-b"
			redirect = flow.get(flow.authorizeTarget(consentTestRedirect, "client-state", nil))
			requireProviderRedirect(t, redirect)
			var confirmation *httptest.ResponseRecorder
			endpoint, method := endpointCallback, http.MethodGet
			if operation == "save_code" || operation == "complete_after_consent" {
				confirmation = flow.callback(redirect)
				requireConsentPage(t, confirmation)
				endpoint, method = endpointAuthorize, http.MethodPost
			}
			reader := sdkmetric.NewManualReader()
			meterProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { require.NoError(t, meterProvider.Shutdown(context.WithoutCancel(t.Context()))) })
			telemetry, err := instrumentation.New(instrumentation.Config{Enabled: true, MeterProvider: meterProvider})
			require.NoError(t, err)
			authorizationServer.Instrumentation = telemetry
			spans := installSpanRecorder(t, flow.h)
			store.operation, store.failure = operation, errors.New(sensitive)
			status := http.StatusServiceUnavailable
			if operation == "pending_limit" {
				store.operation, store.failure = "save_pending_consent", storage.ErrPendingConsentLimit
				status = http.StatusTooManyRequests
			}
			if operation == "complete_after_consent" {
				status = http.StatusFound
			}
			var response *httptest.ResponseRecorder
			if confirmation == nil {
				response = flow.callback(redirect)
			} else {
				response = flow.post(consentID(t, confirmation), "approve", nil)
			}
			require.Equal(t, status, response.Code, response.Body.String())
			if status == http.StatusServiceUnavailable {
				require.NotEmpty(t, response.Header().Get("Retry-After"))
			} else {
				require.Empty(t, response.Header().Get("Retry-After"))
			}
			if status != http.StatusFound {
				require.Empty(t, response.Header().Get("Location"))
			}
			require.NotContains(t, logs.String(), sensitive)
			require.NotContains(t, response.Body.String(), sensitive)
			var metrics metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(t.Context(), &metrics))
			var httpCount, callbackCount int64
			for _, scope := range metrics.ScopeMetrics {
				for _, metric := range scope.Metrics {
					counter, ok := metric.Data.(metricdata.Sum[int64])
					if !ok {
						continue
					}
					for _, point := range counter.DataPoints {
						switch metric.Name {
						case "oauth.http.requests.total":
							endpointValue, _ := point.Attributes.Value(attribute.Key("endpoint"))
							methodValue, _ := point.Attributes.Value(attribute.Key("method"))
							statusValue, _ := point.Attributes.Value(attribute.Key("status"))
							require.Equal(t, endpoint, endpointValue.AsString())
							require.Equal(t, method, methodValue.AsString())
							require.Equal(t, int64(status), statusValue.AsInt64())
							httpCount += point.Value
						case "oauth.callback.processed":
							callbackCount += point.Value
						}
					}
				}
			}
			require.Equal(t, int64(1), httpCount)
			require.Equal(t, int64(1), callbackCount)
			spanName := "oauth.http.callback"
			if endpoint == endpointAuthorize {
				spanName = "oauth.http.authorization"
			}
			spanStatus := codes.Error
			if status == http.StatusFound {
				spanStatus = codes.Ok
			}
			require.Equal(t, spanStatus, findSpan(t, spans, spanName).Status.Code)
		})
	}
}
