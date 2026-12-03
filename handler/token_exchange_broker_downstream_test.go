package handler

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/internal/constants"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/server"
)

type downstreamExchangeFunc func(context.Context, *server.ExchangerRequest) (*server.ExchangerResult, error)

func (exchange downstreamExchangeFunc) Exchange(ctx context.Context, request *server.ExchangerRequest) (*server.ExchangerResult, error) {
	return exchange(ctx, request)
}

func TestHandleBrokeredTokenExchange_DownstreamEndpointFailure(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		body        string
		unavailable bool
	}{
		{name: "connection refused", unavailable: true},
		{name: "OAuth 500", status: http.StatusInternalServerError, body: `{"error":"server_error","error_description":"downstream detail"}`, unavailable: true},
		{name: "HTML 502", status: http.StatusBadGateway, body: `<html><title>downstream detail</title></html>`, unavailable: true},
		{name: "OAuth 503", status: http.StatusServiceUnavailable, body: `{"error":"invalid_grant","error_description":"downstream detail"}`, unavailable: true},
		{name: "429", status: http.StatusTooManyRequests, body: `{"error":"downstream detail"}`, unavailable: true},
		{name: "invalid grant", status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"downstream detail"}`},
		{name: "invalid client", status: http.StatusUnauthorized, body: `{"error":"invalid_client","error_description":"downstream detail"}`},
		{name: "identity in rejection", status: http.StatusBadRequest, body: `{"error":"invalid_grant","error_description":"downstream detail for user@example.com with subject-id-token"}`},
		{name: "identity in outage", status: http.StatusServiceUnavailable, body: `{"error":"server_error","error_description":"downstream detail for user@example.com with subject-id-token"}`, unavailable: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			downstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodPost || request.FormValue("subject_token") != "subject-id-token" {
					t.Error("downstream did not receive the token exchange request")
				}
				w.WriteHeader(testCase.status)
				_, _ = w.Write([]byte(testCase.body))
			}))
			t.Cleanup(downstream.Close)
			client := oidc.NewTokenExchangeClientWithOptions(oidc.TokenExchangeClientOptions{
				HTTPClient:     downstream.Client(),
				Logger:         slog.New(slog.DiscardHandler),
				AllowPrivateIP: true,
			})
			if testCase.status == 0 {
				downstream.Close()
			}
			exchange := downstreamExchangeFunc(func(ctx context.Context, request *server.ExchangerRequest) (*server.ExchangerResult, error) {
				_, err := client.Exchange(ctx, oidc.TokenExchangeRequest{
					TokenEndpoint:    downstream.URL + "/token",
					SubjectToken:     request.SubjectToken,
					SubjectTokenType: request.SubjectTokenType,
					Audience:         request.Audience,
				})
				return nil, err
			})
			harness := setupBrokeredExchangeHandler(t, exchange, []string{"gaggle"}, "confidential")
			spans := installSpanRecorder(t, harness.handler)
			request := newTokenExchangeRequest(brokeredExchangeForm()).WithContext(t.Context())
			request.SetBasicAuth(harness.clientID, harness.clientSecret)
			harness.logs.Reset()
			response := httptest.NewRecorder()
			harness.handler.ServeToken(response, request)

			reason := "token_exchange_downstream_failed"
			if testCase.unavailable {
				requireUnavailableResponse(t, response)
				reason = "provider_unavailable"
			} else {
				requireOAuthError(t, response, http.StatusBadRequest, constants.ErrorCodeInvalidRequest)
				require.Empty(t, response.Header().Get("Retry-After"))
			}
			require.True(t, auditAuthFailureWithReason(t, harness.logs, reason), "logs: %s", harness.logs.String())
			require.NotContains(t, response.Body.String(), "downstream detail")
			require.NotContains(t, response.Body.String(), downstream.URL)
			require.NotContains(t, harness.logs.String(), "downstream detail")
			require.NotContains(t, harness.logs.String(), "user@example.com")
			require.NotContains(t, harness.logs.String(), "subject-id-token")
			require.NotEmpty(t, spans.Ended())
			for _, span := range spans.Ended() {
				require.NotContains(t, span.Status().Description, "downstream detail")
				for _, event := range span.Events() {
					for _, attribute := range event.Attributes {
						require.NotContains(t, attribute.Value.AsString(), "downstream detail")
					}
				}
			}
		})
	}
}
