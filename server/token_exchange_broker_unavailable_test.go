package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
)

func TestBrokeredExchange_DownstreamErrorClassification(t *testing.T) {
	cases := []struct {
		name        string
		cause       error
		unavailable bool
	}{
		{name: "connection refused", cause: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, unavailable: true},
		{name: "DNS failure", cause: &net.DNSError{Err: "no such host", Name: "idp.example.com", IsNotFound: true}, unavailable: true},
		{name: "deadline exceeded", cause: context.DeadlineExceeded, unavailable: true},
		{name: "canceled", cause: context.Canceled, unavailable: true},
		{name: "OAuth 500", cause: &oidc.TokenExchangeError{StatusCode: http.StatusInternalServerError, Code: "server_error"}, unavailable: true},
		{name: "HTML 502", cause: &oidc.TokenExchangeError{StatusCode: http.StatusBadGateway, ContentType: "text/html"}, unavailable: true},
		{name: "OAuth 503", cause: &oidc.TokenExchangeError{StatusCode: http.StatusServiceUnavailable, Code: "invalid_grant"}, unavailable: true},
		{name: "429", cause: &oidc.TokenExchangeError{StatusCode: http.StatusTooManyRequests}, unavailable: true},
		{name: "explicit unavailable", cause: ErrProviderUnavailable, unavailable: true},
		{name: "invalid grant", cause: &oidc.TokenExchangeError{StatusCode: http.StatusBadRequest, Code: "invalid_grant"}},
		{name: "invalid client", cause: &oidc.TokenExchangeError{StatusCode: http.StatusUnauthorized, Code: "invalid_client"}},
		{name: "invalid target", cause: ErrInvalidTarget},
		{name: "restricted address", cause: &url.Error{Op: "Post", URL: "https://idp.example.com/token", Err: &net.OpError{Op: "dial", Net: "tcp", Err: oidc.ErrRestrictedAddress}}},
		{name: "other error", cause: errors.New("exchange rejected")},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			exchanger := &stubExchanger{err: fmt.Errorf("downstream: %w", testCase.cause)}
			broker, logs := newBrokerTestServer(t, exchanger,
				map[string][]string{"backstage": {"gaggle"}}, happyBrokerValidator())

			result, err := broker.BrokeredExchange(t.Context(), BrokeredExchangeRequest{
				SubjectExchange: SubjectExchange{Subject: TypedToken{Token: "subject-jwt", Type: SubjectTokenTypeIDToken}},
				ClientID:        "backstage",
				Audience:        "gaggle",
			})
			require.Nil(t, result)
			require.ErrorIs(t, err, testCase.cause)

			reason := "token_exchange_downstream_failed"
			if testCase.unavailable {
				require.ErrorIs(t, err, ErrProviderUnavailable)
				reason = "provider_unavailable"
			} else {
				require.NotErrorIs(t, err, ErrProviderUnavailable)
			}
			details := auditDetails(t, logs, security.EventAuthFailure)
			require.Equal(t, reason, details["reason"])
			require.Equal(t, "brokered", details["exchange"])
			require.Equal(t, "gaggle", details["audience"])
			require.Equal(t, "backstage", details["__client_id"])
			require.Equal(t, helpers.HashForLogging(brokerTestUserSub), onlyAuditLine(t, logs, security.EventAuthFailure).UserIDHash)
			require.NotContains(t, details, "sub")
			require.NotContains(t, logs.String(), brokerTestUserSub)
			require.NotEmpty(t, details["session_id"])
		})
	}
}
