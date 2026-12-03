package server

import (
	"bytes"
	"fmt"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/security"
)

func TestBrokeredExchange_FailureAuditSubject(t *testing.T) {
	for _, redactPII := range []bool{false, true} {
		t.Run(fmt.Sprintf("redactPII=%t", redactPII), func(t *testing.T) {
			for _, test := range []struct {
				name, reason  string
				confirmation  string
				requestedType string
				result        *ExchangerResult
				exchangeError error
			}{
				{name: "key binding", reason: "token_exchange_subject_key_mismatch", confirmation: "subject-key"},
				{name: "downstream failure", reason: "token_exchange_downstream_failed", exchangeError: fmt.Errorf("downstream rejected subject %s with token subject-jwt", brokerTestUserSub)},
				{name: "provider unavailable", reason: auditReasonProviderUnavailable, exchangeError: fmt.Errorf("%w: subject %s with token subject-jwt", ErrProviderUnavailable, brokerTestUserSub)},
				{name: "invalid target", reason: "token_exchange_downstream_failed", exchangeError: ErrInvalidTarget},
				{name: "nil result", reason: "token_exchange_downstream_empty_token"},
				{name: "empty token", reason: "token_exchange_downstream_empty_token", result: &ExchangerResult{}},
				{name: "issued type mismatch", reason: "token_exchange_issued_type_mismatch", requestedType: SubjectTokenTypeIDToken, result: &ExchangerResult{AccessToken: "downstream-token"}},
				{name: "invalid result", reason: "token_exchange_invalid_result", result: &ExchangerResult{AccessToken: "downstream-token", TokenType: "unsupported"}},
			} {
				t.Run(test.name, func(t *testing.T) {
					service, _ := newBrokerTestServer(t,
						&stubExchanger{result: test.result, err: test.exchangeError},
						map[string][]string{"broker-client": {"downstream"}},
						&stubSubjectValidator{identity: SubjectIdentity{
							Subject: brokerTestUserSub, Issuer: "https://idp.example.com", ConfirmationJKT: test.confirmation,
						}})
					var logs bytes.Buffer
					service.Auditor = security.NewAuditor(slog.New(slog.NewJSONHandler(&logs, nil)), true, security.WithPIIRedaction(redactPII))
					service.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

					result, err := service.BrokeredExchange(t.Context(), BrokeredExchangeRequest{
						SubjectExchange: SubjectExchange{Subject: TypedToken{Token: "subject-jwt", Type: SubjectTokenTypeIDToken}},
						ClientID:        "broker-client", Audience: "downstream", RequestedTokenType: test.requestedType,
					})
					require.Error(t, err)
					require.Nil(t, result)

					event := onlyAuditLine(t, &logs, security.EventAuthFailure)
					require.Equal(t, test.reason, event.Details["reason"])
					require.Equal(t, helpers.HashForLogging(brokerTestUserSub), event.UserIDHash)
					require.Equal(t, service.bearerSessionID("subject-jwt"), event.Details["session_id"])
					require.Equal(t, "downstream", event.Details["audience"])
					require.NotContains(t, event.Details, "sub")
					require.NotContains(t, logs.String(), brokerTestUserSub)
					require.NotContains(t, logs.String(), "subject-jwt")
				})
			}
		})
	}
}

func TestExchange_AuditActorSubject(t *testing.T) {
	const actorSubject = "actor@example.com"
	for _, redactPII := range []bool{false, true} {
		t.Run(fmt.Sprintf("redactPII=%t", redactPII), func(t *testing.T) {
			for _, outcome := range []string{"brokered success", "local success", "local failure"} {
				t.Run(outcome, func(t *testing.T) {
					service, _ := newActorExchangeServer(t)
					validator := service.subjectValidators[SubjectTokenTypeIDToken].(*stubTokenValidator)
					validator.byToken["sub-tok"].Subject = brokerTestUserSub
					validator.byToken["act-tok"].Subject = actorSubject
					var logs bytes.Buffer
					service.Auditor = security.NewAuditor(slog.New(slog.NewJSONHandler(&logs, nil)), true, security.WithPIIRedaction(redactPII))
					request := SubjectExchange{
						Subject: TypedToken{Token: "sub-tok", Type: SubjectTokenTypeIDToken},
						Actor:   TypedToken{Token: "act-tok", Type: SubjectTokenTypeIDToken},
					}
					eventType := security.EventTokenIssued
					if outcome == "brokered success" {
						service.exchanger = &stubExchanger{result: &ExchangerResult{AccessToken: "downstream-token"}}
						service.Config.TokenExchangeClientAudiences = map[string][]string{"broker-client": {"downstream"}}
						_, err := service.BrokeredExchange(t.Context(), BrokeredExchangeRequest{
							SubjectExchange: request, ClientID: "broker-client", Audience: "downstream",
						})
						require.NoError(t, err)
					} else {
						if outcome == "local failure" {
							service.accessTokenIssuer = failingAccessTokenIssuer{err: fmt.Errorf("signer rejected subject %s acting as %s", brokerTestUserSub, actorSubject)}
							eventType = security.EventAuthFailure
						}
						_, err := service.SelfIssuedExchange(t.Context(), SelfIssuedExchangeRequest{
							SubjectExchange: request, ClientID: registerExchangeClient(t, service),
						})
						if outcome == "local failure" {
							require.Error(t, err)
						} else {
							require.NoError(t, err)
						}
					}
					event := onlyAuditLine(t, &logs, eventType)
					require.Equal(t, helpers.HashForLogging(brokerTestUserSub), event.UserIDHash)
					require.Equal(t, helpers.HashForLogging(actorSubject), event.Details["actor_sub_hash"])
					require.NotContains(t, event.Details, "actor_sub")
					require.NotContains(t, logs.String(), actorSubject)
					require.NotContains(t, logs.String(), brokerTestUserSub)
				})
			}
		})
	}
}

func TestForwardedToken_AuditEmail(t *testing.T) {
	for _, redactPII := range []bool{false, true} {
		t.Run(fmt.Sprintf("redactPII=%t", redactPII), func(t *testing.T) {
			for _, trustedIssuer := range []bool{false, true} {
				t.Run(fmt.Sprintf("trustedIssuer=%t", trustedIssuer), func(t *testing.T) {
					const providerToken = "sensitive-provider-token"
					service, _ := newBrokerTestServer(t, nil, nil, nil)
					var logs bytes.Buffer
					service.Auditor = security.NewAuditor(slog.New(slog.NewJSONHandler(&logs, nil)), true, security.WithPIIRedaction(redactPII))
					service.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
					userInfo := &providers.UserInfo{ID: brokerTestUserSub, Email: brokerTestUserSub}
					if trustedIssuer {
						service.logTrustedIssuerJWTAccepted(t.Context(), providerToken, "session", "https://idp.example.com", userInfo)
					} else {
						service.logForwardedIDTokenAccepted(t.Context(), providerToken, "session", "audience", "https://idp.example.com", userInfo)
					}
					event := onlyAuditLine(t, &logs, security.EventForwardedIDTokenAccepted)
					require.Equal(t, helpers.HashForLogging(brokerTestUserSub), event.UserIDHash)
					require.Equal(t, helpers.HashForLogging(brokerTestUserSub), event.Details["email_hash"])
					require.NotContains(t, event.Details, "email")
					require.NotContains(t, logs.String(), brokerTestUserSub)
					require.NotContains(t, logs.String(), providerToken)
				})
			}
		})
	}
}

func TestExchange_ValidationErrorPrivacy(t *testing.T) {
	for _, role := range []string{"subject", "actor"} {
		for _, redactPII := range []bool{false, true} {
			for _, unavailable := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/redactPII=%t/unavailable=%t", role, redactPII, unavailable), func(t *testing.T) {
					cause := fmt.Errorf("rejected %s: sensitive-token", brokerTestUserSub)
					reason := role + "_token_validation_failed"
					if unavailable {
						cause = fmt.Errorf("%w: %w", ErrProviderUnavailable, cause)
						reason = auditReasonProviderUnavailable
					}
					service, _ := newBrokerTestServer(t, nil, nil, &stubSubjectValidator{err: cause})
					var logs bytes.Buffer
					logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
					service.Logger = logger
					service.Auditor = security.NewAuditor(logger, true, security.WithPIIRedaction(redactPII))
					identity, err := service.validateExchangeToken(t.Context(), TypedToken{Token: "sensitive-token", Type: SubjectTokenTypeIDToken}, role, nil, nil)
					require.ErrorIs(t, err, cause)
					require.Nil(t, identity)
					event := onlyAuditLine(t, &logs, security.EventAuthFailure)
					require.Equal(t, reason, event.Details["reason"])
					require.NotContains(t, event.Details, "error")
					require.NotContains(t, logs.String(), brokerTestUserSub)
					require.NotContains(t, logs.String(), "sensitive-token")
				})
			}
		}
	}
}
