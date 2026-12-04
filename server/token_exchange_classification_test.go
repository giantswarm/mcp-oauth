package server

import (
	"context"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
)

func TestBrokeredExchangeSubjectUserInfo(t *testing.T) {
	for _, test := range []struct {
		name               string
		forwarded          bool
		delegated          bool
		strict             bool
		acceptedTypeHeader string
		mapped             bool
		differentKeys      bool
		rejection          string
		wantSource         providers.TokenSource
	}{
		{name: "forwarded takes precedence", forwarded: true, acceptedTypeHeader: "JWT", mapped: true, wantSource: providers.TokenSourceSSO},
		{name: "delegated uses trusted issuer", forwarded: true, delegated: true, acceptedTypeHeader: "JWT", mapped: true, wantSource: providers.TokenSourceTrustedIssuer},
		{name: "mapped trusted issuer", acceptedTypeHeader: "JWT", mapped: true, wantSource: providers.TokenSourceTrustedIssuer},
		{name: "unmapped trusted issuer", acceptedTypeHeader: "JWT", wantSource: providers.TokenSourceTrustedIssuer},
		{name: "exchange only audience", strict: true, acceptedTypeHeader: "JWT"},
		{name: "exchange only type", acceptedTypeHeader: "at+jwt"},
		{name: "different forwarded key source", forwarded: true, acceptedTypeHeader: "JWT", differentKeys: true},
		{name: "expired", acceptedTypeHeader: "JWT", rejection: "expired"},
		{name: "wrong issuer", acceptedTypeHeader: "JWT", rejection: "issuer"},
		{name: "wrong audience", acceptedTypeHeader: "JWT", rejection: "audience"},
		{name: "bad signature", acceptedTypeHeader: "JWT", rejection: "signature"},
		{name: "bound subject", acceptedTypeHeader: "JWT", rejection: "bound"},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := newForwardedTokenHarness(t)
			server := harness.srv
			reader := metric.NewManualReader()
			meterProvider := metric.NewMeterProvider(metric.WithReader(reader))
			t.Cleanup(func() { require.NoError(t, meterProvider.Shutdown(context.WithoutCancel(t.Context()))) })
			telemetry, err := instrumentation.New(instrumentation.Config{Enabled: true, MeterProvider: meterProvider})
			require.NoError(t, err)
			server.Instrumentation = telemetry
			server.Config.TokenExchangeClientAudiences = map[string][]string{"client": {"target"}}
			server.Config.RequireResourceAccessTokens = test.strict
			if !test.forwarded {
				server.Config.TrustedAudiences = nil
			}
			entry := TrustedIssuer{Issuer: harness.issuer, JwksURL: harness.jwksServer.URL, AllowedAudiences: []string{harness.audience}, AcceptedTypHeaders: []string{test.acceptedTypeHeader}}
			if test.mapped {
				entry.SubjectClaim = "email"
			}
			if test.delegated {
				entry.Actors = &ActorPolicy{Issuers: []string{"https://actors.example"}}
			}
			validator, err := newOIDCValidatorWithClient([]TrustedIssuer{entry}, server.jwksClient)
			require.NoError(t, err)
			server.trustedIssuerValidator = validator
			server.subjectValidators = map[string]SubjectTokenValidator{SubjectTokenTypeIDToken: validator}
			if test.differentKeys {
				harness.provider.JWKSURIFunc = func(context.Context) (string, error) { return "https://different.example/jwks", nil }
			}
			exchanger := &stubExchanger{result: &ExchangerResult{AccessToken: "downstream", ExpiresAt: time.Now().Add(time.Hour)}}
			server.exchanger = exchanger
			audit := captureAudit(server)
			claims := oidc.IDTokenClaims{Claims: harness.validClaims(), Email: "person@example.com", EmailVerified: true}
			if test.delegated {
				claims.Act = &oidc.ActorClaim{Issuer: "https://actors.example", Subject: "workload"}
			}
			var confirmation map[string]string
			switch test.rejection {
			case "expired":
				claims.Expiry = jwt.NewNumericDate(time.Now().Add(-time.Hour))
			case "issuer":
				claims.Issuer = "https://unknown.example"
			case "audience":
				claims.Audience = jwt.Audience{"another-client"}
			case "bound":
				confirmation = map[string]string{"jkt": "key"}
			}
			token := signTestRS256Token(t, harness.privateKey, harness.keyID, struct {
				oidc.IDTokenClaims
				Cnf map[string]string `json:"cnf,omitempty"`
			}{claims, confirmation})
			if test.rejection == "signature" {
				token += "invalid"
			}
			_, err = server.BrokeredExchange(t.Context(), BrokeredExchangeRequest{ClientID: "client", Audience: "target", SubjectExchange: SubjectExchange{Subject: TypedToken{Token: token, Type: SubjectTokenTypeIDToken}}})
			if test.rejection != "" {
				require.Error(t, err)
				require.Nil(t, exchanger.gotReq)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, exchanger.gotReq)
			var metrics metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(t.Context(), &metrics))
			var accepted int64
			for _, scope := range metrics.ScopeMetrics {
				for _, collectedMetric := range scope.Metrics {
					if collectedMetric.Name != "oauth.forwarded_id_token.accepted_total" && collectedMetric.Name != "oauth.trusted_issuer_token.accepted_total" {
						continue
					}
					for _, point := range collectedMetric.Data.(metricdata.Sum[int64]).DataPoints {
						accepted += point.Value
					}
				}
			}
			userInfo := exchanger.gotReq.SubjectUserInfo
			if test.wantSource == "" {
				require.Nil(t, userInfo)
				require.Zero(t, accepted)
				return
			}
			require.EqualValues(t, 1, accepted)
			require.NotNil(t, userInfo)
			require.Equal(t, test.wantSource, userInfo.TokenSource)
			require.Equal(t, "user-subject-123", userInfo.ID)
			if test.mapped && test.wantSource == providers.TokenSourceTrustedIssuer {
				require.Equal(t, "person@example.com", userInfo.Username)
			} else {
				require.Equal(t, userInfo.ID, userInfo.Username)
			}
			onlyAuditLine(t, audit, security.EventForwardedIDTokenAccepted)
			bearerInfo, err := server.ValidateToken(t.Context(), token)
			require.NoError(t, err)
			require.Equal(t, bearerInfo, userInfo)
		})
	}
}

func TestBrokeredExchangeCustomValidatorHasNoBearerClassification(t *testing.T) {
	validator := &stubSubjectValidator{identity: SubjectIdentity{Subject: "person", Issuer: "https://issuer.example"}}
	exchanger := &stubExchanger{result: &ExchangerResult{AccessToken: "downstream", ExpiresAt: time.Now().Add(time.Hour)}}
	server, _ := newBrokerTestServer(t, exchanger, map[string][]string{"client": {"target"}}, validator)
	_, err := server.BrokeredExchange(t.Context(), BrokeredExchangeRequest{ClientID: "client", Audience: "target", SubjectExchange: SubjectExchange{Subject: TypedToken{Token: "subject", Type: SubjectTokenTypeIDToken}}})
	require.NoError(t, err)
	require.Equal(t, 1, validator.calls)
	require.NotNil(t, exchanger.gotReq)
	require.Nil(t, exchanger.gotReq.SubjectUserInfo)
}
