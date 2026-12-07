package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func validIDJAGRequest(t *testing.T) IDJAGRequest {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return IDJAGRequest{TokenExchange: TokenExchangeRequest{TokenEndpoint: "https://dex.test/token", SubjectToken: "person", ConnectorID: "local"}, Issuer: "https://backend.test", TokenEndpoint: "https://backend.test/token", Resource: "https://backend.test/mcp", ClientID: "muster", ClientAssertionSigningKey: key, ClientAssertionKeyID: "key-1"}
}

func TestIDJAGClientInvalidRequest(t *testing.T) {
	for name, mutate := range map[string]func(*IDJAGRequest){
		"resource absent":   func(request *IDJAGRequest) { request.Resource = "" },
		"resource fragment": func(request *IDJAGRequest) { request.Resource += "#" },
		"endpoint userinfo": func(request *IDJAGRequest) { request.TokenEndpoint = "https://person:password@backend.test/token" },
		"no key":            func(request *IDJAGRequest) { request.ClientAssertionSigningKey = nil },
		"no key ID":         func(request *IDJAGRequest) { request.ClientAssertionKeyID = "" },
		"HTTP endpoint":     func(request *IDJAGRequest) { request.TokenEndpoint = "http://backend.test/token" },
		"issuer fragment":   func(request *IDJAGRequest) { request.Issuer += "#fragment" },
	} {
		t.Run(name, func(t *testing.T) {
			request := validIDJAGRequest(t)
			mutate(&request)
			client := NewIDJAGClient(TokenExchangeClientOptions{AllowPrivateIP: true, HTTPClient: &http.Client{Transport: idJAGTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("an invalid request must not reach a token endpoint")
				return nil, nil
			})}})
			_, err := client.Exchange(t.Context(), request)
			require.Error(t, err)
		})
	}
}

func TestIDJAGClientRefusesUnsafeResponses(t *testing.T) {
	for name, body := range map[string]string{
		"refusal":            `{"error":"invalid_grant","error_description":"secret-grant secret-access"}`,
		"unexpected refresh": `{"access_token":"secret-access","token_type":"Bearer","expires_in":90,"refresh_token":"unexpected"}`,
		"unknown expiry":     `{"access_token":"secret-access","token_type":"Bearer"}`,
		"malformed":          `{"access_token":"secret-access"`,
		"trailing JSON":      `{"access_token":"secret-access","token_type":"Bearer","expires_in":90}{}`,
		"oversized":          `{"access_token":"secret-access","token_type":"Bearer","expires_in":90}` + strings.Repeat(" ", maxTokenExchangeResponseSize),
		"redirect":           "",
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			client := NewIDJAGClient(TokenExchangeClientOptions{AllowPrivateIP: true, HTTPClient: &http.Client{Transport: idJAGTransport(func(request *http.Request) (*http.Response, error) {
				calls++
				status, answer := http.StatusOK, body
				header := http.Header{"Content-Type": {"application/json"}}
				if request.URL.Host == "dex.test" {
					answer = `{"access_token":"secret-grant","issued_token_type":"urn:ietf:params:oauth:token-type:id-jag"}`
				} else if name == "redirect" {
					status = http.StatusTemporaryRedirect
					header.Set("Location", "https://other.test/token")
				} else if name == "refusal" {
					status = http.StatusBadRequest
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(answer)), Request: request}, nil
			})}})
			_, err := client.Exchange(t.Context(), validIDJAGRequest(t))
			require.Error(t, err)
			require.NotContains(t, err.Error(), "secret-grant")
			require.NotContains(t, err.Error(), "secret-access")
			require.Equal(t, 2, calls)
		})
	}
}

func TestIDJAGClientPreservesAccessDenied(t *testing.T) {
	for _, stage := range []string{IDJAGStageIssuance, IDJAGStageAccessTokenRequest} {
		t.Run(stage, func(t *testing.T) {
			client := NewIDJAGClient(TokenExchangeClientOptions{AllowPrivateIP: true, HTTPClient: &http.Client{Transport: idJAGTransport(func(request *http.Request) (*http.Response, error) {
				body := `{"error":"access_denied","error_description":"secret-grant"}`
				status := http.StatusBadRequest
				if stage == IDJAGStageAccessTokenRequest && request.URL.Host == "dex.test" {
					status = http.StatusOK
					body = `{"access_token":"grant","issued_token_type":"urn:ietf:params:oauth:token-type:id-jag","token_type":"N_A"}`
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
			})}})
			_, err := client.Exchange(t.Context(), validIDJAGRequest(t))
			var failure *IDJAGError
			require.ErrorAs(t, err, &failure)
			require.Equal(t, stage, failure.Stage)
			require.Equal(t, "access_denied", failure.Code)
			require.NotContains(t, err.Error(), "secret-grant")
		})
	}
}
