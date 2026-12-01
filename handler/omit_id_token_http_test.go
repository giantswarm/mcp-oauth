package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/testutil"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

// omitHTTPRedirectURI is a loopback URI, so registration resolves no host in DNS.
const omitHTTPRedirectURI = "http://127.0.0.1:43210/callback"

const omitHTTPIDToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.signature" //nolint:gosec // test value

// TestOmitIDTokenInTokenResponse_HTTP runs authorize, consent, provider
// callback and both token grants over HTTP. It checks that the token
// responses carry the upstream id_token only when the option is off.
func TestOmitIDTokenInTokenResponse_HTTP(t *testing.T) {
	for _, testCase := range []struct {
		name string
		omit bool
	}{{name: "off"}, {name: "on", omit: true}} {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := t.Context()
			provider := mock.NewProvider()
			// The provider token expires within TokenRefreshThreshold, so the
			// refresh_token grant refreshes it upstream.
			provider.ExchangeCodeFunc = func(context.Context, string, string) (*oauth2.Token, error) {
				return (&oauth2.Token{
					AccessToken:  "provider-access-token",
					TokenType:    "Bearer",
					RefreshToken: "provider-refresh-token",
					Expiry:       time.Now().Add(time.Minute),
				}).WithExtra(map[string]any{"id_token": omitHTTPIDToken}), nil
			}
			var upstreamRefreshes atomic.Int32
			provider.RefreshTokenFunc = func(context.Context, string) (*oauth2.Token, error) {
				upstreamRefreshes.Add(1)
				return (&oauth2.Token{
					AccessToken:  "new-provider-access-token",
					TokenType:    "Bearer",
					RefreshToken: "new-provider-refresh-token",
					Expiry:       time.Now().Add(time.Hour),
				}).WithExtra(map[string]any{"id_token": omitHTTPIDToken}), nil
			}

			backend := http.NewServeMux()
			transport := httptest.NewTLSServer(backend)
			t.Cleanup(transport.Close)
			issuer := transport.URL
			authorizationServer, err := server.NewWithCombined(provider, memory.New(), &server.Config{
				Issuer:                      issuer,
				DisableNonceEchoRequirement: true,
				OmitIDTokenInTokenResponse:  testCase.omit,
			}, nil)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, authorizationServer.Shutdown(context.WithoutCancel(ctx))) })
			h := New(authorizationServer, nil)
			backend.HandleFunc("/oauth/authorize", h.ServeAuthorization)
			backend.HandleFunc("/oauth/callback", h.ServeCallback)
			backend.HandleFunc("/oauth/token", h.ServeToken)

			client, _, err := authorizationServer.RegisterClient(ctx, "browser", "public", "none", []string{omitHTTPRedirectURI}, nil, "203.0.113.1", 10)
			require.NoError(t, err)
			jar, err := cookiejar.New(nil)
			require.NoError(t, err)
			httpClient := transport.Client()
			httpClient.Jar = jar
			httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

			// Authorize: the server shows the consent page.
			flow := &consentFlow{client: client.ClientID}
			response, err := httpClient.Get(issuer + flow.authorizeTarget(omitHTTPRedirectURI, testutil.GenerateRandomString(43), nil))
			require.NoError(t, err)
			body, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Equal(t, http.StatusOK, response.StatusCode, string(body))
			match := consentIDInPage.FindStringSubmatch(string(body))
			require.Len(t, match, 2)

			// Consent approval: the server redirects to the provider.
			form := url.Values{"consent_id": {match[1]}, "decision": {consentDecisionApprove}}
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, issuer+"/oauth/authorize", strings.NewReader(form.Encode()))
			require.NoError(t, err)
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Origin", transport.URL)
			response, err = httpClient.Do(request)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Equal(t, http.StatusFound, response.StatusCode)
			upstream, err := url.Parse(response.Header.Get("Location"))
			require.NoError(t, err)

			// Provider callback: the server redirects to the client with a code.
			response, err = httpClient.Get(issuer + "/oauth/callback?state=" + url.QueryEscape(upstream.Query().Get("state")) + "&code=provider-code")
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Equal(t, http.StatusFound, response.StatusCode)
			destination, err := url.Parse(response.Header.Get("Location"))
			require.NoError(t, err)

			token := postOmitHTTPToken(t, httpClient, issuer, url.Values{
				"grant_type": {"authorization_code"}, "code": {destination.Query().Get("code")}, "client_id": {client.ClientID}, "redirect_uri": {omitHTTPRedirectURI}, "code_verifier": {"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"},
			})
			requireOmitHTTPIDToken(t, token, testCase.omit, "authorization_code")

			refreshToken, ok := token["refresh_token"].(string)
			require.True(t, ok, "authorization_code response must carry a refresh_token")
			token = postOmitHTTPToken(t, httpClient, issuer, url.Values{
				"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {client.ClientID},
			})
			require.Equal(t, int32(1), upstreamRefreshes.Load(), "refresh_token grant must refresh the provider token")
			requireOmitHTTPIDToken(t, token, testCase.omit, "refresh_token")
		})
	}
}

// postOmitHTTPToken posts a token request and returns the decoded 200 response.
func postOmitHTTPToken(t *testing.T, httpClient *http.Client, issuer string, form url.Values) map[string]any {
	t.Helper()
	response, err := httpClient.PostForm(issuer+"/oauth/token", form)
	require.NoError(t, err)
	var token map[string]any
	require.NoError(t, json.NewDecoder(response.Body).Decode(&token))
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusOK, response.StatusCode, token)
	require.NotEmpty(t, token["access_token"])
	return token
}

// requireOmitHTTPIDToken checks the id_token key of a token response.
func requireOmitHTTPIDToken(t *testing.T, token map[string]any, omit bool, grant string) {
	t.Helper()
	if omit {
		require.NotContains(t, token, "id_token", "%s response must not carry the upstream id_token", grant)
	} else {
		require.Equal(t, omitHTTPIDToken, token["id_token"], "%s response must carry the upstream id_token", grant)
	}
}
