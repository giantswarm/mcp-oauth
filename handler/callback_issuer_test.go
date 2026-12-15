package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/internal/testutil"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

// The callback of a provider whose authorization server metadata sets
// authorization_response_iss_parameter_supported (RFC 9207) uses the response
// only when its iss is that issuer: any other response is refused before its
// error or code is used, and the client is not redirected to.
func TestHandler_ServeCallback_ChecksTheIssOfAnAuthorizationServerThatReturnsIt(t *testing.T) {
	const providerIssuer = "https://idp.example/login/oauth"
	for name, tc := range map[string]struct {
		response url.Values
		status   int
	}{
		"the provider's issuer":     {url.Values{"code": {"provider-auth-code"}, "iss": {providerIssuer}}, http.StatusFound},
		"missing iss":               {url.Values{"code": {"provider-auth-code"}}, http.StatusBadRequest},
		"another issuer":            {url.Values{"code": {"provider-auth-code"}, "iss": {"https://attacker.example"}}, http.StatusBadRequest},
		"error from another issuer": {url.Values{"error": {"access_denied"}, "iss": {"https://attacker.example"}}, http.StatusBadRequest},
		"a repeated iss":            {url.Values{"code": {"provider-auth-code"}, "iss": {providerIssuer, "https://attacker.example"}}, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			provider := mock.NewProvider()
			provider.AuthorizationServerMetadataFunc = func() oidc.DiscoveryDocument {
				return oidc.DiscoveryDocument{Issuer: providerIssuer, AuthorizationResponseIssParameterSupported: true}
			}
			handler, store := setupTestHandlerWithProvider(t, provider)
			defer store.Stop()
			ctx := t.Context()

			client, _, err := handler.server.RegisterClient(ctx, "Test Client", "confidential", "",
				[]string{"https://example.com/callback"}, []string{"openid", "email"}, "192.168.1.100", 10)
			require.NoError(t, err)
			hash := sha256.Sum256([]byte(testutil.GenerateRandomString(50)))
			authURL, err := startBoundAuthorization(handler.server, ctx, client.ClientID,
				mustParseURL(t, "https://example.com/callback"), "openid email", "",
				base64.RawURLEncoding.EncodeToString(hash[:]), "S256", "client-state", nil)
			require.NoError(t, err)

			tc.response.Set("state", providerStateOf(t, authURL))
			w := httptest.NewRecorder()
			serveBoundCallback(handler, w, httptest.NewRequest(http.MethodGet, "/oauth/callback?"+tc.response.Encode(), nil))

			require.Equal(t, tc.status, w.Code, w.Body.String())
			if tc.status != http.StatusFound {
				require.Empty(t, w.Header().Get("Location"), "a refused response never reaches the client")
				require.Zero(t, provider.CallCounts["ExchangeCode"], "no code is exchanged")
			}
		})
	}
}
