package oidc

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

func TestIDJAGClientHTTPFlow(t *testing.T) {
	configuration := validIDJAGRequest(t)
	consumed := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/idp/token":
			require.NoError(t, request.ParseForm())
			require.Equal(t, "read write", request.Form.Get("scope"))
			require.Equal(t, TokenTypeIDJAG, request.Form.Get("requested_token_type"))
			require.Equal(t, configuration.Issuer, request.Form.Get("audience"))
			require.Equal(t, configuration.Resource, request.Form.Get("resource"))
			_, _ = io.WriteString(writer, `{"access_token":"one-use-grant","issued_token_type":"urn:ietf:params:oauth:token-type:id-jag","token_type":"N_A","scope":"read"}`)
		case "/token":
			require.NoError(t, request.ParseForm())
			require.Equal(t, "one-use-grant", request.Form.Get("assertion"))
			require.False(t, consumed)
			consumed = true
			if request.Form.Get("scope") != "" {
				writer.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(writer, `{"error":"invalid_scope"}`)
				return
			}
			assertion, err := jwt.ParseSigned(request.Form.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
			require.NoError(t, err)
			var claims jwt.Claims
			require.NoError(t, assertion.Claims(&configuration.ClientAssertionSigningKey.PublicKey, &claims))
			require.NoError(t, claims.Validate(jwt.Expected{Issuer: configuration.ClientID, Subject: configuration.ClientID, AnyAudience: jwt.Audience{configuration.Issuer}}))
			require.Equal(t, jwt.Audience{configuration.Issuer}, claims.Audience)
			_, _ = io.WriteString(writer, `{"access_token":"backend-access","token_type":"Bearer","expires_in":90,"scope":"read"}`)
		case "/mcp":
			require.Equal(t, "Bearer backend-access", request.Header.Get("Authorization"))
			writer.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected path %s", request.URL.Path)
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	configuration.TokenExchange.TokenEndpoint = server.URL + "/idp/token"
	configuration.TokenExchange.Scope = "read write"
	configuration.Issuer = server.URL + "/issuer/"
	configuration.TokenEndpoint = server.URL + "/token"
	configuration.Resource = server.URL + "/mcp"
	client := NewIDJAGClient(TokenExchangeClientOptions{HTTPClient: server.Client(), AllowPrivateIP: true})
	token, err := client.Exchange(t.Context(), configuration)
	require.NoError(t, err)
	require.Equal(t, "read", token.Scope)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, configuration.Resource, nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+token.AccessToken)
	response, err := server.Client().Do(request)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusNoContent, response.StatusCode)
}
