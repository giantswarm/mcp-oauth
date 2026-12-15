package providers_test

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
)

func TestVerifyAuthorizationResponseIssuer(t *testing.T) {
	const issuer = "https://as.example/login/oauth"
	for name, tc := range map[string]struct {
		expected string
		response url.Values
		wantErr  bool
	}{
		"the expected issuer":                    {issuer, url.Values{"code": {"c"}, "iss": {issuer}}, false},
		"an error response of the issuer":        {issuer, url.Values{"error": {"access_denied"}, "iss": {issuer}}, false},
		"missing iss":                            {issuer, url.Values{"code": {"c"}}, true},
		"another issuer":                         {issuer, url.Values{"code": {"c"}, "iss": {"https://attacker.example"}}, true},
		"an issuer that differs only in a slash": {issuer, url.Values{"code": {"c"}, "iss": {issuer + "/"}}, true},
		"a server that returns no iss":           {"", url.Values{"code": {"c"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := providers.VerifyAuthorizationResponseIssuer(tc.expected, tc.response)
			if tc.wantErr {
				require.ErrorIs(t, err, providers.ErrAuthorizationResponseIssuer)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestAuthorizationResponseIssuerOf(t *testing.T) {
	p := mock.NewProvider()
	require.Empty(t, providers.AuthorizationResponseIssuerOf(p), "a provider reports no issuer unless it identifies its authorization server")
	p.AuthorizationResponseIssuerFunc = func() string { return "https://as.example" }
	require.Equal(t, "https://as.example", providers.AuthorizationResponseIssuerOf(p))
}
