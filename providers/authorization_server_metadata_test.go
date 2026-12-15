package providers_test

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

func TestVerifyAuthorizationResponseIssuer(t *testing.T) {
	const issuer = "https://as.example/login/oauth"
	supported := oidc.DiscoveryDocument{Issuer: issuer, AuthorizationResponseIssParameterSupported: true}
	notAdvertised := oidc.DiscoveryDocument{Issuer: issuer}
	for name, tc := range map[string]struct {
		metadata oidc.DiscoveryDocument
		response url.Values
		wantErr  bool
	}{
		"the issuer":                             {supported, url.Values{"code": {"c"}, "iss": {issuer}}, false},
		"an error response of the issuer":        {supported, url.Values{"error": {"access_denied"}, "iss": {issuer}}, false},
		"missing iss":                            {supported, url.Values{"code": {"c"}}, true},
		"another issuer":                         {supported, url.Values{"code": {"c"}, "iss": {"https://attacker.example"}}, true},
		"an error response of another issuer":    {supported, url.Values{"error": {"access_denied"}, "iss": {"https://attacker.example"}}, true},
		"an issuer that differs only in a slash": {supported, url.Values{"code": {"c"}, "iss": {issuer + "/"}}, true},
		"a repeated iss":                         {supported, url.Values{"code": {"c"}, "iss": {issuer, "https://attacker.example"}}, true},
		"not advertised, no iss":                 {notAdvertised, url.Values{"code": {"c"}}, false},
		"not advertised, the issuer":             {notAdvertised, url.Values{"code": {"c"}, "iss": {issuer}}, false},
		"not advertised, another issuer":         {notAdvertised, url.Values{"code": {"c"}, "iss": {"https://attacker.example"}}, true},
		"unknown authorization server":           {oidc.DiscoveryDocument{}, url.Values{"code": {"c"}, "iss": {"https://any.example"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := providers.VerifyAuthorizationResponseIssuer(tc.metadata, tc.response)
			if tc.wantErr {
				require.ErrorIs(t, err, providers.ErrIssuerMismatch)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestAuthorizationServerMetadataOf(t *testing.T) {
	p := mock.NewProvider()
	require.Zero(t, providers.AuthorizationServerMetadataOf(p), "a provider reports no metadata unless it knows its authorization server")
	p.AuthorizationServerMetadataFunc = func() oidc.DiscoveryDocument { return oidc.DiscoveryDocument{Issuer: "https://as.example"} }
	require.Equal(t, "https://as.example", providers.AuthorizationServerMetadataOf(p).Issuer)
}
