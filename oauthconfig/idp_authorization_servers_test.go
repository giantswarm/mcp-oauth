package oauthconfig_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/oauthconfig"
)

func TestIdPAuthorizationServersFromEnv(t *testing.T) {
	clearResourceEnv(t)
	caFile := writeCAFile(t)
	t.Setenv("OAUTH_IDP_AUTHORIZATION_SERVERS", `[
		{"issuer": "https://dex.example.com", "caFile": "`+caFile+`",
		 "allowedClaims": {"email": "*@example.com"}, "subjectClaim": "email",
		 "allowPrivateIPJWKSHosts": ["dex.example.com"]},
		{"issuer": "https://idp.example.com", "jwksURI": "https://idp.example.com/keys"}
	]`)

	servers, err := oauthconfig.IdPAuthorizationServersFromEnv()
	require.NoError(t, err)
	require.Len(t, servers, 2)
	require.Equal(t, "https://dex.example.com", servers[0].Issuer)
	require.Empty(t, servers[0].JwksURL, "an empty jwksURI is read from the issuer's metadata")
	require.NotNil(t, servers[0].RootCAs)
	require.Equal(t, map[string]string{"email": "*@example.com"}, servers[0].AllowedClaims)
	require.Equal(t, "email", servers[0].SubjectClaim)
	require.Equal(t, []string{"dex.example.com"}, servers[0].AllowPrivateIPJWKSHosts)
	require.Equal(t, "https://idp.example.com/keys", servers[1].JwksURL)
	require.Nil(t, servers[1].RootCAs)
}

func TestIdPAuthorizationServersFromEnvUnset(t *testing.T) {
	clearResourceEnv(t)
	servers, err := oauthconfig.IdPAuthorizationServersFromEnv()
	require.NoError(t, err)
	require.Nil(t, servers)
}

func TestIdPAuthorizationServersFromEnvRefused(t *testing.T) {
	entry := `{"issuer": "https://dex.example.com"}`
	for name, raw := range map[string]string{
		"invalid JSON":  `[`,
		"no issuer":     `[{"jwksURI": "https://dex.example.com/keys"}]`,
		"http issuer":   `[{"issuer": "http://dex.example.com"}]`,
		"issuer query":  `[{"issuer": "https://dex.example.com?x"}]`,
		"http jwksURI":  `[{"issuer": "https://dex.example.com", "jwksURI": "http://dex.example.com/keys"}]`,
		"subject claim": `[{"issuer": "https://dex.example.com", "subjectClaim": "name"}]`,
		"audiences":     `[{"issuer": "https://dex.example.com", "audiences": ["platform"]}]`,
		"unknown key":   `[{"issuer": "https://dex.example.com", "acceptedTypHeaders": ["JWT"]}]`,
		"missing CA":    `[{"issuer": "https://dex.example.com", "caFile": "/nonexistent/ca.pem"}]`,
		"listed twice":  `[` + entry + `,` + entry + `]`,
		"trailing JSON": `[` + entry + `] []`,
	} {
		t.Run(name, func(t *testing.T) {
			clearResourceEnv(t)
			t.Setenv("OAUTH_IDP_AUTHORIZATION_SERVERS", raw)
			_, err := oauthconfig.IdPAuthorizationServersFromEnv()
			require.Error(t, err)
		})
	}
}
