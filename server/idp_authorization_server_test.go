package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

// newIdPAuthorizationServerHarness is newIDJAGHarness with the IdP listed
// through WithIdPAuthorizationServers instead of the trusted issuers.
func newIdPAuthorizationServerHarness(t *testing.T, idp IdPAuthorizationServer) *idJAGHarness {
	t.Helper()
	key := newTestECKey(t)
	jwksURL, jwksClient := serveStaticJWKS(t, key, idJAGTestKID)

	store := memory.New()
	t.Cleanup(func() { store.Stop() })

	logger, audit := captureLogger()
	srv, err := New(mock.NewProvider(), store, store, store, idJAGTestConfig(t), logger)
	require.NoError(t, err)
	srv.Auditor = security.NewAuditor(logger, true)

	idp.Issuer = idJAGTestIdP
	idp.JwksURL = jwksURL
	v, err := newOIDCValidatorWithClient([]TrustedIssuer{idp.trustedIssuer()}, jwksClient)
	require.NoError(t, err)
	srv.idPAuthorizationServerValidator = v

	h := &idJAGHarness{srv: srv, store: store, key: key, audit: audit}
	h.saveClient(t, ClientTypeConfidential, GrantTypeJWTBearer)
	return h
}

func TestExchangeIDJAG_IdPAuthorizationServer(t *testing.T) {
	h := newIdPAuthorizationServerHarness(t, IdPAuthorizationServer{})
	require.True(t, h.srv.AcceptsIDJAGs())

	claims, scope, err := h.exchange(t, h.sign(t, idJAGType, idJAGClaims()))
	require.NoError(t, err)
	require.Equal(t, "mcp", scope)
	require.Equal(t, idJAGTestSubject, claims["sub"])
	require.Equal(t, idJAGTestResource, claims["aud"])
}

func TestExchangeIDJAG_IdPAuthorizationServerPolicy(t *testing.T) {
	h := newIdPAuthorizationServerHarness(t, IdPAuthorizationServer{
		AllowedScopes: []string{"admin"},
		AllowedClaims: map[string]string{"email": "*@example.com"},
	})
	_, _, err := h.exchange(t, h.sign(t, idJAGType, idJAGClaims()))
	require.ErrorIs(t, err, ErrInvalidScope, "the ID-JAG's scope mcp is outside AllowedScopes")

	claims := idJAGClaims()
	claims["email"] = "user@other.example"
	_, _, err = h.exchange(t, h.sign(t, idJAGType, claims))
	require.ErrorIs(t, err, ErrInvalidGrant, "AllowedClaims applies")
}

func TestIdPAuthorizationServer_IsNotABearerIssuer(t *testing.T) {
	h := newIdPAuthorizationServerHarness(t, IdPAuthorizationServer{})
	bearer := h.sign(t, rfc9068TokenType, map[string]any{
		"iss": idJAGTestIdP, "sub": idJAGTestSubject, "aud": idJAGTestResource,
		"iat": idJAGClaims()["iat"], "exp": idJAGClaims()["exp"],
	})
	_, err := h.srv.AcceptTrustedIssuerToken(t.Context(), bearer)
	require.Error(t, err)
}

func TestNew_IdPAuthorizationServerRequirements(t *testing.T) {
	idps := WithIdPAuthorizationServers([]IdPAuthorizationServer{{Issuer: idJAGTestIdP, JwksURL: idJAGTestIdP + "/keys"}})
	for name, test := range map[string]struct {
		configure func(*Config)
		options   []Option
		want      string
	}{
		"opaque access tokens": {
			configure: func(c *Config) { c.AccessTokenFormat = "" },
			options:   []Option{idps},
			want:      "AccessTokenFormat=jwt",
		},
		"no authorization server": {
			configure: func(c *Config) { c.DisableAuthorizationServer = true },
			options:   []Option{idps},
			want:      "requires the authorization server",
		},
		"also a flagged trusted issuer": {
			configure: func(*Config) {},
			options: []Option{idps, WithTrustedIssuers([]TrustedIssuer{{
				Issuer: idJAGTestIdP, JwksURL: idJAGTestIdP + "/keys", IdPAuthorizationServer: true,
			}})},
			want: "remove the flag",
		},
		"no JWKS URL on a trusted issuer": {
			configure: func(*Config) {},
			options:   []Option{WithTrustedIssuers([]TrustedIssuer{{Issuer: idJAGTestIdP, IdPAuthorizationServer: true}})},
			want:      "non-empty JwksURL",
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := memory.New()
			t.Cleanup(func() { store.Stop() })
			config := idJAGTestConfig(t)
			test.configure(config)
			_, err := New(mock.NewProvider(), store, store, store, config, nil, test.options...)
			require.ErrorContains(t, err, test.want)
		})
	}
}

func TestNew_IdPAuthorizationServerDiscoversJWKS(t *testing.T) {
	store := memory.New()
	t.Cleanup(func() { store.Stop() })
	srv, err := New(mock.NewProvider(), store, store, store, idJAGTestConfig(t), nil,
		WithIdPAuthorizationServers([]IdPAuthorizationServer{{Issuer: idJAGTestIdP}}))
	require.NoError(t, err)
	require.Contains(t, srv.idPAuthorizationServerValidator.metadataClients, idJAGTestIdP)
}

func TestWithTrustedIssuers_LogsIdPAuthorizationServerDeprecation(t *testing.T) {
	store := memory.New()
	t.Cleanup(func() { store.Stop() })
	logger, logs := captureLogger()
	_, err := New(mock.NewProvider(), store, store, store, idJAGTestConfig(t), logger, WithTrustedIssuers([]TrustedIssuer{{
		Issuer: idJAGTestIdP, JwksURL: idJAGTestIdP + "/keys", IdPAuthorizationServer: true,
	}}))
	require.NoError(t, err)
	require.Contains(t, logs.String(), "DEPRECATED: TrustedIssuer.IdPAuthorizationServer")
}
