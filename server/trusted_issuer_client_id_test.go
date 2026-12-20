package server

import (
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/require"
)

func TestAcceptTrustedIssuerToken_ClientID(t *testing.T) {
	const (
		kid        = "client-id-key"
		idp        = "https://dex.example.com"
		kubernetes = "https://kubernetes.default.svc.cluster.local"
	)
	key := newTestECKey(t)
	jwksURL, jwksClient := serveStaticJWKS(t, key, kid)
	srv, _, _ := setupFlowTestServer(t)
	resourceID := srv.Config.GetResourceIdentifier()
	validator, err := newOIDCValidatorWithClient([]TrustedIssuer{
		{
			Issuer: idp, JwksURL: jwksURL, AllowedAudiences: []string{"portal", resourceID},
			AllowPrivateIPJWKS: true, AcceptedTypHeaders: []string{"", "JWT"}, OpenIDProvider: true,
		},
		{
			Issuer: kubernetes, JwksURL: jwksURL, AllowedAudiences: []string{resourceID},
			AllowPrivateIPJWKS: true, AcceptedTypHeaders: []string{""},
		},
	}, jwksClient)
	require.NoError(t, err)
	srv.trustedIssuerValidator = validator

	tests := map[string]struct {
		issuer string
		typ    string
		claims map[string]any
		want   string
	}{
		"ID token names its client in its sole audience": {
			issuer: idp, typ: "JWT", claims: map[string]any{"aud": "portal"}, want: "portal",
		},
		"the OpenID Provider's resource audience does not name a client": {
			issuer: idp, typ: "JWT", claims: map[string]any{"aud": resourceID}, want: "",
		},
		"ID token with azp": {
			issuer: idp, typ: "JWT", claims: map[string]any{"aud": []string{"portal", resourceID}, "azp": "portal"}, want: "portal",
		},
		"ID token with several audiences and no azp names no client": {
			issuer: idp, typ: "JWT", claims: map[string]any{"aud": []string{"portal", resourceID}}, want: "",
		},
		"client_id wins": {
			issuer: idp, typ: "JWT", claims: map[string]any{"aud": "portal", "azp": "other", "client_id": "cli"}, want: "cli",
		},
		"another issuer's sole audience is a resource, not a client": {
			issuer: kubernetes, claims: map[string]any{"aud": resourceID}, want: "",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			claims := map[string]any{
				"iss": test.issuer,
				"sub": "jane",
				"iat": time.Now().Unix(),
				"exp": time.Now().Add(time.Hour).Unix(),
			}
			for k, v := range test.claims {
				claims[k] = v
			}
			token := signClaims(t, key, kid, test.typ, claims)
			acceptance, err := srv.AcceptTrustedIssuerToken(t.Context(), token)
			require.NoError(t, err)
			require.Equal(t, test.want, acceptance.UserInfo.ClientID)
			user, err := srv.validateTrustedIssuerJWT(t.Context(), token)
			require.NoError(t, err)
			require.Equal(t, test.want, user.ClientID)
		})
	}
}

func signClaims(t *testing.T, key any, kid, typ string, claims map[string]any) string {
	t.Helper()
	options := (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), kid)
	if typ != "" {
		options = options.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, options)
	require.NoError(t, err)
	token, err := josejwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}
