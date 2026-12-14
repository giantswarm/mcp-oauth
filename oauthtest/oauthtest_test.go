package oauthtest_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/oauthtest"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/server"
)

// call sends one request with bearer through Setup and ValidateToken and
// returns the status and the user the handler saw.
func call(t *testing.T, env map[string]string, bearer string) (int, *providers.UserInfo) {
	t.Helper()
	runtime, cleanup, err := oauthconfig.Setup(oauthtest.Settings(t, env))
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		_ = cleanup(ctx)
	})
	var user *providers.UserInfo
	h := runtime.Handler.ValidateToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ = handler.UserInfoFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, user
}

func TestForwardedIDToken(t *testing.T) {
	idp := oauthtest.New(t)

	code, user := call(t, idp.Env(), idp.IDToken(t, []string{oauthtest.ClientID}, nil))
	require.Equal(t, http.StatusNoContent, code)
	require.NotNil(t, user)
	assert.Equal(t, oauthtest.Subject, user.ID)
	assert.Equal(t, oauthtest.Email, user.Email)
	assert.Equal(t, idp.Issuer, user.Issuer)

	code, user = call(t, idp.Env(), idp.IDToken(t, []string{oauthtest.ClientID}, map[string]any{"email": "other@idp.test"}))
	require.Equal(t, http.StatusNoContent, code)
	assert.Equal(t, "other@idp.test", user.Email, "claims replace the profile")

	code, _ = call(t, idp.Env(), idp.IDToken(t, []string{"someone-else"}, nil))
	assert.Equal(t, http.StatusUnauthorized, code, "an untrusted audience is refused")

	code, _ = call(t, idp.Env(), idp.IDToken(t, []string{oauthtest.ClientID}, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}))
	assert.Equal(t, http.StatusUnauthorized, code, "an expired token is refused")

	code, _ = call(t, idp.Env(), "")
	assert.Equal(t, http.StatusUnauthorized, code)
}

func TestJWKSOnKeysHost(t *testing.T) {
	idp := oauthtest.New(t, oauthtest.WithJWKSOnKeysHost())
	token := idp.IDToken(t, []string{oauthtest.ClientID}, nil)

	code, _ := call(t, idp.Env(), token)
	require.Equal(t, http.StatusUnauthorized, code, "an unlisted private JWKS host is refused")

	env := idp.Env()
	env["OAUTH_ALLOW_PRIVATE_IP_JWKS_HOSTS"] = oauthtest.KeysHost
	code, user := call(t, env, token)
	require.Equal(t, http.StatusNoContent, code)
	assert.Equal(t, oauthtest.Email, user.Email)
}

func TestTrustedIssuer(t *testing.T) {
	idp := oauthtest.New(t)
	env := idp.Env()
	delete(env, "OAUTH_TRUSTED_AUDIENCES")
	env["OAUTH_TRUSTED_ISSUERS"] = idp.TrustedIssuers(t, []string{"api"},
		map[string]any{"allowPrivateIPJWKSHosts": []string{oauthtest.IssuerHost}})

	code, user := call(t, env, idp.AccessToken(t, []string{"api"}, nil))
	require.Equal(t, http.StatusNoContent, code)
	assert.Equal(t, oauthtest.Subject, user.ID)

	code, _ = call(t, env, idp.IDToken(t, []string{"api"}, nil))
	assert.Equal(t, http.StatusUnauthorized, code, "an entry accepts at+jwt only by default")
}

func TestSettingsUnsetsInheritedVariables(t *testing.T) {
	idp := oauthtest.New(t)
	t.Setenv("OAUTH_TRUSTED_ISSUERS", "not JSON")

	code, _ := call(t, idp.Env(), idp.IDToken(t, []string{oauthtest.ClientID}, nil))
	assert.Equal(t, http.StatusNoContent, code)
}

// TestIDJAG exchanges an ID-JAG for an access token at the token endpoint
// (draft-ietf-oauth-identity-assertion-authz-grant section 4.4) and calls the
// protected resource with it.
func TestIDJAG(t *testing.T) {
	idp := oauthtest.New(t)
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	const clientID = "https://client.test/metadata.json"
	documents, err := json.Marshal([]map[string]any{{
		"client_id":                             clientID,
		"client_name":                           "client",
		"grant_types":                           []string{server.GrantTypeJWTBearer},
		"token_endpoint_auth_methods_supported": []string{"private_key_jwt"},
		"token_endpoint_auth_signing_alg":       "ES256",
		"jwks":                                  jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: clientKey.Public(), KeyID: "client", Algorithm: "ES256", Use: "sig"}}},
	}})
	require.NoError(t, err)
	env := idp.Env()
	env["OAUTH_ACCESS_TOKEN_FORMAT"] = "jwt"
	env["OAUTH_PRE_REGISTERED_CLIENT_ID_METADATA_DOCUMENTS"] = string(documents)
	env["OAUTH_IDP_AUTHORIZATION_SERVERS"] = idp.IdPAuthorizationServers(t,
		map[string]any{"allowPrivateIPJWKSHosts": []string{oauthtest.IssuerHost}, "subjectClaim": "email"})
	settings := oauthtest.Settings(t, env)
	settings.ProtectedPaths = []string{"/mcp"}
	runtime, cleanup, err := oauthconfig.Setup(settings)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cleanup(context.WithoutCancel(t.Context())) })
	issuer := settings.Server.Issuer
	resource := issuer + "/mcp"

	var user *providers.UserInfo
	mux := http.NewServeMux()
	runtime.Handler.RegisterOAuthRoutes(mux, handler.OAuthRoutesOptions{MCPPath: "/mcp", IncludeMetadata: true})
	mux.Handle("/mcp", runtime.Handler.ValidateToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ = handler.UserInfoFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})))
	accessTokenRequest := func(grant string) *httptest.ResponseRecorder {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: clientKey},
			(&jose.SignerOptions{}).WithHeader("kid", "client").WithType("client-authentication+jwt"))
		require.NoError(t, err)
		now := time.Now()
		clientAssertion, err := jwt.Signed(signer).Claims(map[string]any{
			"iss": clientID, "sub": clientID, "aud": issuer,
			"jti": rand.Text(), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		}).Serialize()
		require.NoError(t, err)
		form := url.Values{
			"grant_type":            {server.GrantTypeJWTBearer},
			"assertion":             {grant},
			"client_assertion_type": {server.ClientAssertionTypeJWTBearer},
			"client_assertion":      {clientAssertion},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec := accessTokenRequest(idp.IDJAG(t, issuer, clientID, map[string]any{"resource": resource}))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	code := callMux(t, mux, body.AccessToken)
	require.Equal(t, http.StatusNoContent, code)
	require.NotNil(t, user)
	assert.Equal(t, oauthtest.Email, user.Email)
	assert.Equal(t, oauthtest.Email, user.ID)

	rec = accessTokenRequest(idp.IDJAG(t, "https://other.test", clientID, map[string]any{"resource": resource}))
	assert.Equal(t, http.StatusBadRequest, rec.Code, "an ID-JAG for another authorization server is refused")

	code = callMux(t, mux, idp.IDJAG(t, issuer, clientID, map[string]any{"resource": resource}))
	assert.Equal(t, http.StatusUnauthorized, code, "an ID-JAG is a grant, not an access token")

	code = callMux(t, mux, idp.AccessToken(t, []string{resource}, nil))
	assert.Equal(t, http.StatusUnauthorized, code, "an IdP Authorization Server is not a trusted issuer of bearer tokens")
}

func callMux(t *testing.T, mux http.Handler, bearer string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code
}
