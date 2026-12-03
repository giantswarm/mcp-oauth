package oauthtest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/giantswarm/mcp-oauth/handler"
	"github.com/giantswarm/mcp-oauth/oauthconfig"
	"github.com/giantswarm/mcp-oauth/oauthtest"
	"github.com/giantswarm/mcp-oauth/providers"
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
