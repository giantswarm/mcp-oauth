package connect_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage/memory"
	"github.com/giantswarm/mcp-oauth/thirdparty"
	"github.com/giantswarm/mcp-oauth/thirdparty/connect"
)

// fakeAuthorizationServer is a third-party authorization server whose
// authorization endpoint is below authorize.
type fakeAuthorizationServer struct {
	authorize string
	issuer    string
	exchanged atomic.Int32
}

func (s *fakeAuthorizationServer) provider() *mock.Provider {
	p := mock.NewProvider()
	p.AuthorizationURLFunc = func(state, codeChallenge, method string, _ []string, _ *providers.AuthorizationURLOptions) string {
		return s.authorize + "?" + url.Values{"state": {state}, "code_challenge": {codeChallenge}, "code_challenge_method": {method}}.Encode()
	}
	p.ExchangeCodeFunc = func(context.Context, string, string) (*oauth2.Token, error) {
		s.exchanged.Add(1)
		return &oauth2.Token{AccessToken: "access", RefreshToken: "refresh", Expiry: time.Now().Add(time.Hour)}, nil
	}
	p.ValidateTokenFunc = func(context.Context, string) (*providers.UserInfo, error) {
		return &providers.UserInfo{ID: "1234"}, nil
	}
	if s.issuer != "" {
		p.AuthorizationServerMetadataFunc = func() oidc.DiscoveryDocument {
			return oidc.DiscoveryDocument{Issuer: s.issuer, AuthorizationResponseIssParameterSupported: true}
		}
	}
	return p
}

// issuerFlow is a server serving its connect flow below its issuer, with a
// GitHub and a GitLab client registration.
type issuerFlow struct {
	issuer   string
	flow     *connect.Flow
	grants   *thirdparty.Grants
	mux      *http.ServeMux
	identity *fakeIdentity
	github   *fakeAuthorizationServer
	gitlab   *fakeAuthorizationServer
}

// newIssuerFlow builds the flow below issuer. GitHub's authorization server
// metadata has githubIssuer and sets authorization_response_iss_parameter_supported
// when githubIssuer is set; a registrationIssuer sets the deprecated
// ClientRegistration.Issuer instead.
func newIssuerFlow(t *testing.T, issuer, githubIssuer string) *issuerFlow {
	t.Helper()
	return newIssuerFlowWith(t, issuer, githubIssuer, "")
}

func newIssuerFlowWith(t *testing.T, issuer, githubIssuer, registrationIssuer string) *issuerFlow {
	t.Helper()
	root, err := security.GenerateKey()
	require.NoError(t, err)
	ring := func(derive func([]byte) (security.Key, error)) security.KeyRing {
		key, err := derive(root)
		require.NoError(t, err)
		r, err := security.NewKeyRing(key)
		require.NoError(t, err)
		return r
	}
	u, err := url.Parse(issuer)
	require.NoError(t, err)
	f := &issuerFlow{
		issuer:   strings.TrimRight(issuer, "/"),
		identity: &fakeIdentity{signedIn: owner},
		github:   &fakeAuthorizationServer{authorize: "https://github.example/login/oauth/authorize", issuer: githubIssuer},
		gitlab:   &fakeAuthorizationServer{authorize: "https://gitlab.example/oauth/authorize"},
		mux:      http.NewServeMux(),
	}
	f.flow, err = connect.New(connect.Config{Issuer: u, ResourceName: "skill-manager", Identity: f.identity, KeyRing: ring(security.ThirdPartyConnectKey)})
	require.NoError(t, err)
	store := memory.New()
	t.Cleanup(store.Stop)
	f.grants, err = thirdparty.NewGrants(thirdparty.GrantsConfig{
		Store:   store.ThirdPartyGrantStore(),
		KeyRing: ring(security.ThirdPartyGrantKey),
		ClientRegistrations: []thirdparty.ClientRegistration{
			{Name: "github", Provider: f.github.provider(), DisplayName: "GitHub", Issuer: registrationIssuer},
			{Name: "gitlab", Provider: f.gitlab.provider(), DisplayName: "GitLab"},
		},
		ConnectURL: f.flow.URL,
	})
	require.NoError(t, err)
	require.NoError(t, f.flow.Handle(f.mux, f.grants))
	return f
}

func (f *issuerFlow) link(t *testing.T, client string) string {
	t.Helper()
	_, err := f.grants.Token(t.Context(), thirdparty.GrantKey{Owner: owner, Client: client})
	var required *thirdparty.AuthorizationRequiredError
	require.ErrorAs(t, err, &required)
	return required.ConnectURL
}

// toAuthorization opens client's link, signs in, confirms and returns the
// authorization request the browser is sent to.
func (f *issuerFlow) toAuthorization(t *testing.T, b *browser, client string) *url.URL {
	t.Helper()
	rec := b.do(f.mux, httptest.NewRequest(http.MethodGet, f.link(t, client), nil))
	require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
	back := f.issuer + "/connect/" + client + "?" + url.Values{"code": {"identity-code"}, "state": {f.identity.state}}.Encode()
	page := b.do(f.mux, httptest.NewRequest(http.MethodGet, back, nil))
	require.Equal(t, http.StatusOK, page.Code, page.Body.String())
	self, err := url.Parse(f.issuer + "/connect/" + client)
	require.NoError(t, err)
	require.Contains(t, page.Body.String(), `action="`+self.EscapedPath()+`"`, "the confirmation posts back to the registration's connect URL")

	form := url.Values{"decision": {"continue"}}
	for _, m := range hiddenField.FindAllStringSubmatch(page.Body.String(), -1) {
		form.Set(m[1], m[2])
	}
	req := httptest.NewRequest(http.MethodPost, self.String(), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", self.Scheme+"://"+self.Host)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = b.do(f.mux, req)
	require.Equal(t, http.StatusSeeOther, rec.Code, rec.Body.String())
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	return location
}

func (f *issuerFlow) callback(b *browser, at string, response url.Values) *httptest.ResponseRecorder {
	return b.do(f.mux, httptest.NewRequest(http.MethodGet, f.issuer+"/connect/"+at+"/callback?"+response.Encode(), nil))
}

func TestNew_RefusesAConnectURLItCannotServe(t *testing.T) {
	identity := &fakeIdentity{}
	root, err := security.GenerateKey()
	require.NoError(t, err)
	key, err := security.ThirdPartyConnectKey(root)
	require.NoError(t, err)
	keyRing, err := security.NewKeyRing(key)
	require.NoError(t, err)
	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		require.NoError(t, err)
		return u
	}
	pathless := parse("https://skill-manager.example.com")

	for name, config := range map[string]connect.Config{
		"rootless URL, as JoinPath on a pathless issuer builds it": {URL: pathless.JoinPath("connect/github")},
		"URL without a path":          {URL: pathless},
		"both an issuer and a URL":    {Issuer: pathless, URL: parse(connectURL)},
		"neither an issuer nor a URL": {},
		"issuer with a query":         {Issuer: parse("https://skill-manager.example.com?a=b")},
		"issuer over http":            {Issuer: parse("http://skill-manager.example.com")},
	} {
		t.Run(name, func(t *testing.T) {
			config.ResourceName, config.Identity, config.KeyRing = "skill-manager", identity, keyRing
			_, err := connect.New(config)
			require.Error(t, err)
		})
	}

	legacy, err := connect.New(connect.Config{URL: parse(connectURL), ResourceName: "skill-manager", Identity: identity, KeyRing: keyRing})
	require.NoError(t, err)
	_, err = legacy.RedirectURL("github")
	require.Error(t, err, "a flow built with a connect URL leaves each redirect URL to the caller")
	require.Error(t, legacy.Handle(http.NewServeMux(), nil))
}

func TestFlow_BuildsEachRegistrationsURLsBelowTheIssuer(t *testing.T) {
	for _, issuer := range []string{"https://skill-manager.example.com", "https://example.com/skill-manager/"} {
		t.Run(issuer, func(t *testing.T) {
			f := newIssuerFlow(t, issuer, "")
			redirect, err := f.flow.RedirectURL("github")
			require.NoError(t, err)
			require.Equal(t, f.issuer+"/connect/github/callback", redirect)

			link, err := url.Parse(f.link(t, "gitlab"))
			require.NoError(t, err)
			require.Equal(t, strings.TrimPrefix(f.issuer, "https://"+link.Host)+"/connect/gitlab", link.EscapedPath())

			_, err = f.flow.RedirectURL("git/hub")
			require.Error(t, err, "a registration name is one path segment")
		})
	}
}

func TestHandle_ConnectsBelowAPathlessIssuer(t *testing.T) {
	f := newIssuerFlow(t, "https://skill-manager.example.com", "")
	b := newBrowser()

	location := f.toAuthorization(t, b, "github")
	require.Equal(t, "github.example", location.Host)

	rec := f.callback(b, "github", url.Values{"code": {"code"}, "state": {location.Query().Get("state")}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "GitHub is now connected to skill-manager")
	require.EqualValues(t, 1, f.github.exchanged.Load())
	require.Empty(t, b.cookies, "every flow cookie is cleared")
}

func TestHandle_RefusesALinkAtAnotherRegistrationsConnectURL(t *testing.T) {
	f := newIssuerFlow(t, "https://skill-manager.example.com", "")
	link, err := url.Parse(f.link(t, "github"))
	require.NoError(t, err)
	link.Path = "/connect/gitlab"

	rec := newBrowser().do(f.mux, httptest.NewRequest(http.MethodGet, link.String(), nil))

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Empty(t, f.identity.state, "no sign-in starts")
}

func TestHandle_UnknownRegistrationIsNotFound(t *testing.T) {
	f := newIssuerFlow(t, "https://skill-manager.example.com", "")
	for _, path := range []string{"/connect/bitbucket", "/connect/bitbucket/callback"} {
		rec := newBrowser().do(f.mux, httptest.NewRequest(http.MethodGet, f.issuer+path, nil))
		require.Equal(t, http.StatusNotFound, rec.Code, path)
	}
}

// A response to GitHub's authorization request that arrives at GitLab's
// redirection endpoint is the mix-up of RFC 9700 section 4.4: refused, and no
// code is exchanged at either authorization server.
func TestHandle_RefusesAnAuthorizationResponseAtAnotherRegistrationsEndpoint(t *testing.T) {
	f := newIssuerFlow(t, "https://skill-manager.example.com", "")
	b := newBrowser()
	location := f.toAuthorization(t, b, "github")

	rec := f.callback(b, "gitlab", url.Values{"code": {"code"}, "state": {location.Query().Get("state")}})

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "This authorization came back to the wrong address")
	require.Zero(t, f.github.exchanged.Load())
	require.Zero(t, f.gitlab.exchanged.Load())
}

func TestHandle_ChecksTheIssOfAnAuthorizationServerThatReturnsIt(t *testing.T) {
	const githubIssuer = "https://github.example"
	for name, tc := range map[string]struct {
		response url.Values
		status   int
	}{
		"missing iss":               {url.Values{"code": {"code"}}, http.StatusBadRequest},
		"another issuer":            {url.Values{"code": {"code"}, "iss": {"https://attacker.example"}}, http.StatusBadRequest},
		"error from another issuer": {url.Values{"error": {"access_denied"}, "iss": {"https://attacker.example"}}, http.StatusBadRequest},
		"the registration's issuer": {url.Values{"code": {"code"}, "iss": {githubIssuer}}, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			f := newIssuerFlow(t, "https://skill-manager.example.com", githubIssuer)
			b := newBrowser()
			location := f.toAuthorization(t, b, "github")
			tc.response.Set("state", location.Query().Get("state"))

			rec := f.callback(b, "github", tc.response)

			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			if tc.status != http.StatusOK {
				require.Contains(t, rec.Body.String(), "This authorization did not come from GitHub")
				require.Zero(t, f.github.exchanged.Load())
				return
			}
			require.EqualValues(t, 1, f.github.exchanged.Load())
		})
	}
}

// The deprecated ClientRegistration.Issuer still sets the issuer iss must
// carry, for a provider that does not report its authorization server's
// metadata.
func TestHandle_ChecksTheIssOfTheDeprecatedRegistrationIssuer(t *testing.T) {
	f := newIssuerFlowWith(t, "https://skill-manager.example.com", "", "https://github.example")
	b := newBrowser()
	location := f.toAuthorization(t, b, "github")

	rec := f.callback(b, "github", url.Values{"code": {"code"}, "state": {location.Query().Get("state")}})

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Zero(t, f.github.exchanged.Load())
}

// An authorization server whose metadata does not set
// authorization_response_iss_parameter_supported is not asked for iss.
func TestHandle_AuthorizationServerThatDoesNotReturnIssNeedsNoIss(t *testing.T) {
	f := newIssuerFlow(t, "https://skill-manager.example.com", "")
	b := newBrowser()
	location := f.toAuthorization(t, b, "gitlab")

	rec := f.callback(b, "gitlab", url.Values{"code": {"code"}, "state": {location.Query().Get("state")}})

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.EqualValues(t, 1, f.gitlab.exchanged.Load())
}
