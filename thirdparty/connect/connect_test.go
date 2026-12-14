package connect_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage/memory"
	"github.com/giantswarm/mcp-oauth/thirdparty"
	"github.com/giantswarm/mcp-oauth/thirdparty/connect"
)

const (
	connectURL     = "https://skill-manager.example.com/connect"
	serverOrigin   = "https://skill-manager.example.com"
	authorizeURL   = "https://github.example/login/oauth/authorize"
	registration   = "github"
	identityIssuer = "https://dex.example.com"
)

var owner = providers.SubjectIdentifier{Issuer: identityIssuer, Subject: "CgVqYW5lEgVsb2NhbA"}

type fakeIdentity struct {
	signedIn  providers.SubjectIdentifier
	state     string
	challenge string
}

func (f *fakeIdentity) StartIdentityFlow(_ context.Context, returnURL *url.URL, codeChallenge, clientState string, opts ...server.IdentityFlowOption) (string, error) {
	f.state, f.challenge = clientState, codeChallenge
	return "https://dex.example.com/auth?return=" + url.QueryEscape(returnURL.String()), nil
}

func (f *fakeIdentity) ExchangeIdentity(_ context.Context, code string, _ *url.URL, codeVerifier string) (providers.SubjectIdentifier, error) {
	if code != "identity-code" || oauth2.S256ChallengeFromVerifier(codeVerifier) != f.challenge {
		return providers.SubjectIdentifier{}, server.ErrInvalidIdentityCode
	}
	return f.signedIn, nil
}

type fakeGitHub struct {
	exchanged atomic.Int32
	revoked   atomic.Int32
	verifier  atomic.Value
}

func (g *fakeGitHub) provider() *mock.Provider {
	p := mock.NewProvider()
	p.AuthorizationURLFunc = func(state, codeChallenge, method string, _ []string, _ *providers.AuthorizationURLOptions) string {
		return authorizeURL + "?" + url.Values{"state": {state}, "code_challenge": {codeChallenge}, "code_challenge_method": {method}}.Encode()
	}
	p.ExchangeCodeFunc = func(_ context.Context, code, codeVerifier string) (*oauth2.Token, error) {
		g.exchanged.Add(1)
		g.verifier.Store(codeVerifier)
		return &oauth2.Token{AccessToken: "gh-access", RefreshToken: "gh-refresh", Expiry: time.Now().Add(time.Hour)}, nil
	}
	p.ValidateTokenFunc = func(context.Context, string) (*providers.UserInfo, error) {
		return &providers.UserInfo{ID: "1234"}, nil
	}
	p.RevokeTokenFunc = func(context.Context, string) error {
		g.revoked.Add(1)
		return nil
	}
	return p
}

type replica struct {
	flow   *connect.Flow
	grants *thirdparty.Grants
}

func newReplicas(t *testing.T, identity connect.IdentityVerifier, github *fakeGitHub, count int) []replica {
	t.Helper()
	return newReplicasNotifying(t, identity, github, count, nil)
}

func newReplicasNotifying(t *testing.T, identity connect.IdentityVerifier, github *fakeGitHub, count int, onGrantSaved func(context.Context, thirdparty.GrantKey)) []replica {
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
	connectRing := ring(security.ThirdPartyConnectKey)
	grantRing := ring(security.ThirdPartyGrantKey)
	store := memory.New()
	t.Cleanup(store.Stop)
	u, err := url.Parse(connectURL)
	require.NoError(t, err)

	replicas := make([]replica, count)
	for i := range replicas {
		flow, err := connect.New(connect.Config{
			URL: u, ResourceName: "skill-manager", Identity: identity, KeyRing: connectRing, OnGrantSaved: onGrantSaved,
		})
		require.NoError(t, err)
		grants, err := thirdparty.NewGrants(thirdparty.GrantsConfig{
			Store:   store.ThirdPartyGrantStore(),
			KeyRing: grantRing,
			ClientRegistrations: []thirdparty.ClientRegistration{
				{Name: registration, Provider: github.provider(), DisplayName: "GitHub"},
			},
			ConnectURL: flow.URL,
		})
		require.NoError(t, err)
		replicas[i] = replica{flow: flow, grants: grants}
	}
	return replicas
}

type browser struct {
	cookies map[string]*http.Cookie
}

func newBrowser() *browser { return &browser{cookies: map[string]*http.Cookie{}} }

func (b *browser) do(handler http.Handler, r *http.Request) *httptest.ResponseRecorder {
	for _, c := range b.cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, r)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
			continue
		}
		b.cookies[c.Name] = c
	}
	return rec
}

func key() thirdparty.GrantKey { return thirdparty.GrantKey{Owner: owner, Client: registration} }

func connectLink(t *testing.T, grants *thirdparty.Grants) string {
	t.Helper()
	_, err := grants.Token(t.Context(), key())
	var required *thirdparty.AuthorizationRequiredError
	require.ErrorAs(t, err, &required)
	require.True(t, strings.HasPrefix(required.ConnectURL, connectURL+"?link="))
	return required.ConnectURL
}

// signIn opens the link and comes back from the identity sign-in, returning
// the confirmation page.
func signIn(t *testing.T, b *browser, identity *fakeIdentity, first, second replica) *httptest.ResponseRecorder {
	t.Helper()
	rec := b.do(first.flow.Handler(first.grants), httptest.NewRequest(http.MethodGet, connectLink(t, first.grants), nil))
	require.Equal(t, http.StatusFound, rec.Code)
	require.True(t, strings.HasPrefix(rec.Header().Get("Location"), "https://dex.example.com/auth"))
	for _, c := range rec.Result().Cookies() {
		require.True(t, strings.HasPrefix(c.Name, "__Host-"))
		require.True(t, c.Secure)
		require.True(t, c.HttpOnly)
		require.Equal(t, http.SameSiteLaxMode, c.SameSite)
	}
	back := connectURL + "?" + url.Values{"code": {"identity-code"}, "state": {identity.state}}.Encode()
	return b.do(second.flow.Handler(second.grants), httptest.NewRequest(http.MethodGet, back, nil))
}

var hiddenField = regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`)

func confirm(b *browser, r replica, page *httptest.ResponseRecorder, decision string) *httptest.ResponseRecorder {
	form := url.Values{"decision": {decision}}
	for _, m := range hiddenField.FindAllStringSubmatch(page.Body.String(), -1) {
		form.Set(m[1], m[2])
	}
	req := httptest.NewRequest(http.MethodPost, connectURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", serverOrigin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return b.do(r.flow.Handler(r.grants), req)
}

func TestConnect_StoresTheGrantAcrossReplicasAndRevokes(t *testing.T) {
	identity := &fakeIdentity{signedIn: owner}
	github := &fakeGitHub{}
	replicas := newReplicas(t, identity, github, 2)
	first, second := replicas[0], replicas[1]
	b := newBrowser()

	page := signIn(t, b, identity, first, second)
	require.Equal(t, http.StatusOK, page.Code)
	require.Contains(t, page.Body.String(), "<h1>Connect GitHub to skill-manager?</h1>")
	require.Contains(t, page.Body.String(), "skill-manager will use your GitHub account on your behalf.")
	require.Contains(t, page.Body.String(), "Only continue if you started this from skill-manager yourself.")
	require.Contains(t, page.Header().Get("Content-Security-Policy"), "form-action 'self' https://github.example;")

	rec := confirm(b, first, page, "continue")
	require.Equal(t, http.StatusSeeOther, rec.Code)
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "github.example", location.Host)
	require.Equal(t, "S256", location.Query().Get("code_challenge_method"))

	redirect := "https://skill-manager.example.com/connect/callback?" + url.Values{
		"code": {"gh-code"}, "state": {location.Query().Get("state")},
	}.Encode()
	rec = b.do(second.flow.RedirectionHandler(second.grants), httptest.NewRequest(http.MethodGet, redirect, nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "GitHub is now connected to skill-manager")
	require.EqualValues(t, 1, github.exchanged.Load())
	require.Equal(t, location.Query().Get("code_challenge"), oauth2.S256ChallengeFromVerifier(github.verifier.Load().(string)))
	require.Empty(t, b.cookies, "every flow cookie is cleared")

	token, err := first.grants.Token(t.Context(), key())
	require.NoError(t, err)
	require.Equal(t, "gh-access", token.AccessToken)

	require.NoError(t, second.grants.Revoke(t.Context(), key()))
	require.EqualValues(t, 1, github.revoked.Load())
	_, err = first.grants.Token(t.Context(), key())
	var required *thirdparty.AuthorizationRequiredError
	require.ErrorAs(t, err, &required)
	require.NoError(t, first.grants.Revoke(t.Context(), key()), "revoking a missing grant is not an error")
	require.EqualValues(t, 1, github.revoked.Load())
}

func TestConnect_RefusesAnotherPersonSigningIn(t *testing.T) {
	identity := &fakeIdentity{signedIn: providers.SubjectIdentifier{Issuer: identityIssuer, Subject: "someone-else"}}
	replicas := newReplicas(t, identity, &fakeGitHub{}, 1)

	page := signIn(t, newBrowser(), identity, replicas[0], replicas[0])

	require.Equal(t, http.StatusForbidden, page.Code)
	require.NotContains(t, page.Body.String(), "<form")
}

func TestConnect_CancelConnectsNothing(t *testing.T) {
	identity := &fakeIdentity{signedIn: owner}
	github := &fakeGitHub{}
	r := newReplicas(t, identity, github, 1)[0]
	b := newBrowser()

	rec := confirm(b, r, signIn(t, b, identity, r, r), "cancel")

	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "GitHub was not connected to skill-manager")
	require.Empty(t, rec.Header().Get("Location"))
	require.Zero(t, github.exchanged.Load())
}

func TestConnect_RefusesAConfirmationFromAnotherBrowser(t *testing.T) {
	identity := &fakeIdentity{signedIn: owner}
	r := newReplicas(t, identity, &fakeGitHub{}, 1)[0]
	page := signIn(t, newBrowser(), identity, r, r)
	require.Equal(t, http.StatusOK, page.Code)

	rec := confirm(newBrowser(), r, page, "continue")

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Empty(t, rec.Header().Get("Location"))
}

func TestConnect_RefusesAForgedConfirmationToken(t *testing.T) {
	identity := &fakeIdentity{signedIn: owner}
	r := newReplicas(t, identity, &fakeGitHub{}, 1)[0]
	b := newBrowser()
	page := signIn(t, b, identity, r, r)
	forged := httptest.NewRecorder()
	forged.Body.WriteString(regexp.MustCompile(`name="token" value="[^"]*"`).ReplaceAllString(page.Body.String(), `name="token" value="forged"`))

	rec := confirm(b, r, forged, "continue")

	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestConnect_RefusesATamperedLink(t *testing.T) {
	identity := &fakeIdentity{signedIn: owner}
	r := newReplicas(t, identity, &fakeGitHub{}, 1)[0]
	link := connectLink(t, r.grants)

	rec := newBrowser().do(r.flow.Handler(r.grants), httptest.NewRequest(http.MethodGet, link[:len(link)-2]+"AA", nil))

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Empty(t, identity.state, "no sign-in starts")
}

func TestConnect_RefusesAnExpiredLink(t *testing.T) {
	identity := &fakeIdentity{signedIn: owner}
	r := newReplicas(t, identity, &fakeGitHub{}, 1)[0]
	synctest.Test(t, func(t *testing.T) {
		link, err := r.flow.URL(key())
		require.NoError(t, err)

		time.Sleep(10*time.Minute + time.Second)
		rec := newBrowser().do(r.flow.Handler(r.grants), httptest.NewRequest(http.MethodGet, link, nil))

		require.Equal(t, http.StatusBadRequest, rec.Code)
		require.Contains(t, rec.Body.String(), "expired")
	})
}

func TestConnect_RefusesARedirectionWithoutItsCookie(t *testing.T) {
	github := &fakeGitHub{}
	r := newReplicas(t, &fakeIdentity{signedIn: owner}, github, 1)[0]

	rec := newBrowser().do(r.flow.RedirectionHandler(r.grants),
		httptest.NewRequest(http.MethodGet, "https://skill-manager.example.com/connect/callback?code=c&state=s", nil))

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Zero(t, github.exchanged.Load())
}

func TestNew_RefusesAnInsecureConnectURL(t *testing.T) {
	u, err := url.Parse("http://skill-manager.example.com/connect")
	require.NoError(t, err)

	_, err = connect.New(connect.Config{URL: u, ResourceName: "skill-manager", Identity: &fakeIdentity{}})

	require.ErrorContains(t, err, "https")
}

func TestNew_RequiresAResourceName(t *testing.T) {
	u, err := url.Parse(connectURL)
	require.NoError(t, err)

	for _, name := range []string{"", "  ", "skill\nmanager"} {
		_, err := connect.New(connect.Config{URL: u, ResourceName: name, Identity: &fakeIdentity{}})

		require.ErrorContains(t, err, "resource name", "resource name %q", name)
	}
}

func TestConnect_CallsOnGrantSavedOnceTheGrantIsSaved(t *testing.T) {
	identity := &fakeIdentity{signedIn: owner}
	var saved []thirdparty.GrantKey
	var replicas []replica
	onGrantSaved := func(ctx context.Context, k thirdparty.GrantKey) {
		_, err := replicas[0].grants.Token(ctx, k)
		require.NoError(t, err, "the grant is saved before the handler runs")
		saved = append(saved, k)
	}
	replicas = newReplicasNotifying(t, identity, &fakeGitHub{}, 1, onGrantSaved)
	r := replicas[0]
	b := newBrowser()

	rec := confirm(b, r, signIn(t, b, identity, r, r), "continue")
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	redirect := connectURL + "/callback?" + url.Values{"code": {"gh-code"}, "state": {location.Query().Get("state")}}.Encode()
	rec = b.do(r.flow.RedirectionHandler(r.grants), httptest.NewRequest(http.MethodGet, redirect, nil))

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, []thirdparty.GrantKey{key()}, saved)
}

func TestConnect_CallsNoOnGrantSavedWithoutAGrant(t *testing.T) {
	testCases := []struct {
		name     string
		decision string
		response url.Values
	}{
		{name: "cancelled", decision: "cancel"},
		{name: "refused at the third party", decision: "continue", response: url.Values{"error": {"access_denied"}}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			identity := &fakeIdentity{signedIn: owner}
			called := false
			r := newReplicasNotifying(t, identity, &fakeGitHub{}, 1, func(context.Context, thirdparty.GrantKey) { called = true })[0]
			b := newBrowser()

			rec := confirm(b, r, signIn(t, b, identity, r, r), tc.decision)
			if tc.response != nil {
				location, err := url.Parse(rec.Header().Get("Location"))
				require.NoError(t, err)
				tc.response.Set("state", location.Query().Get("state"))
				rec = b.do(r.flow.RedirectionHandler(r.grants), httptest.NewRequest(http.MethodGet, connectURL+"/callback?"+tc.response.Encode(), nil))
				require.Equal(t, http.StatusBadRequest, rec.Code)
			}

			require.False(t, called)
		})
	}
}

func TestConnect_RefusesARegistrationThisReplicaDoesNotKnow(t *testing.T) {
	testCases := []struct {
		name string
		step func(t *testing.T, b *browser, identity *fakeIdentity, known, unknown replica) *httptest.ResponseRecorder
	}{
		{
			name: "return from the identity sign-in",
			step: func(t *testing.T, b *browser, identity *fakeIdentity, known, unknown replica) *httptest.ResponseRecorder {
				return signIn(t, b, identity, known, unknown)
			},
		},
		{
			name: "confirmation",
			step: func(t *testing.T, b *browser, identity *fakeIdentity, known, unknown replica) *httptest.ResponseRecorder {
				return confirm(b, unknown, signIn(t, b, identity, known, known), "continue")
			},
		},
		{
			name: "redirection endpoint",
			step: func(t *testing.T, b *browser, identity *fakeIdentity, known, unknown replica) *httptest.ResponseRecorder {
				rec := confirm(b, known, signIn(t, b, identity, known, known), "continue")
				location, err := url.Parse(rec.Header().Get("Location"))
				require.NoError(t, err)
				redirect := connectURL + "/callback?" + url.Values{"code": {"gh-code"}, "state": {location.Query().Get("state")}}.Encode()
				return b.do(unknown.flow.RedirectionHandler(unknown.grants), httptest.NewRequest(http.MethodGet, redirect, nil))
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			identity := &fakeIdentity{signedIn: owner}
			github := &fakeGitHub{}
			known := newReplicas(t, identity, github, 1)[0]
			unknown := replica{flow: known.flow, grants: gitLabOnlyGrants(t, known.flow)}
			b := newBrowser()

			page := tc.step(t, b, identity, known, unknown)

			require.Equal(t, http.StatusBadRequest, page.Code)
			require.Contains(t, page.Body.String(), "This connect link is not valid")
			require.NotContains(t, page.Body.String(), "<form")
			require.Empty(t, page.Header().Get("Location"))
			require.Empty(t, b.cookies, "every flow cookie is cleared")
			require.Zero(t, github.exchanged.Load())
		})
	}
}

// gitLabOnlyGrants is a replica's grants after a configuration change that
// removed the github client registration.
func gitLabOnlyGrants(t *testing.T, flow *connect.Flow) *thirdparty.Grants {
	t.Helper()
	root, err := security.GenerateKey()
	require.NoError(t, err)
	grantKey, err := security.ThirdPartyGrantKey(root)
	require.NoError(t, err)
	grantRing, err := security.NewKeyRing(grantKey)
	require.NoError(t, err)
	store := memory.New()
	t.Cleanup(store.Stop)
	grants, err := thirdparty.NewGrants(thirdparty.GrantsConfig{
		Store:               store.ThirdPartyGrantStore(),
		KeyRing:             grantRing,
		ClientRegistrations: []thirdparty.ClientRegistration{{Name: "gitlab", Provider: mock.NewProvider()}},
		ConnectURL:          flow.URL,
	})
	require.NoError(t, err)
	return grants
}
