// Package connect serves the browser flow in which a person authorizes a
// server at a third-party authorization server, such as GitHub: the connect
// URL that thirdparty.AuthorizationRequiredError carries, the identity check,
// the confirmation and the redirection endpoint (RFC 6749 section 3.1.2).
// Each step carries its state in a sealed cookie, so any replica serves it.
package connect

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/giantswarm/pagekit"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/seal"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/thirdparty"
	"github.com/giantswarm/mcp-oauth/thirdparty/internal/grantaudit"
)

// defaultLinkTTL bounds how long a connect link opens.
const defaultLinkTTL = 10 * time.Minute

// flowTTL bounds each browser leg of a connect flow, and the cookie that
// carries it.
const flowTTL = 10 * time.Minute

// maxCookieValue keeps a flow cookie under the 4096 bytes browsers store for
// a cookie, name and attributes included.
const maxCookieValue = 3000

const (
	identityCookieBase      = "__Host-mcp_oauth_connect_identity_"
	authorizationCookieBase = "__Host-mcp_oauth_connect_authorization_"
)

// Additional data of each sealed value: a value sealed for one use does not
// open as another, even under the same key.
var (
	linkAD                = []byte("mcp-oauth third-party connect link")
	identityCookieAD      = []byte("mcp-oauth third-party identity cookie")
	authorizationCookieAD = []byte("mcp-oauth third-party authorization cookie")
)

// IdentityVerifier proves who is in the browser: this server's own
// authorization server, *server.Server.
type IdentityVerifier interface {
	StartIdentityFlow(ctx context.Context, returnURL *url.URL, codeChallenge, clientState string, opts ...server.IdentityFlowOption) (string, error)
	ExchangeIdentity(ctx context.Context, code string, returnURL *url.URL, codeVerifier string) (providers.SubjectIdentifier, error)
}

// Config configures the connect flow of one server.
type Config struct {
	// Issuer is this server's own issuer, which the identity sign-in returns
	// to: an https URL without query or fragment. The flow serves each client
	// registration below it, at <Issuer>/connect/<registration> (the connect
	// URL) and <Issuer>/connect/<registration>/callback (its redirection
	// endpoint, RFC 6749 section 3.1.2). One redirection endpoint per
	// registration is the mix-up defense of RFC 9700 section 4.4.2: the flow
	// refuses an authorization response that arrives at another
	// registration's endpoint. Set Issuer or URL, not both.
	Issuer *url.URL
	// URL is where Handler is served, for every client registration. It must
	// be an https URL on the origin of Identity's issuer, with a path and
	// without query or fragment, since the identity sign-in returns to it.
	//
	// Deprecated: set Issuer, so the flow builds the connect URL and the
	// redirection endpoint of each registration, and serve them with
	// Flow.Handle.
	URL *url.URL
	// ResourceName names this server to people on the connect pages, such as
	// "skill-manager": the resource_name of its protected resource metadata
	// (RFC 9728 section 2). The confirmation asks whether to connect the
	// third party to it. Required.
	ResourceName string
	// Identity proves that the person in the browser is the grant's owner.
	Identity IdentityVerifier
	// KeyRing seals the link and the flow's cookies, each with its own
	// additional data. oauthconfig.NewThirdPartyConnectKeyRingFromEnv
	// derives it from the server's encryption key
	// (security.ThirdPartyConnectKey).
	KeyRing security.KeyRing
	// LinkTTL bounds how long a connect link opens. It defaults to 10
	// minutes.
	LinkTTL time.Duration
	// Auditor records connect_owner_mismatch and connect_cancelled.
	// Optional.
	Auditor *security.Auditor
	// OnGrantSaved is called with the grant's key once the redirection
	// endpoint has saved it, before the person sees the page that says so.
	// A cancelled or failed flow saves nothing and calls nothing. Optional.
	//
	// A server uses it to resume what waits on the grant. Under MCP
	// 2025-11-25 it sends notifications/elicitation/complete for each URL
	// mode elicitation it returned for key, to the client that elicitation
	// went to; under MCP 2026-07-28, which has no such notification, it wakes
	// a retried request that blocks until the interaction completes
	// (client/elicitation, URL mode flow). An A2A server continues the tasks
	// it moved to TASK_STATE_AUTH_REQUIRED for key (A2A section 7.6.1). It
	// runs on the replica that serves the redirection endpoint, which need not
	// hold that client's session, stream or request. Its context outlives the
	// browser's request, and the person waits on it, so keep it short.
	OnGrantSaved func(ctx context.Context, key thirdparty.GrantKey)
	// Logger receives what the pages do not show. It defaults to
	// slog.Default.
	Logger *slog.Logger
}

// Flow is the connect flow of one server. Build each provider with
// RedirectURL of its registration, pass URL as
// thirdparty.GrantsConfig.ConnectURL, then serve the flow with Handle.
type Flow struct {
	issuer       *url.URL
	url          *url.URL
	resourceName string
	identity     IdentityVerifier
	ring         security.KeyRing
	linkTTL      time.Duration
	auditor      *security.Auditor
	onGrantSaved func(ctx context.Context, key thirdparty.GrantKey)
	logger       *slog.Logger
}

// New returns the connect flow for config.
func New(config Config) (*Flow, error) {
	issuer, err := flowIssuer(config)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(config.ResourceName) == "" || strings.ContainsFunc(config.ResourceName, unicode.IsControl) {
		return nil, errors.New("connect: a resource name without control characters is required to connect")
	}
	if config.Identity == nil {
		return nil, errors.New("connect: an identity verifier is required to connect")
	}
	if config.KeyRing == nil {
		return nil, errors.New("connect: a key ring is required to connect")
	}
	if _, err := config.KeyRing.AEAD(config.KeyRing.ActiveKID()); err != nil {
		return nil, fmt.Errorf("connect: key ring has no active key: %w", err)
	}
	ttl := config.LinkTTL
	if ttl <= 0 {
		ttl = defaultLinkTTL
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Flow{issuer: issuer, url: config.URL, resourceName: config.ResourceName, identity: config.Identity, ring: config.KeyRing, linkTTL: ttl, auditor: config.Auditor, onGrantSaved: config.OnGrantSaved, logger: logger}, nil
}

// flowIssuer checks where config serves the flow: the issuer it returns,
// without a trailing slash, or nil for the deprecated Config.URL.
func flowIssuer(config Config) (*url.URL, error) {
	switch {
	case config.Issuer != nil && config.URL != nil:
		return nil, errors.New("connect: set the issuer or the connect URL, not both")
	case config.Issuer != nil:
		if !isHTTPSBase(config.Issuer) || (config.Issuer.Path != "" && !strings.HasPrefix(config.Issuer.Path, "/")) {
			return nil, errors.New("connect: the issuer must be an https URL without query or fragment")
		}
		u := *config.Issuer
		u.Path = strings.TrimRight(u.Path, "/")
		u.RawPath = ""
		return &u, nil
	case config.URL != nil:
		if !isHTTPSBase(config.URL) || !strings.HasPrefix(config.URL.EscapedPath(), "/") {
			return nil, errors.New("connect: the connect URL must be an https URL with a path that starts with a slash, without query or fragment")
		}
		return nil, nil
	default:
		return nil, errors.New("connect: the issuer is required to connect")
	}
}

func isHTTPSBase(u *url.URL) bool {
	return u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == ""
}

// registrationPath matches the client registration names the flow serves: one
// path segment.
var registrationPath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// connectURL is where the flow serves registration's connect URL: below the
// issuer, or Config.URL for every registration.
func (c *Flow) connectURL(registration string) (*url.URL, error) {
	if c.issuer == nil {
		return c.url, nil
	}
	if !registrationPath.MatchString(registration) {
		return nil, fmt.Errorf("connect: client registration %q is not one path segment", registration)
	}
	u := *c.issuer
	u.Path += "/connect/" + registration
	return &u, nil
}

// RedirectURL returns the redirection endpoint (RFC 6749 section 3.1.2) of
// registration: <Issuer>/connect/<registration>/callback. Build the
// registration's provider with it and register it at the third party, such
// as a GitHub App's callback URL.
func (c *Flow) RedirectURL(registration string) (string, error) {
	if c.issuer == nil {
		return "", errors.New("connect: the flow was built with a connect URL; each provider's redirect URL is the caller's")
	}
	u, err := c.connectURL(registration)
	if err != nil {
		return "", err
	}
	return u.JoinPath("callback").String(), nil
}

// Handle serves the flow on mux below the issuer: the connect URL of each of
// grants' client registrations and its redirection endpoint. A request for a
// registration grants does not have is 404.
func (c *Flow) Handle(mux *http.ServeMux, grants *thirdparty.Grants) error {
	if c.issuer == nil {
		return errors.New("connect: the flow was built with a connect URL; serve Handler and RedirectionHandler")
	}
	base := c.issuer.EscapedPath() + "/connect/{registration}"
	mux.Handle(base, c.registrationHandler(grants, c.connectHandler))
	mux.Handle(base+"/callback", c.registrationHandler(grants, c.redirectionHandler))
	return nil
}

// registrationHandler resolves the request's client registration from its
// path and passes it, with its connect URL, to next. Both are built from the
// configured registration, not from the request.
func (c *Flow) registrationHandler(grants *thirdparty.Grants, next func(*thirdparty.Grants, string, *url.URL) http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientRegistration, ok := grants.Registration(r.PathValue("registration"))
		if !ok {
			renderFailure(w, http.StatusNotFound, "This connect link is not valid", "")
			return
		}
		self, err := c.connectURL(clientRegistration.Name)
		if err != nil {
			renderFailure(w, http.StatusNotFound, "This connect link is not valid", "")
			return
		}
		next(grants, clientRegistration.Name, self).ServeHTTP(w, r)
	})
}

type connectLink struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
	Client  string `json:"cli"`
	Expiry  int64  `json:"exp"`
}

func (l connectLink) key() thirdparty.GrantKey {
	return thirdparty.GrantKey{Owner: providers.SubjectIdentifier{Issuer: l.Issuer, Subject: l.Subject}, Client: l.Client}
}

// identityFlow is the identity sign-in's cookie. Once the identity is proven
// it also carries the confirmation's anti-forgery token and the state and
// PKCE verifier of the authorization request that Continue sends.
type identityFlow struct {
	Link                  connectLink `json:"link"`
	State                 string      `json:"st"`
	Verifier              string      `json:"cv"`
	Token                 string      `json:"tok,omitempty"`
	AuthorizationState    string      `json:"ast,omitempty"`
	AuthorizationVerifier string      `json:"acv,omitempty"`
	Expiry                int64       `json:"exp"`
}

// authorizationFlow is the third-party authorization's cookie.
type authorizationFlow struct {
	Link     connectLink `json:"link"`
	State    string      `json:"st"`
	Verifier string      `json:"cv"`
	Expiry   int64       `json:"exp"`
}

// URL returns the connect URL for key: a link that opens the flow for that
// owner and client registration until Config.LinkTTL passes.
func (c *Flow) URL(key thirdparty.GrantKey) (string, error) {
	if err := key.Validate(); err != nil {
		return "", err
	}
	self, err := c.connectURL(key.Client)
	if err != nil {
		return "", err
	}
	link := connectLink{
		Issuer: key.Owner.Issuer, Subject: key.Owner.Subject, Client: key.Client,
		Expiry: time.Now().Add(c.linkTTL).Unix(),
	}
	sealed, err := sealJSON(c.ring, linkAD, link)
	if err != nil {
		return "", err
	}
	u := *self
	u.RawQuery = url.Values{"link": {sealed}}.Encode()
	return u.String(), nil
}

// Handler serves the connect URL: the person opens the link, signs in to
// this server's identity provider as the grant's owner, confirms, and is
// sent to the third-party authorization server.
//
// Deprecated: build the flow with Config.Issuer and serve it with Handle.
func (c *Flow) Handler(grants *thirdparty.Grants) http.Handler {
	return c.connectHandler(grants, "", c.url)
}

// connectHandler serves the connect URL self. A registration other than ""
// is the only client registration whose links self opens.
func (c *Flow) connectHandler(grants *thirdparty.Grants, registration string, self *url.URL) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		switch {
		case r.Method == http.MethodPost:
			c.confirm(w, r, grants, registration, self)
		case r.Method != http.MethodGet && r.Method != http.MethodHead:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		case query.Has("link"):
			c.startIdentity(w, r, grants, query.Get("link"), registration, self)
		case query.Has("state"):
			c.finishIdentity(w, r, grants, query, registration, self)
		default:
			renderFailure(w, http.StatusBadRequest, "This connect link is incomplete", "")
		}
	})
}

// servedBy reports whether a flow for client may continue where registration
// is served: anywhere for the deprecated single connect URL.
func servedBy(registration, client string) bool {
	return registration == "" || registration == client
}

func (c *Flow) startIdentity(w http.ResponseWriter, r *http.Request, grants *thirdparty.Grants, sealedLink, registration string, self *url.URL) {
	var link connectLink
	if err := openJSON(c.ring, linkAD, sealedLink, &link); err != nil {
		renderFailure(w, http.StatusBadRequest, "This connect link is not valid", "")
		return
	}
	if time.Now().Unix() >= link.Expiry {
		renderFailure(w, http.StatusBadRequest, "This connect link has expired", "")
		return
	}
	if _, ok := grants.Registration(link.Client); !ok || !servedBy(registration, link.Client) {
		renderFailure(w, http.StatusBadRequest, "This connect link is not valid", "")
		return
	}
	state := oauth2.GenerateVerifier()
	verifier := oauth2.GenerateVerifier()
	var opts []server.IdentityFlowOption
	if connectorID, ok := dex.ConnectorFromSubject(link.Subject); ok {
		opts = append(opts, server.WithIdentityConnector(connectorID))
	}
	signIn, err := c.identity.StartIdentityFlow(r.Context(), self, oauth2.S256ChallengeFromVerifier(verifier), state, opts...)
	if err != nil {
		c.logger.ErrorContext(r.Context(), "connect: identity sign-in did not start", "error", err)
		renderFailure(w, http.StatusInternalServerError, "The sign-in could not start", "")
		return
	}
	flow := identityFlow{Link: link, State: state, Verifier: verifier, Expiry: time.Now().Add(flowTTL).Unix()}
	if err := setFlowCookie(w, c.ring, identityCookieAD, identityCookieBase, state, flow); err != nil {
		c.logger.ErrorContext(r.Context(), "connect: identity cookie", "error", err)
		renderFailure(w, http.StatusInternalServerError, "The sign-in could not start", "")
		return
	}
	http.Redirect(w, r, signIn, http.StatusFound)
}

func (c *Flow) finishIdentity(w http.ResponseWriter, r *http.Request, grants *thirdparty.Grants, query url.Values, registration string, self *url.URL) {
	state := query.Get("state")
	var flow identityFlow
	if err := openFlowCookie(r, c.ring, identityCookieAD, identityCookieBase, state, &flow); err != nil ||
		flow.State != state || time.Now().Unix() >= flow.Expiry || flow.Token != "" || !servedBy(registration, flow.Link.Client) {
		renderFailure(w, http.StatusBadRequest, "This sign-in expired or was started in another browser", "")
		return
	}
	if errorCode := query.Get("error"); errorCode != "" {
		clearFlowCookie(w, identityCookieBase, state)
		renderFailure(w, http.StatusBadRequest, "The sign-in did not complete", errorCode)
		return
	}
	who, err := c.identity.ExchangeIdentity(r.Context(), query.Get("code"), self, flow.Verifier)
	if err != nil {
		clearFlowCookie(w, identityCookieBase, state)
		c.logger.WarnContext(r.Context(), "connect: identity code refused", "error", err)
		renderFailure(w, http.StatusBadRequest, "The sign-in could not be checked", "")
		return
	}
	key := flow.Link.key()
	if who != key.Owner {
		clearFlowCookie(w, identityCookieBase, state)
		c.audit(r.Context(), "connect_owner_mismatch", key)
		renderFailure(w, http.StatusForbidden, "You signed in as someone else than the person this link was made for", "")
		return
	}
	clientRegistration, ok := grants.Registration(key.Client)
	if !ok {
		clearFlowCookie(w, identityCookieBase, state)
		renderFailure(w, http.StatusBadRequest, "This connect link is not valid", "")
		return
	}
	flow.Token = rand.Text()
	flow.AuthorizationState = oauth2.GenerateVerifier()
	flow.AuthorizationVerifier = oauth2.GenerateVerifier()
	redirectOrigin, err := originOf(authorizationRequest(clientRegistration.Provider, flow.AuthorizationState, flow.AuthorizationVerifier))
	if err != nil {
		clearFlowCookie(w, identityCookieBase, state)
		c.logger.ErrorContext(r.Context(), "connect: authorization endpoint", "client_registration", key.Client, "error", err)
		renderFailure(w, http.StatusInternalServerError, "The sign-in could not continue", "")
		return
	}
	if err := setFlowCookie(w, c.ring, identityCookieAD, identityCookieBase, state, flow); err != nil {
		c.logger.ErrorContext(r.Context(), "connect: identity cookie", "error", err)
		renderFailure(w, http.StatusInternalServerError, "The sign-in could not continue", "")
		return
	}
	name := displayName(clientRegistration)
	pagekit.RenderConfirmation(w, pagekit.Confirmation{
		Heading:         "Connect " + name + " to " + c.resourceName + "?",
		Summary:         c.resourceName + " will use your " + name + " account on your behalf.",
		Message:         "Next, " + name + " may ask you to sign in and approve access.",
		Warning:         "Only continue if you started this from " + c.resourceName + " yourself. If you did not, cancel: nothing is connected.",
		Action:          self.EscapedPath(),
		Fields:          map[string]string{"state": state, "token": flow.Token},
		ContinueLabel:   "Connect",
		RedirectOrigins: []string{redirectOrigin},
	})
}

func (c *Flow) confirm(w http.ResponseWriter, r *http.Request, grants *thirdparty.Grants, registration string, self *url.URL) {
	decision, fields, err := pagekit.ReadConfirmation(w, r, self.Scheme+"://"+self.Host)
	if err != nil {
		renderFailure(w, http.StatusBadRequest, "This confirmation is not valid", "")
		return
	}
	state := fields.Get("state")
	var flow identityFlow
	if err := openFlowCookie(r, c.ring, identityCookieAD, identityCookieBase, state, &flow); err != nil ||
		flow.State != state || time.Now().Unix() >= flow.Expiry || flow.Token == "" || flow.AuthorizationState == "" ||
		subtle.ConstantTimeCompare([]byte(flow.Token), []byte(fields.Get("token"))) != 1 || !servedBy(registration, flow.Link.Client) {
		renderFailure(w, http.StatusBadRequest, "This confirmation expired or was started in another browser", "")
		return
	}
	clearFlowCookie(w, identityCookieBase, state)
	key := flow.Link.key()
	clientRegistration, ok := grants.Registration(key.Client)
	if !ok {
		renderFailure(w, http.StatusBadRequest, "This connect link is not valid", "")
		return
	}
	name := displayName(clientRegistration)
	if decision == pagekit.Cancel {
		c.audit(r.Context(), "connect_cancelled", key)
		pagekit.Render(w, http.StatusOK, pagekit.Page{
			Heading: "Cancelled",
			Summary: name + " was not connected to " + c.resourceName,
			Message: "You can close this tab.",
		})
		return
	}
	authorization := authorizationFlow{
		Link: flow.Link, State: flow.AuthorizationState, Verifier: flow.AuthorizationVerifier,
		Expiry: time.Now().Add(flowTTL).Unix(),
	}
	if err := setFlowCookie(w, c.ring, authorizationCookieAD, authorizationCookieBase, authorization.State, authorization); err != nil {
		c.logger.ErrorContext(r.Context(), "connect: authorization cookie", "error", err)
		renderFailure(w, http.StatusInternalServerError, name+" could not be connected to "+c.resourceName, "")
		return
	}
	http.Redirect(w, r, authorizationRequest(clientRegistration.Provider, authorization.State, authorization.Verifier), http.StatusSeeOther)
}

// RedirectionHandler serves the redirection endpoint (RFC 6749 section
// 3.1.2) registered at the third-party authorization server: it exchanges
// the authorization code of a flow Handler started and saves the grant.
//
// Deprecated: build the flow with Config.Issuer and serve it with Handle,
// which serves one redirection endpoint per client registration.
func (c *Flow) RedirectionHandler(grants *thirdparty.Grants) http.Handler {
	return c.redirectionHandler(grants, "", nil)
}

// redirectionHandler serves the redirection endpoint of registration, or of
// every client registration when it is "". The response is refused, before
// its error or code is read, when it arrives at another registration's
// endpoint (RFC 9700 section 4.4.2) or, from an authorization server that
// identifies itself, when its iss parameter is not that issuer (RFC 9207
// section 2.4).
func (c *Flow) redirectionHandler(grants *thirdparty.Grants, registration string, _ *url.URL) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		query := r.URL.Query()
		state := query.Get("state")
		var flow authorizationFlow
		if err := openFlowCookie(r, c.ring, authorizationCookieAD, authorizationCookieBase, state, &flow); err != nil ||
			state == "" || flow.State != state || time.Now().Unix() >= flow.Expiry {
			renderFailure(w, http.StatusBadRequest, "This authorization expired or was started in another browser", "")
			return
		}
		clearFlowCookie(w, authorizationCookieBase, state)
		key := flow.Link.key()
		clientRegistration, ok := grants.Registration(key.Client)
		if !ok {
			renderFailure(w, http.StatusBadRequest, "This connect link is not valid", "")
			return
		}
		if !c.fromRegistration(w, r, registration, clientRegistration, query) {
			return
		}
		name := displayName(clientRegistration)
		if errorCode := query.Get("error"); errorCode != "" {
			renderFailure(w, http.StatusBadRequest, name+" was not connected to "+c.resourceName, errorCode)
			return
		}
		if err := grants.ExchangeCode(r.Context(), key, query.Get("code"), flow.Verifier); err != nil {
			c.logger.WarnContext(r.Context(), "connect: authorization code exchange failed", "client_registration", key.Client, "error", err)
			renderFailure(w, http.StatusBadGateway, name+" could not be connected to "+c.resourceName, "")
			return
		}
		if c.onGrantSaved != nil {
			c.onGrantSaved(context.WithoutCancel(r.Context()), key)
		}
		pagekit.Render(w, http.StatusOK, pagekit.Page{
			Title:   name + " connected to " + c.resourceName,
			Heading: "Connected",
			Summary: name + " is now connected to " + c.resourceName,
			Message: "You can close this tab and return to where you started.",
		})
	})
}

// fromRegistration reports whether the authorization response in query
// belongs to clientRegistration, and answers it when not: it must arrive at
// that registration's redirection endpoint (RFC 9700 section 4.4.2) and, for
// an authorization server that identifies itself, carry its issuer as iss
// (RFC 9207 section 2.4).
func (c *Flow) fromRegistration(w http.ResponseWriter, r *http.Request, registration string, clientRegistration thirdparty.ClientRegistration, query url.Values) bool {
	if !servedBy(registration, clientRegistration.Name) {
		c.logger.WarnContext(r.Context(), "connect: authorization response at another client registration's redirection endpoint",
			"client_registration", clientRegistration.Name, "redirection_endpoint", registration)
		renderFailure(w, http.StatusBadRequest, "This authorization came back to the wrong address", "")
		return false
	}
	if err := providers.VerifyAuthorizationResponseIssuer(clientRegistration.AuthorizationResponseIssuer(), query); err != nil {
		c.logger.WarnContext(r.Context(), "connect: authorization response from another issuer",
			"client_registration", clientRegistration.Name, "has_iss", query.Has("iss"))
		renderFailure(w, http.StatusBadRequest, "This authorization did not come from "+displayName(clientRegistration), "")
		return false
	}
	return true
}

func displayName(registration thirdparty.ClientRegistration) string {
	if registration.DisplayName != "" {
		return registration.DisplayName
	}
	return registration.Name
}

func (c *Flow) audit(ctx context.Context, event string, key thirdparty.GrantKey) {
	grantaudit.Log(ctx, c.auditor, event, key.Owner, key.Client)
}

func renderFailure(w http.ResponseWriter, status int, summary, errorCode string) {
	pagekit.Render(w, status, pagekit.Page{
		Heading: "Not connected",
		Summary: summary,
		Message: "You can close this tab and start again from where you started.",
		Detail:  pagekit.OAuthErrorCode(errorCode),
	})
}

// authorizationRequest returns the authorization request (RFC 6749 section
// 4.1.1) with state and the S256 challenge of verifier.
func authorizationRequest(provider providers.Provider, state, verifier string) string {
	return provider.AuthorizationURL(state, oauth2.S256ChallengeFromVerifier(verifier), "S256", nil, nil)
}

// originOf returns the origin of an absolute URL: the confirmation's form
// must be allowed to redirect there.
func originOf(target string) (string, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("connect: authorization request %q is not an absolute URL", u.Redacted())
	}
	return u.Scheme + "://" + u.Host, nil
}

func flowCookieName(base, state string) string {
	sum := sha256.Sum256([]byte(state))
	return base + hex.EncodeToString(sum[:8])
}

func setFlowCookie(w http.ResponseWriter, ring security.KeyRing, ad []byte, base, state string, v any) error {
	value, err := sealJSON(ring, ad, v)
	if err != nil {
		return err
	}
	if len(value) > maxCookieValue {
		return errors.New("connect: flow cookie too large")
	}
	http.SetCookie(w, &http.Cookie{
		Name:     flowCookieName(base, state),
		Value:    value,
		Path:     "/",
		MaxAge:   int(flowTTL.Seconds()),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func clearFlowCookie(w http.ResponseWriter, base, state string) {
	http.SetCookie(w, &http.Cookie{
		Name: flowCookieName(base, state), Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func openFlowCookie(r *http.Request, ring security.KeyRing, ad []byte, base, state string, v any) error {
	if state == "" {
		return errors.New("connect: no state")
	}
	cookie, err := r.Cookie(flowCookieName(base, state))
	if err != nil {
		return err
	}
	return openJSON(ring, ad, cookie.Value, v)
}

func sealJSON(ring security.KeyRing, ad []byte, v any) (string, error) {
	plaintext, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sealed, err := seal.Seal(ring, ad, plaintext)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openJSON(ring security.KeyRing, ad []byte, value string, v any) error {
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return err
	}
	plaintext, err := seal.Open(ring, ad, sealed)
	if err != nil {
		return err
	}
	return json.Unmarshal(plaintext, v)
}
