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
	"time"

	"github.com/giantswarm/pagekit"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/seal"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/dex"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/thirdparty"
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

// KeyRings seal the parts of a connect flow, one ring per purpose.
// oauthconfig.NewThirdPartyConnectKeyRingsFromEnv derives them from the
// server's encryption key.
type KeyRings struct {
	// Link seals connect links (security.ThirdPartyConnectLinkKey).
	Link security.KeyRing
	// IdentityCookie seals the cookie of the identity sign-in
	// (security.ThirdPartyIdentityCookieKey).
	IdentityCookie security.KeyRing
	// AuthorizationCookie seals the cookie of the third-party authorization
	// (security.ThirdPartyAuthorizationCookieKey).
	AuthorizationCookie security.KeyRing
}

// Config configures the connect flow of one server.
type Config struct {
	// URL is where ConnectHandler is served. It must be an https URL on the
	// origin of Identity's issuer, without query or fragment, since the
	// identity sign-in returns to it.
	URL *url.URL
	// Identity proves that the person in the browser is the grant's owner.
	Identity IdentityVerifier
	// Keys seal the link and the flow's cookies.
	Keys KeyRings
	// LinkTTL bounds how long a connect link opens. It defaults to 10
	// minutes.
	LinkTTL time.Duration
	// Auditor records owner_mismatch and connect_cancelled. Optional.
	Auditor *security.Auditor
	// Logger receives what the pages do not show. It defaults to
	// slog.Default.
	Logger *slog.Logger
}

// Flow is the connect flow of one server. Pass its URL method as
// thirdparty.GrantsConfig.ConnectURL, then serve Handler at Config.URL and
// RedirectionHandler at the redirect URL of every registered provider.
type Flow struct {
	url      *url.URL
	identity IdentityVerifier
	keys     KeyRings
	linkTTL  time.Duration
	auditor  *security.Auditor
	logger   *slog.Logger
}

// New returns the connect flow for config.
func New(config Config) (*Flow, error) {
	if config.URL == nil || config.URL.Scheme != "https" || config.URL.Host == "" || config.URL.User != nil ||
		config.URL.RawQuery != "" || config.URL.Fragment != "" {
		return nil, errors.New("connect: the connect URL must be an https URL without query or fragment")
	}
	if config.Identity == nil {
		return nil, errors.New("connect: an identity verifier is required to connect")
	}
	for name, ring := range map[string]security.KeyRing{
		"link": config.Keys.Link, "identity cookie": config.Keys.IdentityCookie, "authorization cookie": config.Keys.AuthorizationCookie,
	} {
		if ring == nil {
			return nil, fmt.Errorf("connect: a %s key ring is required to connect", name)
		}
		if _, err := ring.AEAD(ring.ActiveKID()); err != nil {
			return nil, fmt.Errorf("connect: %s key ring has no active key: %w", name, err)
		}
	}
	ttl := config.LinkTTL
	if ttl <= 0 {
		ttl = defaultLinkTTL
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Flow{url: config.URL, identity: config.Identity, keys: config.Keys, linkTTL: ttl, auditor: config.Auditor, logger: logger}, nil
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
// it also carries the confirmation's anti-forgery token.
type identityFlow struct {
	Link     connectLink `json:"link"`
	State    string      `json:"st"`
	Verifier string      `json:"cv"`
	Token    string      `json:"tok,omitempty"`
	Expiry   int64       `json:"exp"`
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
	link := connectLink{
		Issuer: key.Owner.Issuer, Subject: key.Owner.Subject, Client: key.Client,
		Expiry: time.Now().Add(c.linkTTL).Unix(),
	}
	sealed, err := sealJSON(c.keys.Link, linkAD, link)
	if err != nil {
		return "", err
	}
	u := *c.url
	u.RawQuery = url.Values{"link": {sealed}}.Encode()
	return u.String(), nil
}

// Handler serves the connect URL: the person opens the link, signs in to
// this server's identity provider as the grant's owner, confirms, and is
// sent to the third-party authorization server.
func (c *Flow) Handler(grants *thirdparty.Grants) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		switch {
		case r.Method == http.MethodPost:
			c.confirm(w, r, grants)
		case r.Method != http.MethodGet && r.Method != http.MethodHead:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		case query.Has("link"):
			c.startIdentity(w, r, grants, query.Get("link"))
		case query.Has("state"):
			c.finishIdentity(w, r, grants, query)
		default:
			renderFailure(w, http.StatusBadRequest, "This connect link is incomplete", "")
		}
	})
}

func (c *Flow) startIdentity(w http.ResponseWriter, r *http.Request, grants *thirdparty.Grants, sealedLink string) {
	var link connectLink
	if err := openJSON(c.keys.Link, linkAD, sealedLink, &link); err != nil {
		renderFailure(w, http.StatusBadRequest, "This connect link is not valid", "")
		return
	}
	if time.Now().Unix() >= link.Expiry {
		renderFailure(w, http.StatusBadRequest, "This connect link has expired", "")
		return
	}
	if _, ok := grants.Registration(link.Client); !ok {
		renderFailure(w, http.StatusBadRequest, "This connect link is not valid", "")
		return
	}
	state := oauth2.GenerateVerifier()
	verifier := oauth2.GenerateVerifier()
	var opts []server.IdentityFlowOption
	if connectorID, ok := dex.ConnectorFromSubject(link.Subject); ok {
		opts = append(opts, server.WithIdentityConnector(connectorID))
	}
	signIn, err := c.identity.StartIdentityFlow(r.Context(), c.url, oauth2.S256ChallengeFromVerifier(verifier), state, opts...)
	if err != nil {
		c.logger.ErrorContext(r.Context(), "connect: identity sign-in did not start", "error", err)
		renderFailure(w, http.StatusInternalServerError, "The sign-in could not start", "")
		return
	}
	flow := identityFlow{Link: link, State: state, Verifier: verifier, Expiry: time.Now().Add(flowTTL).Unix()}
	if err := setFlowCookie(w, c.keys.IdentityCookie, identityCookieAD, identityCookieBase, state, flow); err != nil {
		c.logger.ErrorContext(r.Context(), "connect: identity cookie", "error", err)
		renderFailure(w, http.StatusInternalServerError, "The sign-in could not start", "")
		return
	}
	http.Redirect(w, r, signIn, http.StatusFound)
}

func (c *Flow) finishIdentity(w http.ResponseWriter, r *http.Request, grants *thirdparty.Grants, query url.Values) {
	state := query.Get("state")
	var flow identityFlow
	if err := openFlowCookie(r, c.keys.IdentityCookie, identityCookieAD, identityCookieBase, state, &flow); err != nil ||
		flow.State != state || time.Now().Unix() >= flow.Expiry || flow.Token != "" {
		renderFailure(w, http.StatusBadRequest, "This sign-in expired or was started in another browser", "")
		return
	}
	if errorCode := query.Get("error"); errorCode != "" {
		clearFlowCookie(w, identityCookieBase, state)
		renderFailure(w, http.StatusBadRequest, "The sign-in did not complete", errorCode)
		return
	}
	who, err := c.identity.ExchangeIdentity(r.Context(), query.Get("code"), c.url, flow.Verifier)
	if err != nil {
		clearFlowCookie(w, identityCookieBase, state)
		c.logger.WarnContext(r.Context(), "connect: identity code refused", "error", err)
		renderFailure(w, http.StatusBadRequest, "The sign-in could not be checked", "")
		return
	}
	key := flow.Link.key()
	if who != key.Owner {
		clearFlowCookie(w, identityCookieBase, state)
		c.audit(r.Context(), "owner_mismatch", key)
		renderFailure(w, http.StatusForbidden, "You signed in as someone else than the person this link was made for", "")
		return
	}
	flow.Token = rand.Text()
	if err := setFlowCookie(w, c.keys.IdentityCookie, identityCookieAD, identityCookieBase, state, flow); err != nil {
		c.logger.ErrorContext(r.Context(), "connect: identity cookie", "error", err)
		renderFailure(w, http.StatusInternalServerError, "The sign-in could not continue", "")
		return
	}
	registration, _ := grants.Registration(key.Client)
	name := displayName(registration)
	pagekit.RenderConfirmation(w, pagekit.Confirmation{
		Heading:         "Connect " + name + "?",
		Summary:         "Continuing signs you in to " + name + " and lets this server use that account on your behalf.",
		Message:         "You can disconnect it again at any time.",
		Warning:         "Only continue if you started this yourself. If you did not, cancel: nothing is connected.",
		Action:          c.url.EscapedPath(),
		Fields:          map[string]string{"state": state, "token": flow.Token},
		ContinueLabel:   "Connect",
		RedirectOrigins: authorizationOrigin(registration.Provider),
	})
}

func (c *Flow) confirm(w http.ResponseWriter, r *http.Request, grants *thirdparty.Grants) {
	decision, fields, err := pagekit.ReadConfirmation(w, r, c.url.Scheme+"://"+c.url.Host)
	if err != nil {
		renderFailure(w, http.StatusBadRequest, "This confirmation is not valid", "")
		return
	}
	state := fields.Get("state")
	var flow identityFlow
	if err := openFlowCookie(r, c.keys.IdentityCookie, identityCookieAD, identityCookieBase, state, &flow); err != nil ||
		flow.State != state || time.Now().Unix() >= flow.Expiry || flow.Token == "" ||
		subtle.ConstantTimeCompare([]byte(flow.Token), []byte(fields.Get("token"))) != 1 {
		renderFailure(w, http.StatusBadRequest, "This confirmation expired or was started in another browser", "")
		return
	}
	clearFlowCookie(w, identityCookieBase, state)
	key := flow.Link.key()
	registration, ok := grants.Registration(key.Client)
	if !ok {
		renderFailure(w, http.StatusBadRequest, "This connect link is not valid", "")
		return
	}
	name := displayName(registration)
	if decision == pagekit.Cancel {
		c.audit(r.Context(), "connect_cancelled", key)
		pagekit.Render(w, http.StatusOK, pagekit.Page{
			Heading: "Cancelled",
			Summary: "Nothing was connected to " + name,
			Message: "You can close this tab.",
		})
		return
	}
	authorization := authorizationFlow{
		Link: flow.Link, State: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier(),
		Expiry: time.Now().Add(flowTTL).Unix(),
	}
	if err := setFlowCookie(w, c.keys.AuthorizationCookie, authorizationCookieAD, authorizationCookieBase, authorization.State, authorization); err != nil {
		c.logger.ErrorContext(r.Context(), "connect: authorization cookie", "error", err)
		renderFailure(w, http.StatusInternalServerError, name+" could not be connected", "")
		return
	}
	target := registration.Provider.AuthorizationURL(authorization.State, oauth2.S256ChallengeFromVerifier(authorization.Verifier), "S256", nil, nil)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// RedirectionHandler serves the redirection endpoint (RFC 6749 section
// 3.1.2) registered at the third-party authorization server: it exchanges
// the authorization code of a flow Handler started and saves the grant.
func (c *Flow) RedirectionHandler(grants *thirdparty.Grants) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		query := r.URL.Query()
		state := query.Get("state")
		var flow authorizationFlow
		if err := openFlowCookie(r, c.keys.AuthorizationCookie, authorizationCookieAD, authorizationCookieBase, state, &flow); err != nil ||
			state == "" || flow.State != state || time.Now().Unix() >= flow.Expiry {
			renderFailure(w, http.StatusBadRequest, "This authorization expired or was started in another browser", "")
			return
		}
		clearFlowCookie(w, authorizationCookieBase, state)
		key := flow.Link.key()
		registration, _ := grants.Registration(key.Client)
		name := displayName(registration)
		if errorCode := query.Get("error"); errorCode != "" {
			renderFailure(w, http.StatusBadRequest, name+" was not connected", errorCode)
			return
		}
		if err := grants.ExchangeCode(r.Context(), key, query.Get("code"), flow.Verifier); err != nil {
			c.logger.WarnContext(r.Context(), "connect: authorization code exchange failed", "client_registration", key.Client, "error", err)
			renderFailure(w, http.StatusBadGateway, name+" could not be connected", "")
			return
		}
		pagekit.Render(w, http.StatusOK, pagekit.Page{
			Title:   "Connected to " + name,
			Heading: "Connected",
			Summary: name + " is now connected",
			Message: "You can close this tab and return to where you started.",
		})
	})
}

func displayName(registration thirdparty.ClientRegistration) string {
	if registration.DisplayName != "" {
		return registration.DisplayName
	}
	return registration.Name
}

func (c *Flow) audit(ctx context.Context, event string, key thirdparty.GrantKey) {
	if c.auditor != nil {
		c.auditor.LogEvent(ctx, security.Event{
			Type:    event,
			UserID:  helpers.EncodeStringTuple(key.Owner.Issuer, key.Owner.Subject),
			Details: map[string]any{"client_registration": key.Client},
		})
	}
}

func renderFailure(w http.ResponseWriter, status int, summary, errorCode string) {
	pagekit.Render(w, status, pagekit.Page{
		Heading: "Not connected",
		Summary: summary,
		Message: "You can close this tab and start again from where you started.",
		Detail:  pagekit.OAuthErrorCode(errorCode),
	})
}

// authorizationOrigin returns the origin the provider's authorization
// endpoint is on, which the confirmation's form may redirect to.
func authorizationOrigin(provider providers.Provider) []string {
	target, err := url.Parse(provider.AuthorizationURL("state", oauth2.S256ChallengeFromVerifier(oauth2.GenerateVerifier()), "S256", nil, nil))
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil
	}
	return []string{target.Scheme + "://" + target.Host}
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
