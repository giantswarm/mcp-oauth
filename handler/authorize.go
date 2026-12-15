package handler

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	oauth "github.com/giantswarm/mcp-oauth"
	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/internal/constants"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/server"
	"github.com/giantswarm/mcp-oauth/storage"
)

// Context keys for interstitial page custom handlers.
// These are used to pass the redirect URL and app name to custom handlers
// via the request context.
type interstitialContextKey string

const (
	// interstitialRedirectURLKey is the context key for the OAuth redirect URL
	interstitialRedirectURLKey interstitialContextKey = "interstitial_redirect_url"
	// interstitialAppNameKey is the context key for the application name
	interstitialAppNameKey interstitialContextKey = "interstitial_app_name"
)

// InterstitialRedirectURL extracts the OAuth redirect URL from the request context.
// This is used by custom interstitial handlers to get the redirect URL.
// Returns empty string if not found in context.
func InterstitialRedirectURL(ctx context.Context) string {
	if v, ok := ctx.Value(interstitialRedirectURLKey).(string); ok {
		return v
	}
	return ""
}

// InterstitialAppName extracts the application name from the request context.
// This is used by custom interstitial handlers to get the human-readable app name.
// Returns empty string if not found in context.
func InterstitialAppName(ctx context.Context) string {
	if v, ok := ctx.Value(interstitialAppNameKey).(string); ok {
		return v
	}
	return ""
}

// schemeToAppName maps custom URL schemes to human-readable application names.
// This provides better UX by showing the actual app name in the interstitial page.
var schemeToAppName = map[string]string{
	"cursor":     "Cursor",
	"vscode":     "Visual Studio Code",
	"code":       "Visual Studio Code",
	"codium":     "VSCodium",
	"slack":      "Slack",
	"notion":     "Notion",
	"obsidian":   "Obsidian",
	"discord":    "Discord",
	"figma":      "Figma",
	"linear":     "Linear",
	"raycast":    "Raycast",
	"warp":       "Warp",
	"iterm":      "iTerm",
	"iterm2":     "iTerm2",
	"zed":        "Zed",
	"sublime":    "Sublime Text",
	"atom":       "Atom",
	"windsurf":   "Windsurf",
	"positron":   "Positron",
	"theia":      "Theia",
	"jupyterlab": "JupyterLab",
}

// successInterstitialTemplate is the HTML template for OAuth success pages.
// This is served when redirecting to custom URL schemes (cursor://, vscode://, etc.)
// where browsers may fail silently on 302 redirects.
//
// Per RFC 8252 Section 7.1, native apps should handle the case where the browser
// cannot redirect to the custom scheme. This interstitial page:
// - Shows a success message so users know authentication worked
// - Attempts JavaScript redirect after a brief delay
// - Provides a manual button as fallback
// - Instructs users they can close the browser window
//
// The template supports branding customization through CSS variables and conditional
// rendering of logo/icon, title, message, and button text.
//
// SECURITY: The inline script in success_interstitial.html is static (reads
// redirect URL from the button's href attribute) so it has a stable SHA-256
// hash for CSP allowlisting. If you modify the script, you MUST regenerate
// the hash in security/headers.go:
//
//	echo -n '<script content without tags>' | openssl dgst -sha256 -binary | base64
//
//go:embed success_interstitial.html
var successInterstitialTemplate string

// successInterstitialTmpl is the parsed HTML template for OAuth success pages.
// Parsed once at package initialization for efficiency.
var successInterstitialTmpl = template.Must(template.New("success").Parse(successInterstitialTemplate))

// successInterstitialData holds the template data for the success interstitial page.
// All branding fields are optional - unset fields use the default values in the template.
type successInterstitialData struct {
	// Core fields (always set)
	RedirectURL template.URL // template.URL marks URLs as safe for href attributes
	AppName     string       // Human-readable application name (e.g., "Cursor", "Visual Studio Code")

	// Branding fields (optional, from InterstitialBranding config)
	LogoURL            string       // URL to custom logo image (HTTPS required)
	LogoAlt            string       // Alt text for logo (accessibility)
	Title              string       // Custom page title (replaces "Authorization Successful")
	Message            string       // Custom success message
	ButtonText         string       // Custom button text (replaces "Open [AppName]")
	PrimaryColor       template.CSS // CSS color value for primary/accent color (marked safe for CSS context)
	BackgroundGradient template.CSS // CSS background value (marked safe for CSS context)
	CustomCSS          template.CSS // Additional CSS (marked safe for CSS context)
}

// isCustomURLScheme checks if the given URI uses a custom URL scheme
// (not http or https). Custom schemes like cursor://, vscode://, slack://
// require special handling because browsers may fail silently on 302 redirects.
//
// Returns true for custom schemes that need an interstitial page,
// false for http/https which can use standard redirects.
func isCustomURLScheme(uri string) bool {
	parsed, err := url.Parse(uri)
	if err != nil {
		return false
	}

	scheme := strings.ToLower(parsed.Scheme)

	// Standard HTTP schemes can use regular redirects
	if scheme == oauth.SchemeHTTP || scheme == oauth.SchemeHTTPS {
		return false
	}

	// Any other scheme (cursor://, vscode://, slack://, etc.) needs interstitial
	return scheme != ""
}

// getAppNameFromScheme extracts a human-readable app name from a custom URL scheme.
// This provides better UX by showing the actual app name in the interstitial page.
// Uses the package-level schemeToAppName map for known applications.
func getAppNameFromScheme(uri string) string {
	parsed, err := url.Parse(uri)
	if err != nil {
		return ""
	}

	scheme := strings.ToLower(parsed.Scheme)

	// Check the package-level map for known app names
	if name, ok := schemeToAppName[scheme]; ok {
		return name
	}

	// For unknown schemes, capitalize the first letter
	if len(scheme) > 0 {
		return strings.ToUpper(scheme[:1]) + scheme[1:]
	}

	return ""
}

// serveSuccessInterstitial serves an HTML success page for OAuth callbacks
// to custom URL schemes (RFC 8252 Section 7.1).
//
// This solves the problem where browsers fail silently on 302 redirects to
// custom URL schemes like cursor://, vscode://, etc. Instead of leaving users
// on a blank page, this serves a friendly page that:
// - Confirms authentication was successful
// - Attempts JavaScript redirect after brief delay
// - Provides manual button as fallback
// - Tells users they can close the window
//
// The function supports three customization modes (in priority order):
//  1. CustomHandler - if set, delegates to the handler with context values
//  2. CustomTemplate - if set, parses and executes the custom template
//  3. Branding - if set, uses the default template with custom branding
//  4. Default - uses the built-in template with standard styling
func (h *Handler) serveSuccessInterstitial(w http.ResponseWriter, r *http.Request, redirectURL string) {
	// Extract app name from the redirect URL scheme
	appName := getAppNameFromScheme(redirectURL)

	interstitialCfg := h.server.Config.Interstitial

	// Priority 1: Custom handler (full control)
	// The handler is responsible for setting all headers and writing the response
	if interstitialCfg != nil && interstitialCfg.CustomHandler != nil {
		// Store redirect URL and app name in context for the custom handler
		ctx := context.WithValue(r.Context(), interstitialRedirectURLKey, redirectURL)
		ctx = context.WithValue(ctx, interstitialAppNameKey, appName)
		interstitialCfg.CustomHandler(w, r.WithContext(ctx))
		return
	}

	// Priority 2: Custom template
	if interstitialCfg != nil && interstitialCfg.CustomTemplate != "" {
		h.serveCustomInterstitialTemplate(w, interstitialCfg.CustomTemplate, redirectURL, appName, interstitialCfg.Branding)
		return
	}

	// Priority 3 & 4: Default template (with optional branding)
	h.serveDefaultInterstitial(w, redirectURL, appName, interstitialCfg)
}

// serveCustomInterstitialTemplate serves a custom HTML template for the interstitial page.
// The template is parsed each time (not cached) since custom templates may change at runtime.
func (h *Handler) serveCustomInterstitialTemplate(w http.ResponseWriter, templateStr, redirectURL, appName string, branding *server.InterstitialBranding) {
	// Parse the custom template
	tmpl, err := template.New("custom-interstitial").Parse(templateStr)
	if err != nil {
		h.logger.Error("Failed to parse custom interstitial template", paramError, err)
		// Fall back to default template on parse error
		h.serveDefaultInterstitial(w, redirectURL, appName, nil)
		return
	}

	// Build template data with branding (if provided)
	data := h.buildInterstitialData(redirectURL, appName, branding)

	// Execute template to buffer first to handle errors cleanly
	// This prevents partial writes to the response if template execution fails
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		h.logger.Error("Failed to execute custom interstitial template", paramError, err)
		// Fall back to default template on execution error
		h.serveDefaultInterstitial(w, redirectURL, appName, nil)
		return
	}

	// Set security headers and write the buffered response
	// Note: Custom templates may need different CSP headers for their scripts
	security.SetInterstitialSecurityHeaders(w, h.server.Config.Issuer)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// serveDefaultInterstitial serves the default interstitial template with optional branding.
func (h *Handler) serveDefaultInterstitial(w http.ResponseWriter, redirectURL, appName string, interstitialCfg *server.InterstitialConfig) {
	// Get branding config (may be nil)
	var branding *server.InterstitialBranding
	if interstitialCfg != nil {
		branding = interstitialCfg.Branding
	}

	// Build template data
	data := h.buildInterstitialData(redirectURL, appName, branding)

	// Execute template to buffer first to handle errors cleanly
	// This prevents partial writes to the response if template execution fails
	var buf bytes.Buffer
	if err := successInterstitialTmpl.Execute(&buf, data); err != nil {
		h.logger.Error("Failed to execute success interstitial template", paramError, err)
		// Fallback to plain text on error (should be rare with pre-parsed template)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Authorization successful. Please return to your application."))
		return
	}

	// Set security headers with CSP hash exception for the inline redirect script
	security.SetInterstitialSecurityHeaders(w, h.server.Config.Issuer)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// buildInterstitialData constructs the template data for the interstitial page.
// It applies branding configuration if provided, using defaults for unset values.
func (h *Handler) buildInterstitialData(redirectURL, appName string, branding *server.InterstitialBranding) successInterstitialData {
	// SECURITY: We must use template.URL to allow custom URL schemes in href attributes.
	// Go's html/template filters URLs to only allow http, https, mailto by default.
	// Custom schemes like cursor://, vscode:// are legitimate OAuth redirect URIs
	// per RFC 8252 (OAuth 2.0 for Native Apps) and have already been validated
	// during client registration and authorization flow.
	data := successInterstitialData{
		RedirectURL: template.URL(redirectURL), //nolint:gosec // URL validated during OAuth flow
		AppName:     appName,
	}

	// Apply branding if configured
	if branding != nil {
		data.LogoURL = branding.LogoURL
		data.LogoAlt = branding.LogoAlt
		if data.LogoAlt == "" && data.LogoURL != "" {
			data.LogoAlt = "Logo" // Accessibility fallback
		}
		data.Title = branding.Title
		// Replace {{.AppName}} placeholder in Message and ButtonText
		// This allows users to configure messages like "Return to {{.AppName}}"
		data.Message = strings.ReplaceAll(branding.Message, "{{.AppName}}", appName)
		data.ButtonText = strings.ReplaceAll(branding.ButtonText, "{{.AppName}}", appName)
		// SECURITY: CSS values are marked as template.CSS to prevent escaping
		// These values are validated at config load time to prevent injection
		data.PrimaryColor = template.CSS(branding.PrimaryColor)             //nolint:gosec // Validated in validateInterstitialBranding
		data.BackgroundGradient = template.CSS(branding.BackgroundGradient) //nolint:gosec // Validated in validateInterstitialBranding
		data.CustomCSS = template.CSS(branding.CustomCSS)                   //nolint:gosec // Validated in validateInterstitialBranding
	}

	return data
}

// ServeAuthorization handles OAuth authorization requests (GET) and the
// person's answer to the consent page (POST).
//
// A GET from a client that is not trusted for its redirect URI, and that the
// person has not approved before, gets the consent page instead of a redirect
// to the upstream identity provider. Errors for such a client are answered
// directly instead of being redirected to its redirect URI.
func (h *Handler) ServeAuthorization(w http.ResponseWriter, r *http.Request) {
	if h.notFoundWhen(w, r, h.server.Config.DisableAuthorizationServer) {
		return
	}
	startTime := time.Now()

	r, span, endSpan := h.startHandlerSpan(r, "oauth.http.authorization")
	defer endSpan()

	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		if _, ok := h.gateIPRateLimit(w, r, span, endpointAuthorize, http.MethodPost, startTime); !ok {
			return
		}
		h.serveConsentDecision(w, r, span, startTime)
		return
	default:
		h.recordHTTPMetrics(r.Context(), endpointAuthorize, r.Method, http.StatusMethodNotAllowed, startTime)
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Set CORS headers for browser-based clients
	h.setCORSHeaders(w, r)

	clientIP, ok := h.gateIPRateLimit(w, r, span, endpointAuthorize, http.MethodGet, startTime)
	if !ok {
		return
	}

	// Parse query parameters
	clientID := r.URL.Query().Get("client_id")
	redirectURI := r.URL.Query().Get("redirect_uri")
	scope := r.URL.Query().Get("scope")
	resource := r.URL.Query().Get("resource") // RFC 8707: Target resource server identifier
	state := r.URL.Query().Get("state")
	codeChallenge := r.URL.Query().Get("code_challenge")
	codeChallengeMethod := r.URL.Query().Get("code_challenge_method")
	responseType := r.URL.Query().Get("response_type")

	// Extract OIDC parameters for upstream IdP forwarding
	authOpts, err := parseOIDCOptions(r.URL.Query())
	if err != nil {
		h.recordHTTPMetrics(r.Context(), endpointAuthorize, http.MethodGet, http.StatusBadRequest, startTime)
		instrumentation.SetSpanError(span, "invalid OIDC parameter")
		h.writeError(w, constants.ErrorCodeInvalidRequest, err.Error(), http.StatusBadRequest)
		return
	}

	if clientID == "" {
		h.recordHTTPMetrics(r.Context(), endpointAuthorize, http.MethodGet, http.StatusBadRequest, startTime)
		instrumentation.SetSpanError(span, "client_id missing")
		h.writeError(w, constants.ErrorCodeInvalidRequest, "client_id is required", http.StatusBadRequest)
		return
	}

	parsedRedirectURI, err := url.Parse(redirectURI)
	if err != nil {
		h.failRequest(w, r, span, endpointAuthorize, http.MethodGet, http.StatusBadRequest, constants.ErrorCodeInvalidRequest, "redirect_uri is invalid", startTime)
		return
	}
	// Preserve scheme spelling for exact matching against registered URIs.
	parsedRedirectURI.Scheme = redirectURI[:len(parsedRedirectURI.Scheme)]
	authorizationRequest, preparationError := h.server.PrepareAuthorization(r.Context(), clientID, parsedRedirectURI, scope, resource, codeChallenge, codeChallengeMethod, state, authOpts)
	canonicalRedirectURI, ok := h.authorizationRedirectURI(w, r, span, startTime, clientID, authorizationRequest, preparationError)
	if !ok {
		return
	}

	// An oversized state cannot be safely echoed back in a redirect URL, so the
	// response is a direct 400 instead of a redirect with `error=invalid_request`.
	maxStateLength := h.server.Config.MaxStateLength
	if len(state) > maxStateLength {
		h.logger.Warn("Authorization request rejected: state parameter too long", "state_length", len(state), "max_allowed", maxStateLength, "client_id", clientID)
		h.recordHTTPMetrics(r.Context(), endpointAuthorize, http.MethodGet, http.StatusBadRequest, startTime)
		instrumentation.SetSpanError(span, "state too long")
		h.writeError(w, constants.ErrorCodeInvalidRequest, fmt.Sprintf("state parameter must be at most %d characters", maxStateLength), http.StatusBadRequest)
		return
	}

	if !slices.Contains(oauth.DefaultResponseTypes, responseType) {
		h.logger.Info("Authorization request rejected: unsupported response_type", "response_type", responseType, "client_id", clientID)
		h.respondAuthorizationError(w, r, span, startTime, authorizationError{
			redirectURI: canonicalRedirectURI,
			state:       state,
			code:        constants.ErrorCodeUnsupportedResponseType,
			description: fmt.Sprintf("response_type must be one of [%s]", strings.Join(oauth.DefaultResponseTypes, ", ")),
			spanError:   "unsupported response_type",
		})
		return
	}

	if len(r.URL.Query()["resource"]) > 1 {
		h.logAuthFailure(r.Context(), clientID, clientIP, auditReasonMultipleResources, "Authorization request rejected: more than one resource parameter")
		h.respondAuthorizationError(w, r, span, startTime, authorizationError{
			redirectURI: canonicalRedirectURI,
			state:       state,
			code:        constants.ErrorCodeInvalidTarget,
			description: multipleResourcesDescription,
			spanError:   "multiple resources",
		})
		return
	}

	// Add attributes to span
	instrumentation.SetSpanAttributes(
		span,
		attribute.String(instrumentation.AttrClientID, clientID),
		attribute.String(instrumentation.AttrPKCEMethod, codeChallengeMethod),
		attribute.String(instrumentation.AttrResponseType, responseType),
		attribute.String(instrumentation.AttrScope, scope),
	)

	if preparationError != nil {
		h.respondAuthorizationFailure(w, r, span, startTime, clientID, authorizationError{
			redirectURI: canonicalRedirectURI,
			state:       state,
		}, preparationError)
		return
	}

	if h.consentNeeded(r, authorizationRequest) {
		if promptIncludes(authorizationRequest, "none") {
			h.respondConsentError(w, r, span, startTime, authorizationRequest, constants.ErrorCodeConsentRequired, "this client needs your consent; sign in without prompt=none")
			return
		}
		h.showConsentPage(w, r, span, startTime, authorizationRequest)
		return
	}

	h.redirectToProvider(w, r, span, startTime, http.MethodGet, authorizationRequest)
}

// authorizationRedirectURI returns the canonical, registered form of
// redirectURI for the client, or answers the request directly and returns
// false. RFC 6749 §4.1.2.1 + §3.1.2.4: redirect_uri must be registered for the
// client before any error branch may redirect to it.
func (h *Handler) authorizationRedirectURI(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, clientID string, request *server.AuthorizationRequest, err error) (*url.URL, bool) {
	if err == nil && request != nil {
		canonicalRedirectURI, parseError := url.Parse(request.RedirectURI)
		if parseError == nil {
			return canonicalRedirectURI, true
		}
		err = parseError
	}
	var refused *server.AuthorizationRequestError
	if errors.As(err, &refused) && !errors.Is(err, server.ErrRedirectURIRejected) {
		return refused.RedirectURI, true
	}
	if errors.Is(err, server.ErrStorageUnavailable) {
		h.writeStorageUnavailable(w, r, endpointAuthorize, http.MethodGet, span, startTime, err)
		return nil, false
	}
	// The cause stays in the log: it can describe the network the
	// server fetched a client metadata document from.
	h.logger.Info("Authorization request rejected: invalid client or redirect_uri", "client_id", clientID, paramError, err)
	h.recordHTTPMetrics(r.Context(), endpointAuthorize, http.MethodGet, http.StatusBadRequest, startTime)
	instrumentation.SetSpanError(span, "invalid client or redirect_uri")
	if errors.Is(err, server.ErrClientNotVerified) {
		h.writeError(w, constants.ErrorCodeInvalidClient, "client could not be verified", http.StatusBadRequest)
		return nil, false
	}
	if errors.As(err, &refused) {
		h.writeError(w, refused.Code, refused.Description, http.StatusBadRequest)
		return nil, false
	}
	h.writeError(w, constants.ErrorCodeInvalidRequest, "redirect_uri is not registered for this client", http.StatusBadRequest)
	return nil, false
}

// redirectToProvider starts the upstream flow for the request and redirects the
// browser to the upstream identity provider.
func (h *Handler) redirectToProvider(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, method string, authorizationRequest *server.AuthorizationRequest) {
	flowCount := 0
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, h.consent.name("mcp_oauth_flow")+"_") {
			flowCount++
		}
	}
	if flowCount >= storage.MaxPendingConsentsPerBrowser {
		h.failRequest(w, r, span, endpointAuthorize, method, http.StatusTooManyRequests, constants.ErrorCodeInvalidRequest, "too many pending sign-ins", startTime)
		return
	}
	binding := newConsentID()
	authorizationRequest.BrowserBinding = binding
	redirectURI, _ := url.Parse(authorizationRequest.RedirectURI)
	fail := func(spanError string) {
		h.respondAuthorizationError(w, r, span, startTime, authorizationError{
			method:      method,
			redirectURI: redirectURI,
			state:       authorizationRequest.State,
			code:        constants.ErrorCodeServerError,
			description: "Failed to start authorization flow",
			spanError:   spanError,
		})
	}

	authURL, err := h.server.BeginAuthorization(r.Context(), authorizationRequest)
	if err != nil {
		if errors.Is(err, server.ErrAuthorizationPermissionsChanged) && h.refreshConsent(w, r, span, startTime, authorizationRequest) {
			return
		}
		h.respondAuthorizationFailure(w, r, span, startTime, authorizationRequest.ClientID, authorizationError{
			method:      method,
			redirectURI: redirectURI,
			state:       authorizationRequest.State,
		}, err)
		return
	}

	// Record authorization started metric
	h.recordAuthorizationStarted(r.Context(), authorizationRequest.ClientID)

	// Parse and validate scheme before redirecting. authURL is built by the
	// configured provider's AuthorizationURL(); the parse + scheme check is
	// defense in depth against a misconfigured provider returning a non-HTTP URL.
	parsedAuthURL, err := url.Parse(authURL)
	if err != nil || (parsedAuthURL.Scheme != oauth.SchemeHTTPS && parsedAuthURL.Scheme != oauth.SchemeHTTP) {
		h.logger.Error("Provider returned invalid authorization URL", paramError, err)
		fail("invalid authorization URL")
		return
	}
	providerState := parsedAuthURL.Query().Get("state")
	if providerState == "" {
		fail("provider state is missing")
		return
	}
	http.SetCookie(w, h.consent.cookie(h.consent.flowName(providerState), binding, consentPendingTTL))

	h.recordHTTPMetrics(r.Context(), endpointAuthorize, method, http.StatusFound, startTime)
	instrumentation.SetSpanSuccess(span)

	// #nosec G710 -- authURL is built by the configured provider's
	// AuthorizationURL() (server-controlled host) and re-validated above to be
	// http/https. Not user-controllable; not an open redirect.
	http.Redirect(w, r, parsedAuthURL.String(), http.StatusFound)
}

func (h *Handler) refreshConsent(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, request *server.AuthorizationRequest) bool {
	if promptIncludes(request, "none") {
		h.respondConsentError(w, r, span, startTime, request, constants.ErrorCodeConsentRequired, "permissions changed; sign in without prompt=none")
		return true
	}
	redirectURI, err := url.Parse(request.RedirectURI)
	if err != nil {
		return false
	}
	updated, err := h.server.PrepareAuthorization(r.Context(), request.ClientID, redirectURI, request.Scope, request.Resource, request.CodeChallenge, request.CodeChallengeMethod, request.State, request.Options)
	if err != nil {
		return false
	}
	h.showConsentPage(w, r, span, startTime, updated)
	return true
}

// ServeCallback handles the OAuth provider callback
func (h *Handler) ServeCallback(w http.ResponseWriter, r *http.Request) {
	if h.notFoundWhen(w, r, h.server.Config.DisableAuthorizationServer) {
		return
	}
	startTime := time.Now()

	r, span, endSpan := h.startHandlerSpan(r, "oauth.http.callback")
	defer endSpan()

	if r.Method != http.MethodGet {
		h.recordHTTPMetrics(r.Context(), endpointCallback, http.MethodGet, http.StatusMethodNotAllowed, startTime)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	clientIP, ok := h.gateIPRateLimit(w, r, span, endpointCallback, http.MethodGet, startTime)
	if !ok {
		return
	}

	// Set CORS headers for browser-based clients
	h.setCORSHeaders(w, r)

	// Parse callback parameters
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	errorParam := r.URL.Query().Get(paramError)

	// CRITICAL SECURITY: Validate state and code parameters
	// Input validation at HTTP layer to return proper status codes.
	// The state here is the server-generated provider state (not the client state).
	// It is always generated by generateRandomToken() (43 chars), so both presence
	// and minimum length are enforced unconditionally.
	if state == "" || (code == "" && errorParam == "") {
		h.recordHTTPMetrics(r.Context(), endpointCallback, http.MethodGet, http.StatusBadRequest, startTime)
		h.recordCallbackProcessed(r.Context(), "", false)
		instrumentation.SetSpanError(span, "missing state or code")
		h.writeError(w, constants.ErrorCodeInvalidRequest, "state and code are required", http.StatusBadRequest)
		return
	}
	minStateLength := h.server.Config.MinStateLength
	maxStateLength := h.server.Config.MaxStateLength
	if len(state) < minStateLength {
		h.logger.Warn("Callback rejected: provider state too short", "ip", clientIP, "state_length", len(state), "min_required", minStateLength)
		h.recordHTTPMetrics(r.Context(), endpointCallback, http.MethodGet, http.StatusBadRequest, startTime)
		h.recordCallbackProcessed(r.Context(), "", false)
		instrumentation.SetSpanError(span, "state too short")
		h.writeError(w, constants.ErrorCodeInvalidRequest, fmt.Sprintf("state parameter must be at least %d characters for security", minStateLength), http.StatusBadRequest)
		return
	}
	if len(state) > maxStateLength {
		h.logger.Warn("Callback rejected: provider state too long", "ip", clientIP, "state_length", len(state), "max_allowed", maxStateLength)
		h.recordHTTPMetrics(r.Context(), endpointCallback, http.MethodGet, http.StatusBadRequest, startTime)
		h.recordCallbackProcessed(r.Context(), "", false)
		instrumentation.SetSpanError(span, "state too long")
		h.writeError(w, constants.ErrorCodeInvalidRequest, fmt.Sprintf("state parameter must be at most %d characters", maxStateLength), http.StatusBadRequest)
		return
	}

	if err := h.server.VerifyAuthorizationResponseIssuer(r.URL.Query()); err != nil {
		h.logger.Warn("Callback rejected: authorization response from another issuer", "ip", clientIP, "has_iss", r.URL.Query().Has("iss"))
		h.recordHTTPMetrics(r.Context(), endpointCallback, http.MethodGet, http.StatusBadRequest, startTime)
		h.recordCallbackProcessed(r.Context(), "", false)
		instrumentation.SetSpanError(span, "authorization response issuer")
		h.writeError(w, constants.ErrorCodeInvalidRequest, "the authorization response did not come from the identity provider", http.StatusBadRequest)
		return
	}

	if errorParam != "" {
		h.cancelBrowserCallback(w, r, span, startTime, state, errorParam)
		return
	}
	h.completeBrowserCallback(w, r, span, startTime, state, code)
}

func (h *Handler) cancelBrowserCallback(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, state, errorCode string) {
	binding := ""
	if cookie, cookieErr := r.Cookie(h.consent.flowName(state)); cookieErr == nil {
		binding = cookie.Value
	}
	flow, err := h.server.CancelBrowserAuthorizationState(r.Context(), state, binding)
	if err != nil {
		h.failBrowserAuthorization(w, r, span, startTime, endpointCallback, state, err)
		return
	}
	h.consent.clear(w, h.consent.flowName(state))
	code, description := clientErrorForProviderError(errorCode)
	h.logger.Warn("Provider returned error", "ip", h.clientIP(r), paramError, code)

	if flow.IdentityOnly || flow.RedirectURI == "" {
		h.recordCallbackProcessed(r.Context(), flow.ClientID, false)
		h.recordHTTPMetrics(r.Context(), endpointCallback, http.MethodGet, http.StatusBadRequest, startTime)
		instrumentation.SetSpanError(span, code)
		h.writeError(w, code, description, http.StatusBadRequest)
		return
	}
	redirect, err := h.server.ValidateRedirectURIForAuthorization(r.Context(), flow.ClientID, flow.RedirectURI)
	if err != nil {
		if errors.Is(err, server.ErrStorageUnavailable) {
			h.failBrowserAuthorization(w, r, span, startTime, endpointCallback, state, err)
			return
		}
		h.recordCallbackProcessed(r.Context(), flow.ClientID, false)
		h.failRequest(w, r, span, endpointCallback, http.MethodGet, http.StatusBadRequest, constants.ErrorCodeInvalidRequest, "client or redirect URI is no longer valid", startTime)
		return
	}
	h.recordCallbackProcessed(r.Context(), flow.ClientID, false)
	h.respondAuthorizationError(w, r, span, startTime, authorizationError{
		endpoint: endpointCallback, redirectURI: redirect,
		state: flow.OriginalClientState, code: code, description: description, spanError: code,
	})
}

// clientErrorForProviderError maps an upstream provider's error to the code
// reported to the client. The upstream value and description are never
// reflected: only codes that mean the same for the client pass through, any
// other upstream failure is the authorization server's own server_error.
func clientErrorForProviderError(providerError string) (code, description string) {
	switch providerError {
	case constants.ErrorCodeAccessDenied:
		return providerError, "the identity provider denied access"
	case constants.ErrorCodeTemporarilyUnavailable:
		return providerError, "the identity provider is temporarily unavailable"
	case constants.ErrorCodeLoginRequired, constants.ErrorCodeConsentRequired,
		constants.ErrorCodeInteractionRequired, constants.ErrorCodeAccountSelectionRequired:
		return providerError, "the identity provider requires user interaction"
	default:
		return constants.ErrorCodeServerError, "the identity provider could not complete the sign-in"
	}
}

func (h *Handler) failBrowserAuthorization(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, endpoint, state string, err error) {
	h.recordCallbackProcessed(r.Context(), "", false)
	for _, dependency := range []struct {
		err  error
		name string
	}{{server.ErrStorageUnavailable, "storage"}, {server.ErrProviderUnavailable, "identity provider"}} {
		if errors.Is(err, dependency.err) {
			h.writeTemporarilyUnavailable(w, r, endpoint, r.Method, span, startTime, dependency.err, dependency.name,
				"Sign-in could not be completed; try signing in again shortly")
			return
		}
	}
	if errors.Is(err, providers.ErrAuthorizationCodeRejected) {
		h.failRequest(w, r, span, endpoint, r.Method, http.StatusBadRequest, constants.ErrorCodeInvalidRequest, "the provider rejected the authorization code; start a new sign-in", startTime)
		return
	}
	if errors.Is(err, server.ErrBrowserBinding) || storage.IsNotFoundError(err) || storage.IsExpiredError(err) {
		if storage.IsNotFoundError(err) || storage.IsExpiredError(err) {
			h.consent.clear(w, h.consent.flowName(state))
		}
		h.failRequest(w, r, span, endpoint, r.Method, http.StatusBadRequest, constants.ErrorCodeInvalidRequest, "authorization callback does not match this browser or has expired", startTime)
		return
	}
	h.logger.Error("Failed to handle callback", "ip", h.clientIP(r), "reason", "callback_failed")
	h.recordHTTPMetrics(r.Context(), endpoint, r.Method, http.StatusInternalServerError, startTime)
	instrumentation.RecordError(span, errors.New("callback handling failed"))
	instrumentation.SetSpanError(span, "callback handling failed")
	h.writeError(w, constants.ErrorCodeServerError, "Authorization failed", http.StatusInternalServerError)
}

func (h *Handler) completeBrowserCallback(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, state, code string) {
	binding := ""
	if cookie, cookieErr := r.Cookie(h.consent.flowName(state)); cookieErr == nil {
		binding = cookie.Value
	}
	result, err := h.server.CompleteBrowserAuthorization(r.Context(), state, code, binding)
	if result != nil {
		h.consent.clear(w, h.consent.flowName(state))
	}
	if err != nil {
		h.failBrowserAuthorization(w, r, span, startTime, endpointCallback, state, err)
		return
	}
	if result.State.IdentityOnly {
		h.finishBrowserAuthorization(w, r, span, startTime, endpointCallback, nil, result)
		return
	}
	request, err := h.requestForResult(r, result)
	if err != nil {
		if errors.Is(err, server.ErrStorageUnavailable) {
			h.failBrowserAuthorization(w, r, span, startTime, endpointCallback, state, err)
			return
		}
		h.recordCallbackProcessed(r.Context(), result.State.ClientID, false)
		h.failRequest(w, r, span, endpointCallback, http.MethodGet, http.StatusBadRequest, constants.ErrorCodeInvalidRequest, "authorization request is no longer valid", startTime)
		return
	}
	if h.server.RequiresConsent(request.ClientID, request.RedirectURI) && !result.State.ConsentApproved && (!request.CanRememberConsent() || !h.consent.approvedForSubject(r, request.ConsentKey(), result.Subject)) {
		if promptIncludes(request, "none") {
			h.respondConsentError(w, r, span, startTime, request, constants.ErrorCodeConsentRequired, "this account needs your consent")
			return
		}
		h.showPendingConsent(w, r, span, startTime, request, result)
		return
	}
	h.finishBrowserAuthorization(w, r, span, startTime, endpointCallback, request, result)
}

func (h *Handler) redirectAuthorizationCode(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, endpoint string, authCode *storage.AuthorizationCode, clientState string) {
	clientIP := h.clientIP(r)

	// Record successful callback
	h.recordCallbackProcessed(r.Context(), authCode.ClientID, true)
	instrumentation.SetSpanAttributes(span, attribute.String(instrumentation.AttrClientID, authCode.ClientID))
	instrumentation.SetSpanSuccess(span)

	// CRITICAL SECURITY: Redirect back to client with their original state parameter
	// for CSRF protection. RFC 9207: include `iss` so clients talking to multiple
	// authorization servers can detect mix-up attacks. authCode.RedirectURI was
	// allowlist-validated against client.RedirectURIs at authorization time and
	// re-validated by ValidateRedirectURIAtAuthorizationTime, or, for an identity
	// flow, confined to the issuer's origin by StartIdentityFlow; we parse it here to
	// build the response URL through url.Values rather than string concatenation.
	parsedRedirect, err := url.Parse(authCode.RedirectURI)
	if err != nil {
		h.logger.Error("Stored redirect URI failed to parse", "ip", clientIP, paramError, err, "client_id", authCode.ClientID)
		h.failRequest(w, r, span, endpoint, r.Method, http.StatusInternalServerError, constants.ErrorCodeServerError, "Authorization failed", startTime)
		return
	}
	q := parsedRedirect.Query()
	q.Set("code", authCode.Code)
	if clientState != "" {
		q.Set("state", clientState)
	}
	q.Set("iss", h.server.Config.Issuer)
	parsedRedirect.RawQuery = q.Encode()
	redirectURL := parsedRedirect.String()

	// RFC 8252 Section 7.1: Custom URL schemes require special handling
	// Browsers may fail silently on 302 redirects to custom schemes (cursor://, vscode://, etc.)
	// Serve an HTML interstitial page that shows success and attempts JS redirect with manual fallback
	if isCustomURLScheme(authCode.RedirectURI) {
		h.logger.Debug("Serving success interstitial for custom URL scheme",
			"client_id", authCode.ClientID,
			"scheme", parsedRedirect.Scheme)
		h.recordHTTPMetrics(r.Context(), endpoint, r.Method, http.StatusOK, startTime)
		h.serveSuccessInterstitial(w, r, redirectURL)
		return
	}

	// Standard HTTP/HTTPS redirects work reliably
	h.recordHTTPMetrics(r.Context(), endpoint, r.Method, http.StatusFound, startTime)
	// #nosec G710 -- redirectURL is built from authCode.RedirectURI, which was
	// allowlist-validated against client.RedirectURIs and re-validated by
	// ValidateRedirectURIAtAuthorizationTime when the authorization state was
	// persisted, or confined to the issuer's origin by StartIdentityFlow. Not an
	// open redirect.
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// authorizationError carries the OAuth error fields for an RFC 6749 §4.1.2.1
// error returned by the /authorize endpoint. redirectURI is the canonical
// allowlisted target from ValidateRedirectURIForAuthorization. spanError is
// the short reason recorded on the tracing span.
type authorizationError struct {
	endpoint    string
	method      string
	redirectURI *url.URL
	state       string
	code        string
	description string
	spanError   string
}

// respondAuthorizationFailure answers an error of
// [server.Server.PrepareAuthorization] or [server.Server.BeginAuthorization].
// e carries the method, the validated redirect URI and the client's state. A
// refusal of the client or of redirect_uri is answered directly, never
// redirected (RFC 6749 §4.1.2.1); other errors are redirected with their OAuth
// error code.
func (h *Handler) respondAuthorizationFailure(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, clientID string, e authorizationError, err error) {
	var refused *server.AuthorizationRequestError
	switch {
	case errors.Is(err, server.ErrClientNotVerified):
		h.logger.Info("Authorization request rejected: invalid client", "client_id", clientID, paramError, err)
		e.redirectURI = nil
		e.code, e.description, e.spanError = constants.ErrorCodeInvalidClient, "client could not be verified", "invalid client"
	case errors.As(err, &refused):
		h.logger.Info("Authorization request rejected", "client_id", clientID, paramError, err)
		if errors.Is(err, server.ErrRedirectURIRejected) {
			e.redirectURI = nil
		}
		e.code, e.description, e.spanError = refused.Code, refused.Description, "authorization request refused"
	case errors.Is(err, server.ErrStorageUnavailable):
		h.logger.Warn("Authorization request failed: storage temporarily unavailable", "client_id", clientID)
		instrumentation.RecordError(span, err)
		e.code, e.description, e.spanError = constants.ErrorCodeTemporarilyUnavailable, "The server could not reach its client store; retry the request", "storage unavailable"
	default:
		h.logger.Error("Failed to start authorization flow", "client_id", clientID, paramError, err)
		instrumentation.RecordError(span, err)
		e.code, e.description, e.spanError = constants.ErrorCodeServerError, "Failed to start authorization flow", "authorization flow failed"
	}
	h.respondAuthorizationError(w, r, span, startTime, e)
}

// respondAuthorizationError redirects (302) to redirectURI with
// error / error_description / state per RFC 6749 §4.1.2.1 when the client's
// redirect URI has been validated. Without a validated URI it answers JSON 400.
func (h *Handler) respondAuthorizationError(w http.ResponseWriter, r *http.Request, span trace.Span, startTime time.Time, e authorizationError) {
	instrumentation.SetSpanError(span, e.spanError)
	instrumentation.SetSpanAttributes(
		span,
		attribute.String(instrumentation.AttrError, e.code),
		attribute.String(instrumentation.AttrErrorDescription, e.description),
	)
	method := e.method
	if method == "" {
		method = http.MethodGet
	}
	endpoint := e.endpoint
	if endpoint == "" {
		endpoint = endpointAuthorize
	}

	if e.redirectURI == nil {
		h.recordHTTPMetrics(r.Context(), endpoint, method, http.StatusBadRequest, startTime)
		h.writeError(w, e.code, e.description, http.StatusBadRequest)
		return
	}

	redirect := *e.redirectURI
	q := redirect.Query()
	q.Set(paramError, e.code)
	q.Set(paramErrorDescription, e.description)
	q.Set("iss", h.server.Config.Issuer)
	if e.state != "" {
		q.Set("state", e.state)
	}
	redirect.RawQuery = q.Encode()

	h.recordHTTPMetrics(r.Context(), endpoint, method, http.StatusFound, startTime)
	security.SetSecurityHeaders(w, h.server.Config.Issuer)
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

// recordAuthorizationStarted records when an authorization flow is started.
func (h *Handler) recordAuthorizationStarted(ctx context.Context, clientID string) {
	h.server.Instrumentation.Metrics().RecordAuthorizationStarted(ctx, clientID)
}

// recordCallbackProcessed records when a callback is processed.
func (h *Handler) recordCallbackProcessed(ctx context.Context, clientID string, success bool) {
	h.server.Instrumentation.Metrics().RecordCallbackProcessed(ctx, clientID, success)
}

// validPromptValues defines the allowed values for the OIDC prompt parameter.
// Per OpenID Connect Core 1.0 Section 3.1.2.1, valid values are:
// - "none": No UI displayed (silent auth)
// - "login": Force re-authentication
// - "consent": Force consent screen
// - "select_account": Force account selection
//
// Multiple values can be space-separated (e.g., "login consent").
// Empty string is valid (no prompt parameter).
var validPromptValues = map[string]bool{
	"none":           true,
	"login":          true,
	"consent":        true,
	"select_account": true,
}

// validatePrompt validates the prompt parameter value.
// Returns the validated prompt string (may be truncated) or empty string if invalid.
// Multiple space-separated values are supported per OIDC spec.
func validatePrompt(prompt string) string {
	if prompt == "" {
		return ""
	}

	// Enforce length limit first (defense against DoS)
	if len(prompt) > oauth.MaxPromptLength {
		return "" // Reject oversized prompt values
	}

	// Validate each space-separated value
	parts := strings.Fields(prompt)
	if len(parts) == 0 {
		return ""
	}
	for _, part := range parts {
		if !validPromptValues[part] {
			// Unknown prompt value - reject entire prompt for security
			// (could be injection attempt or typo; let IdP handle defaults)
			return ""
		}
	}

	normalized := strings.Join(parts, " ")
	if len(normalized) > oauth.MaxPromptLength {
		return ""
	}

	return normalized
}

// parseOIDCOptions extracts and validates OIDC parameters from the query string
// for upstream IdP forwarding. Returns nil when no valid parameters are present.
// Oversized values for non-nonce params are silently dropped. Oversized nonce
// is a hard rejection because the parameter is a security primitive — silent
// truncation would either skip enforcement or persist a value the client did
// not actually send.
func parseOIDCOptions(query url.Values) (*providers.AuthorizationURLOptions, error) {
	prompt := validatePrompt(query.Get("prompt"))
	loginHint := dropIfOversize(query.Get("login_hint"), oauth.MaxLoginHintLength)
	idTokenHint := dropIfOversize(query.Get("id_token_hint"), oauth.MaxIDTokenHintLength)
	acrValues := dropIfOversize(query.Get("acr_values"), oauth.MaxACRValuesLength)
	maxAge := parseMaxAgeQueryValue(query.Get("max_age"))
	nonce := query.Get("nonce")

	if len(nonce) > oauth.MaxNonceLength {
		return nil, fmt.Errorf("nonce parameter exceeds %d characters", oauth.MaxNonceLength)
	}

	if prompt == "" && loginHint == "" && idTokenHint == "" && maxAge == nil && acrValues == "" && nonce == "" {
		return nil, nil
	}

	return &providers.AuthorizationURLOptions{
		Prompt:      prompt,
		LoginHint:   loginHint,
		IDTokenHint: idTokenHint,
		MaxAge:      maxAge,
		ACRValues:   acrValues,
		Nonce:       nonce,
	}, nil
}

// parseMaxAgeQueryValue parses the OIDC max_age parameter to *int. Returns nil
// for missing, oversized, non-numeric, negative, or out-of-range values.
func parseMaxAgeQueryValue(raw string) *int {
	if raw == "" || len(raw) > oauth.MaxMaxAgeLength {
		return nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 || v > oauth.MaxMaxAgeSeconds {
		return nil
	}
	return &v
}
