package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/giantswarm/mcp-oauth/internal/traced"

	"golang.org/x/sync/singleflight"

	"github.com/giantswarm/mcp-oauth/internal/egress"
	"github.com/giantswarm/mcp-oauth/internal/proxytunnel"
)

const (
	// maxDiscoveryDocumentSize is the maximum allowed size for a discovery document response.
	// OIDC discovery documents are typically <10KB. 1MB provides a generous safety margin
	// while preventing memory exhaustion attacks from malicious servers.
	maxDiscoveryDocumentSize = 1024 * 1024 // 1MB

	// maxRedirects is the maximum number of HTTP redirects to follow during discovery.
	// Limited to prevent redirect loops and SSRF via redirect chains.
	maxRedirects = 3
)

// DiscoveryDocument represents an OIDC discovery document.
// It contains the OpenID Connect provider metadata as defined in RFC 8414.
type DiscoveryDocument struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitempty"`
	JWKSUri                           string   `json:"jwks_uri"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
}

// DiscoveryStatusError is returned by Discover when the discovery endpoint
// answers with a status other than 200 OK. Match it with errors.As to tell an
// unavailable IdP (5xx, 429) from a rejected request.
type DiscoveryStatusError struct {
	StatusCode int
}

func (e *DiscoveryStatusError) Error() string {
	return fmt.Sprintf("OIDC discovery failed with status %d", e.StatusCode)
}

// cachedDocument holds a discovery document with its fetch timestamp.
type cachedDocument struct {
	document  *DiscoveryDocument
	fetchedAt time.Time
}

// DiscoveryClient fetches and caches OIDC discovery documents.
// It validates the issuer identifier and enforces HTTPS for all discovered
// endpoints. The issuer is operator configuration, so private addresses are
// allowed; the default HTTP client refuses a redirect to a host that is or
// resolves to an internal address.
//
// The client is thread-safe and can be used concurrently from multiple goroutines.
// Cold-cache fetches for the same issuer URL are coalesced via singleflight so
// a fleet bounce cannot stampede the IdP.
type DiscoveryClient struct {
	httpClient     *http.Client
	cache          sync.Map // issuerURL -> *cachedDocument
	cacheTTL       time.Duration
	logger         *slog.Logger
	skipValidation bool // Internal: skip URL validation for testing only
	timeProvider   timeProvider
	fetchGroup     singleflight.Group
}

// NewDiscoveryClient creates a new OIDC discovery client with default configuration.
//
// Parameters:
//   - httpClient: HTTP client to use for requests (nil uses default with 10s timeout)
//   - cacheTTL: Time-to-live for cached discovery documents (0 uses default 1 hour)
//   - logger: Logger for debug/info messages (nil uses default logger)
//
// Example:
//
//	client := oidc.NewDiscoveryClient(nil, 1*time.Hour, slog.Default())
//	doc, err := client.Discover(ctx, "https://dex.example.com")
func NewDiscoveryClient(httpClient *http.Client, cacheTTL time.Duration, logger *slog.Logger) *DiscoveryClient {
	if httpClient == nil {
		// SECURITY: Configure HTTP client with redirect validation to prevent
		// SSRF via redirect chains (e.g., redirect to private IP after initial validation)
		httpClient = &http.Client{
			Transport: traced.Default(),
			Timeout:   DefaultHTTPTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// Limit number of redirects to prevent loops
				if len(via) >= maxRedirects {
					return fmt.Errorf("stopped after %d redirects", maxRedirects)
				}
				// SECURITY: Validate redirect target URL for SSRF protection
				if err := ValidateExternalURL(req.URL.String(), "redirect target"); err != nil {
					return fmt.Errorf("invalid redirect target: %w", err)
				}
				return refuseInternalRedirectTarget(req)
			},
		}
	}
	if cacheTTL == 0 {
		cacheTTL = DefaultCacheTTL
	}
	if logger == nil {
		logger = slog.Default()
	}

	return &DiscoveryClient{
		httpClient:   httpClient,
		cacheTTL:     cacheTTL,
		logger:       logger,
		timeProvider: realTime{},
	}
}

// refuseInternalRedirectTarget resolves a redirect target's host and refuses
// it when any address is internal, by the guard of the outbound package. The
// operator-configured issuer may be private; a host it redirects to may not.
// The check runs at redirect time, not at connect time: the default discovery
// client keeps the standard dialer so that a private issuer and a proxy that
// allows by domain name keep working.
func refuseInternalRedirectTarget(req *http.Request) error {
	host := req.URL.Hostname()
	ips, err := net.DefaultResolver.LookupIP(req.Context(), "ip", host)
	if err != nil {
		return fmt.Errorf("invalid redirect target: DNS resolution failed for %q: %w", host, err)
	}
	for _, ip := range ips {
		if egress.Restricted(ip) {
			return fmt.Errorf("invalid redirect target: %w: %q resolves to private/internal IP %s", ErrRestrictedAddress, host, ip)
		}
	}
	return nil
}

// WithSkipValidation returns a [DiscoveryOption] that disables issuer URL
// validation, including the HTTPS requirement, on the discovery client.
// Intended exclusively for unit tests that serve discovery over plain HTTP
// httptest listeners. Production callers must not use this option.
func WithSkipValidation() DiscoveryOption {
	return func(c *DiscoveryClient) { c.skipValidation = true }
}

// DiscoveryOption is a functional option for [NewDiscoveryClientWithOptions].
type DiscoveryOption func(*DiscoveryClient)

// NewDiscoveryClientWithOptions creates a discovery client applying the given
// options after default initialization. Use [WithSkipValidation] only in tests.
func NewDiscoveryClientWithOptions(httpClient *http.Client, cacheTTL time.Duration, logger *slog.Logger, opts ...DiscoveryOption) *DiscoveryClient {
	client := NewDiscoveryClient(httpClient, cacheTTL, logger)
	for _, opt := range opts {
		opt(client)
	}
	return client
}

// Discover fetches the OIDC discovery document for an issuer.
// It validates the operator-configured issuer identifier and caches results.
//
// Security Features:
//   - Issuer identifier syntax validation via ValidateIssuerURL
//   - HTTPS enforcement for issuer and all discovered endpoints
//   - The document's issuer must be identical to issuerURL (no normalization)
//   - Document caching with TTL to reduce attack surface
//
// Example:
//
//	doc, err := client.Discover(ctx, "https://dex.example.com")
//	if err != nil {
//	    return fmt.Errorf("discovery failed: %w", err)
//	}
//	// Use doc.AuthorizationEndpoint, doc.TokenEndpoint, etc.
func (c *DiscoveryClient) Discover(ctx context.Context, issuerURL string) (*DiscoveryDocument, error) {
	// Test clients may use HTTP listeners; production issuers require HTTPS.
	if !c.skipValidation {
		if err := ValidateIssuerURL(issuerURL); err != nil {
			return nil, fmt.Errorf("invalid issuer URL: %w", err)
		}
	}

	if doc, ok := c.cachedFresh(issuerURL); ok {
		return doc, nil
	}

	// DoChan + a leader ctx detached from caller cancellation: each caller
	// selects on its own ctx vs the shared result channel. One caller's
	// cancellation cannot poison the others, and the shared fetch completes
	// and caches its result for any caller still listening or any future
	// cache reader. When the client has a Timeout, the leader ctx carries it
	// as its deadline, so the redirect check's DNS lookup, which runs outside
	// the http.Client.Timeout bound, shares the same budget. A client with
	// a zero Timeout keeps no limit, as its owner chose.
	ch := c.fetchGroup.DoChan(issuerURL, func() (any, error) {
		if doc, ok := c.cachedFresh(issuerURL); ok {
			return doc, nil
		}
		leaderCtx := context.WithoutCancel(ctx)
		if timeout := c.httpClient.Timeout; timeout > 0 {
			var cancel context.CancelFunc
			leaderCtx, cancel = context.WithTimeout(leaderCtx, timeout)
			defer cancel()
		}
		return c.fetchAndCache(leaderCtx, issuerURL)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*DiscoveryDocument), nil
	}
}

// cachedFresh returns a cached document for issuerURL when its age is within
// cacheTTL; ok is false on cache miss, expiry, or corruption.
func (c *DiscoveryClient) cachedFresh(issuerURL string) (*DiscoveryDocument, bool) {
	cached, ok := c.cache.Load(issuerURL)
	if !ok {
		return nil, false
	}
	doc, ok := cached.(*cachedDocument)
	if !ok {
		c.logger.Error("cache corruption: invalid type", "issuer", issuerURL)
		c.cache.Delete(issuerURL)
		return nil, false
	}
	if c.timeProvider.Since(doc.fetchedAt) >= c.cacheTTL {
		c.logger.Debug("OIDC discovery cache expired", "issuer", issuerURL)
		return nil, false
	}
	c.logger.Debug("OIDC discovery cache hit", "issuer", issuerURL)
	return doc.document, true
}

func (c *DiscoveryClient) fetchAndCache(ctx context.Context, issuerURL string) (*DiscoveryDocument, error) {
	discoveryURL := issuerURL
	if len(discoveryURL) == 0 {
		return nil, fmt.Errorf("issuer URL is empty")
	}
	if discoveryURL[len(discoveryURL)-1] != '/' {
		discoveryURL += "/"
	}
	discoveryURL += ".well-known/openid-configuration"

	c.logger.Debug("Fetching OIDC discovery document", "url", discoveryURL)

	req, err := http.NewRequestWithContext(ctx, "GET", discoveryURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create discovery request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		var refused *proxytunnel.ConnectRefusedError
		if errors.As(err, &refused) {
			return nil, fmt.Errorf("failed to fetch OIDC discovery document: %w (the HTTPS_PROXY proxy refused the tunnel to the issuer: add the issuer host to NO_PROXY or allow it on the proxy)", err)
		}
		return nil, fmt.Errorf("failed to fetch OIDC discovery document: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, &DiscoveryStatusError{StatusCode: resp.StatusCode}
	}

	// SECURITY: Limit response body size to prevent memory exhaustion attacks
	// Discovery documents are typically <10KB, 1MB is a generous safety margin
	limitedBody := http.MaxBytesReader(nil, resp.Body, maxDiscoveryDocumentSize)
	defer func() {
		_ = limitedBody.Close()
	}()

	var doc DiscoveryDocument
	if err := json.NewDecoder(limitedBody).Decode(&doc); err != nil {
		return nil, fmt.Errorf("failed to decode discovery document: %w", err)
	}

	// SECURITY: Validate all endpoints use HTTPS
	if err := c.validateDocument(&doc); err != nil {
		return nil, fmt.Errorf("invalid discovery document: %w", err)
	}

	// OpenID Connect Discovery 1.0 §4.3 and RFC 8414 §3.3: the issuer in the
	// document must be identical to the issuer the document was fetched for,
	// compared without normalization; otherwise the document must not be used.
	if doc.Issuer != issuerURL {
		return nil, fmt.Errorf("invalid discovery document: issuer %q does not match the configured issuer %q", doc.Issuer, issuerURL)
	}

	c.cache.Store(issuerURL, &cachedDocument{
		document:  &doc,
		fetchedAt: c.timeProvider.Now(),
	})

	c.logger.Debug("OIDC discovery successful",
		"issuer", issuerURL,
		"authorization_endpoint", doc.AuthorizationEndpoint,
		"token_endpoint", doc.TokenEndpoint)

	return &doc, nil
}

// validateDocument validates security properties of discovery document.
// All endpoints must use HTTPS to prevent credential leakage.
func (c *DiscoveryClient) validateDocument(doc *DiscoveryDocument) error {
	// SECURITY: All required endpoints must use HTTPS
	endpoints := []struct {
		name string
		url  string
	}{
		{"issuer", doc.Issuer},
		{"authorization_endpoint", doc.AuthorizationEndpoint},
		{"token_endpoint", doc.TokenEndpoint},
		{"jwks_uri", doc.JWKSUri},
	}

	for _, endpoint := range endpoints {
		if endpoint.url == "" {
			return fmt.Errorf("%s is required but missing", endpoint.name)
		}
		if err := ValidateHTTPSURL(endpoint.url, endpoint.name); err != nil {
			return err
		}
	}

	// Optional endpoints that must be HTTPS if present
	optionalEndpoints := []struct {
		name string
		url  string
	}{
		{"userinfo_endpoint", doc.UserInfoEndpoint},
		{"revocation_endpoint", doc.RevocationEndpoint},
	}

	for _, endpoint := range optionalEndpoints {
		if endpoint.url != "" {
			if err := ValidateHTTPSURL(endpoint.url, endpoint.name); err != nil {
				return err
			}
		}
	}

	return nil
}

// ClearCache clears the discovery document cache.
// This is useful for forcing a refresh of all cached documents.
//
// Example:
//
//	client.ClearCache() // Force refresh on next Discover() call
func (c *DiscoveryClient) ClearCache() {
	count := 0
	c.cache.Range(func(key, _ any) bool {
		c.cache.Delete(key)
		count++
		return true
	})
	c.logger.Debug("OIDC discovery cache cleared", "entries_removed", count)
}
