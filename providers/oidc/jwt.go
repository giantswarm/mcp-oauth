// Package oidc provides OIDC (OpenID Connect) utilities for OAuth providers.
package oidc

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/sync/singleflight"

	"github.com/giantswarm/mcp-oauth/internal/egress"
	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/privateaddr"
)

// JWKSClient fetches and caches JWKS (JSON Web Key Sets) for JWT validation.
// It provides SSRF protection and caches keys with configurable TTL.
//
// The client is thread-safe and can be used concurrently from multiple goroutines.
type JWKSClient struct {
	httpClient          *http.Client
	cache               sync.Map // jwksURI -> *cachedJWKS
	cacheTTL            time.Duration
	logger              *slog.Logger
	timeProvider        timeProvider
	allowPrivateIP      bool                // When true, SSRF protection is disabled for private IdP deployments
	allowPrivateIPHosts privateaddr.HostSet // hosts whose JWKS URL may resolve to RFC 1918 / RFC 4193 addresses

	// refetchGroup coalesces unknown-kid fetches per URI. refetchBackoff
	// bounds sequential attempts (0 uses DefaultJWKSRefetchBackoff), with
	// lastRefetch recording the last attempt time per URI.
	refetchBackoff time.Duration
	refetchGroup   singleflight.Group
	lastRefetch    sync.Map // jwksURI -> jwksRefetchAttempt
}

type jwksRefetchAttempt struct {
	attemptedAt time.Time
	err         error
}

// JWKSStatusError is returned when the JWKS endpoint answers with a status
// other than 200 OK. Match it with errors.As to tell an unavailable IdP (5xx,
// 429) from a rejected request.
type JWKSStatusError struct {
	StatusCode int
}

func (e *JWKSStatusError) Error() string {
	return fmt.Sprintf("JWKS fetch failed with status %d", e.StatusCode)
}

// cachedJWKS holds a JWKS with its fetch timestamp.
type cachedJWKS struct {
	keys      *jose.JSONWebKeySet
	fetchedAt time.Time
}

const (
	// maxJWKSDocumentSize is the maximum allowed size for a JWKS response.
	// JWKS documents are typically a few KB. 1MB is a generous safety margin
	// to prevent memory exhaustion attacks from malicious JWKS endpoints.
	maxJWKSDocumentSize = 1024 * 1024 // 1MB

	// maxJWKSKeyCount is the maximum number of keys allowed in a JWKS.
	// This prevents memory exhaustion from malicious endpoints returning
	// millions of keys. 100 keys is far more than any legitimate provider needs.
	maxJWKSKeyCount = 100
)

// supportedSignatureAlgorithms is the closed set of asymmetric algorithms
// accepted for ID-token signature verification. HMAC variants and "none" are
// absent by design — accepting them would enable algorithm-confusion attacks
// where an attacker who knows the public key signs with HS256 using the public
// key bytes as the secret. The set is enforced by jose.ParseSigned, which
// rejects any token whose alg header is not in the list.
var supportedSignatureAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
}

// JWKSClientOptions contains optional configuration for JWKSClient.
type JWKSClientOptions struct {
	// HTTPClient is the HTTP client to use for requests.
	// If nil, an appropriate client is created based on AllowPrivateIP setting.
	HTTPClient *http.Client

	// CacheTTL is the time-to-live for cached JWKS (0 uses default 1 hour).
	CacheTTL time.Duration

	// Logger is the logger for debug/info messages (nil uses default logger).
	Logger *slog.Logger

	// AllowPrivateIP allows JWKS endpoints to resolve to private IP addresses
	// and makes the client honor HTTP_PROXY, HTTPS_PROXY and NO_PROXY.
	// WARNING: Reduces SSRF protection. Only enable for internal/VPN deployments
	// where the IdP legitimately runs on private networks.
	AllowPrivateIP bool

	// AllowPrivateIPHosts lists hostnames whose JWKS URLs are permitted to
	// resolve to RFC 1918 and RFC 4193 addresses; loopback, link-local and
	// unspecified addresses stay refused for them. Hosts match
	// case-insensitively and ignore one trailing dot. All other hosts remain
	// subject to the normal SSRF/DNS-rebinding guard. Prefer this over
	// AllowPrivateIP when the private endpoint is a known in-cluster service
	// (e.g. muster.agent-platform.svc.cluster.local). Ignored when
	// AllowPrivateIP is true.
	AllowPrivateIPHosts []string

	// RootCAs is the CA pool used to verify the JWKS endpoint's TLS certificate
	// (e.g. an internal-CA Dex). It applies on every dial posture, including the
	// default SSRF-safe one. The pool replaces the system roots rather than
	// extending them. nil uses the system pool. Ignored when HTTPClient is
	// provided.
	RootCAs *x509.CertPool
}

// NewJWKSClient creates a new JWKS client with default configuration.
//
// Parameters:
//   - httpClient: HTTP client to use for requests (nil uses SSRF-safe client with DNS rebinding protection)
//   - cacheTTL: Time-to-live for cached JWKS (0 uses default 1 hour)
//   - logger: Logger for debug/info messages (nil uses default logger)
//
// Security Features (when httpClient is nil):
//   - DNS Rebinding Protection: Validates resolved IPs at connection time
//   - SSRF Protection: Blocks private, loopback, and link-local addresses
//   - TLS Verification: Uses default TLS settings
func NewJWKSClient(httpClient *http.Client, cacheTTL time.Duration, logger *slog.Logger) *JWKSClient {
	return NewJWKSClientWithOptions(JWKSClientOptions{
		HTTPClient:     httpClient,
		CacheTTL:       cacheTTL,
		Logger:         logger,
		AllowPrivateIP: false,
	})
}

// NewJWKSClientWithOptions creates a new JWKS client with configurable options.
// This allows fine-grained control over SSRF protection for private IdP deployments.
//
// When AllowPrivateIP is true:
//   - SSRF protection is disabled (private, loopback, and link-local IPs are allowed)
//   - HTTPS is still enforced
//   - A warning is logged about reduced security
//
// Security Features:
//   - TLS Verification: enforced (never InsecureSkipVerify); every client
//     verifies against opts.RootCAs when provided, otherwise the system pool
//   - Response Size Limit: Limits response body to 1MB
//   - Key Count Limit: Limits JWKS to 100 keys
//
// Example:
//
//	client := NewJWKSClientWithOptions(JWKSClientOptions{
//	    AllowPrivateIP: true,  // For internal Dex
//	    RootCAs:        internalCAPool,
//	    Logger:         logger,
//	})
func NewJWKSClientWithOptions(opts JWKSClientOptions) *JWKSClient {
	httpClient := opts.HTTPClient
	if httpClient == nil {
		switch {
		case opts.AllowPrivateIP:
			httpClient = NewDefaultDialHTTPClient(DefaultHTTPTimeout, opts.RootCAs)
		case len(opts.AllowPrivateIPHosts) > 0:
			httpClient = NewHostScopedPrivateIPHTTPClient(opts.AllowPrivateIPHosts, DefaultHTTPTimeout, opts.RootCAs)
		default:
			// SECURITY: SSRF-safe client validates resolved IPs at connection
			// time (DNS rebinding protection) and blocks private, loopback, and
			// link-local addresses.
			httpClient = NewSSRFSafeHTTPClient(DefaultHTTPTimeout, opts.RootCAs)
		}
	}

	cacheTTL := opts.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = DefaultCacheTTL
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &JWKSClient{
		httpClient:          httpClient,
		cacheTTL:            cacheTTL,
		logger:              logger,
		timeProvider:        realTime{},
		allowPrivateIP:      opts.AllowPrivateIP,
		allowPrivateIPHosts: privateaddr.NewHostSet(opts.AllowPrivateIPHosts),
		refetchBackoff:      DefaultJWKSRefetchBackoff,
	}
}

// FetchJWKS fetches the JWKS from a given URI with caching.
// Uses HTTPS validation and SSRF protection for security.
//
// Security Features:
//   - SSRF Protection: Validates URI to block private IPs, loopback, and link-local addresses
//     (unless AllowPrivateIP is enabled for private IdP deployments)
//   - HTTPS Enforcement: Always requires HTTPS (even with AllowPrivateIP)
//   - Response Size Limit: Limits response body to 1MB to prevent memory exhaustion
//   - Key Count Limit: Limits JWKS to 100 keys to prevent memory exhaustion
//   - Caching: Reduces attack surface by caching valid responses
func (c *JWKSClient) FetchJWKS(ctx context.Context, jwksURI string) (*jose.JSONWebKeySet, error) {
	return c.fetchJWKS(ctx, jwksURI, false)
}

// cachedFresh returns the cached JWKS for jwksURI when present and still within
// the cache TTL.
func (c *JWKSClient) cachedFresh(jwksURI string) (*jose.JSONWebKeySet, bool) {
	cached, ok := c.cache.Load(jwksURI)
	if !ok {
		return nil, false
	}
	doc, ok := cached.(*cachedJWKS)
	if !ok || c.timeProvider.Since(doc.fetchedAt) >= c.cacheTTL {
		return nil, false
	}
	return doc.keys, true
}

func (c *JWKSClient) isAllowedPrivateIPHost(host string) bool {
	return c.allowPrivateIPHosts.Contains(host)
}

// validateJWKSURL enforces the SSRF/HTTPS policy for a JWKS fetch: private and
// loopback addresses are rejected unless allowPrivateIP is set, and HTTPS is
// always required.
func (c *JWKSClient) validateJWKSURL(jwksURI string, logger *slog.Logger) error {
	if c.allowPrivateIP {
		if err := ValidateHTTPSURL(jwksURI, "JWKS URI"); err != nil {
			return fmt.Errorf("invalid JWKS URI: %w", err)
		}
		logger.Debug("Fetching JWKS with private IP allowance", "uri", jwksURI, "allow_private_ip", true)
		return nil
	}
	if len(c.allowPrivateIPHosts) > 0 {
		parsed, err := url.Parse(jwksURI)
		if err != nil {
			return fmt.Errorf("invalid JWKS URI: %w", err)
		}
		host := parsed.Hostname()
		if c.isAllowedPrivateIPHost(host) {
			if err := ValidateHTTPSURL(jwksURI, "JWKS URI"); err != nil {
				return fmt.Errorf("invalid JWKS URI: %w", err)
			}
			logger.Debug("Fetching JWKS with host-scoped private IP allowance", "uri", jwksURI, "allowed_host", host)
			return nil
		}
	}
	if err := ValidateExternalURL(jwksURI, "JWKS URI"); err != nil {
		return fmt.Errorf("invalid JWKS URI: %w", err)
	}
	logger.Debug("Fetching JWKS", "uri", jwksURI)
	return nil
}

// fetchJWKS is FetchJWKS with an explicit cache-bypass switch. forceRefresh
// skips the cache-freshness check and always performs a network fetch (still
// subject to SSRF/HTTPS validation and the size/key-count limits), then
// refreshes the cache. It is used by the unknown-kid refetch path to pick up
// an issuer's rotated signing key without waiting for the cache TTL.
func (c *JWKSClient) fetchJWKS(ctx context.Context, jwksURI string, forceRefresh bool) (*jose.JSONWebKeySet, error) {
	logger := c.logger
	if logger == nil {
		logger = slog.Default()
	}

	if !forceRefresh {
		if keys, ok := c.cachedFresh(jwksURI); ok {
			logger.Debug("JWKS cache hit", "uri", jwksURI)
			return keys, nil
		}
	}

	if err := c.validateJWKSURL(jwksURI, logger); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create JWKS request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, &JWKSStatusError{StatusCode: resp.StatusCode}
	}

	limitedBody := http.MaxBytesReader(nil, resp.Body, maxJWKSDocumentSize)
	defer func() { _ = limitedBody.Close() }()

	var jwks jose.JSONWebKeySet
	if err := json.NewDecoder(limitedBody).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("failed to decode JWKS: %w", err)
	}

	if len(jwks.Keys) > maxJWKSKeyCount {
		return nil, fmt.Errorf("JWKS contains too many keys (%d > %d)", len(jwks.Keys), maxJWKSKeyCount)
	}

	c.cache.Store(jwksURI, &cachedJWKS{
		keys:      &jwks,
		fetchedAt: c.timeProvider.Now(),
	})

	logger.Debug("JWKS fetched successfully", "uri", jwksURI, "key_count", len(jwks.Keys))

	return &jwks, nil
}

// refetchForUnknownKid coalesces refetches per URI and bounds them by
// DefaultHTTPTimeout, independently of individual callers' cancellation.
// Sequential attempts obey refetchBackoff; callers in that window receive
// the freshest cached set, or nil when no fresh set exists. A failed fetch's
// error persists through backoff so an outage remains a retryable error.
func (c *JWKSClient) refetchForUnknownKid(ctx context.Context, jwksURI string) (*jose.JSONWebKeySet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	backoff := c.refetchBackoff
	if backoff <= 0 {
		backoff = DefaultJWKSRefetchBackoff
	}

	result := c.refetchGroup.DoChan(jwksURI, func() (any, error) {
		if last, ok := c.lastRefetch.Load(jwksURI); ok {
			if lastAttempt, ok := last.(jwksRefetchAttempt); ok && c.timeProvider.Since(lastAttempt.attemptedAt) < backoff {
				keys, _ := c.cachedFresh(jwksURI)
				return keys, lastAttempt.err
			}
		}
		attemptedAt := c.timeProvider.Now()

		fetchContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultHTTPTimeout)
		defer cancel()
		keys, err := c.fetchJWKS(fetchContext, jwksURI, true)
		c.lastRefetch.Store(jwksURI, jwksRefetchAttempt{attemptedAt: attemptedAt, err: err})
		if err != nil {
			c.logger.Warn("JWKS refetch after unknown kid failed", "uri", jwksURI, "error", err)
		}
		return keys, err
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case completed := <-result:
		if completed.Err != nil {
			return nil, completed.Err
		}
		return completed.Val.(*jose.JSONWebKeySet), nil
	}
}

// IsJWT checks if a token string looks like a JWT (has 3 parts separated by dots).
// This is a quick syntactic check, not cryptographic validation.
func IsJWT(token string) bool {
	parts := strings.Split(token, ".")
	return len(parts) == 3 && len(parts[0]) > 0 && len(parts[1]) > 0 && len(parts[2]) > 0
}

// ParseUnverifiedClaims extracts claims from a JWT without verifying the signature.
// This is useful for routing decisions (e.g., checking audience) before full validation.
// SECURITY: Never trust the claims returned from this function for authorization decisions.
func ParseUnverifiedClaims(tokenString string) (map[string]any, error) {
	var claims map[string]any
	if err := UnmarshalUnverifiedClaims(tokenString, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// UnmarshalUnverifiedClaims decodes a JWT's payload into v without verifying
// the signature, for callers that want typed claims (e.g. a struct with
// josejwt.Audience) rather than the map ParseUnverifiedClaims returns.
// SECURITY: same caveat as ParseUnverifiedClaims; only decode a token whose
// signature has been verified when the claims feed a decision.
func UnmarshalUnverifiedClaims(tokenString string, v any) error {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return fmt.Errorf("not a JWT: expected 3 non-empty segments")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("failed to decode JWT payload: %w", err)
	}
	if err := json.Unmarshal(payload, v); err != nil {
		return fmt.Errorf("failed to unmarshal JWT claims: %w", err)
	}
	return nil
}

// GetAudienceFromClaims extracts the audience claim from JWT claims.
// The audience can be a single string or an array of strings.
// Returns nil if no audience is present.
func GetAudienceFromClaims(claims map[string]any) []string {
	aud, ok := claims["aud"]
	if !ok {
		return nil
	}

	if audStr, ok := aud.(string); ok {
		if audStr == "" {
			return nil
		}
		return []string{audStr}
	}

	if audSlice, ok := aud.([]any); ok {
		result := make([]string, 0, len(audSlice))
		for _, a := range audSlice {
			if s, ok := a.(string); ok && s != "" {
				result = append(result, s)
			}
		}
		return result
	}

	return nil
}

// ActorClaim is the RFC 8693 §4.1 act claim decoded from an OIDC token or
// mcp-oauth-issued access token. Issuer and Subject are optional identity
// fields supplied by the token issuer's actor profile; neither is inferred
// from the containing token.
//
// Act carries the prior actor (RFC 8693 §4.1 nested act): in a multi-hop A2A
// chain human → agentA → agentB, a token issued for the second hop has
// Act = agentB and Act.Act = agentA. Nil at the end of the chain.
type ActorClaim struct {
	Issuer  string      `json:"iss,omitempty"`
	Subject string      `json:"sub,omitempty"`
	Act     *ActorClaim `json:"act,omitempty"`
}

// Chain flattens a nested act claim into a slice ordered from the outermost
// (most recent) actor to the innermost, each element stripped of its own nested
// Act. Returns nil for a nil receiver. Only the first element, the current
// actor, may be used for access control; the others are prior actors and are
// informational only (RFC 8693 §4.1).
func (c *ActorClaim) Chain() []ActorClaim {
	var chain []ActorClaim
	for a := c; a != nil; a = a.Act {
		chain = append(chain, ActorClaim{Issuer: a.Issuer, Subject: a.Subject})
	}
	return chain
}

// IDTokenClaims represents the standard claims in an OIDC ID token. The
// embedded josejwt.Claims carries the registered claims (iss, sub, aud, exp,
// nbf, iat, jti); the additional fields are OIDC-specific extensions defined
// by OpenID Connect Core 1.0 §5.1.
type IDTokenClaims struct {
	josejwt.Claims

	// AuthorizedParty is the OIDC azp claim; ClientID is the access-token client_id.
	AuthorizedParty string `json:"azp,omitempty"`
	ClientID        string `json:"client_id,omitempty"`

	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"email_verified,omitempty"`
	Name          string   `json:"name,omitempty"`
	GivenName     string   `json:"given_name,omitempty"`
	FamilyName    string   `json:"family_name,omitempty"`
	Picture       string   `json:"picture,omitempty"`
	Locale        string   `json:"locale,omitempty"`
	Groups        []string `json:"groups,omitempty"`

	// Nonce is the OIDC `nonce` claim. Callers compare it to the expected value
	// via ValidateNonceClaim; this struct does not enforce equality.
	Nonce string `json:"nonce,omitempty"`

	// Act is the RFC 8693 §4.1 delegation claim. Non-nil only in tokens that
	// were issued via a token-exchange with a validated actor_token.
	Act *ActorClaim `json:"act,omitempty"`

	// Scope is the scope claim (RFC 8693 §4.2, RFC 9068 §2.2.3).
	Scope ScopeClaim `json:"scope,omitempty"`

	// Raw holds every claim of the validated token, those above included,
	// as decoded from JSON.
	Raw map[string]any `json:"-"`
}

// ScopeClaim is a scope claim, the space-delimited JSON string RFC 8693 §4.2
// defines. Any other JSON type fails to decode, so a token carrying one is
// refused.
type ScopeClaim []string

// MarshalJSON encodes the scopes as one space-delimited string.
func (s ScopeClaim) MarshalJSON() ([]byte, error) {
	return json.Marshal(strings.Join(s, " "))
}

// UnmarshalJSON decodes a space-delimited string.
func (s *ScopeClaim) UnmarshalJSON(data []byte) error {
	var joined string
	if err := json.Unmarshal(data, &joined); err != nil {
		return fmt.Errorf("scope claim: want a space-delimited string: %w", err)
	}
	*s = strings.Fields(joined)
	return nil
}

// ErrKeyNotFound is returned (wrapped) when a JWT's kid header does not match
// any key in the JWKS. ValidateIDToken uses errors.Is against this to decide
// whether to force a bounded JWKS refetch (the issuer may have rotated its
// signing key after the JWKS was cached).
var ErrKeyNotFound = errors.New("key not found in JWKS")

// ErrRestrictedAddress is returned (wrapped) when the SSRF guard refuses to
// dial a host because it resolves to a private, loopback, link-local or
// otherwise restricted address. The refusal is a policy decision, not a
// failure to reach the host, so retrying the same request cannot succeed.
var ErrRestrictedAddress = egress.ErrRefusedDestination

// ErrJWKSFetchFailed is returned (wrapped) by ValidateIDToken when the JWKS
// to verify the token against could not be fetched, either at first or on the
// refetch for a kid the cached set lacks. The wrapped cause tells a transient
// failure (JWKSStatusError 5xx, a network error) from a permanent one
// (ErrRestrictedAddress, a 4xx, an invalid JWKS URI).
var ErrJWKSFetchFailed = errors.New("failed to fetch JWKS")

// ErrIssuerMismatch is returned (wrapped) when a JWT's iss claim does not match
// the expected issuer.
var ErrIssuerMismatch = errors.New("issuer mismatch")

// ErrTokenExpired is returned (wrapped) when a JWT's exp claim is in the past
// beyond the configured leeway. Wraps the underlying go-jose sentinel so
// errors.Is against either this or josejwt.ErrExpired works.
var ErrTokenExpired = errors.New("token expired")

// ErrTokenNotValidYet is returned (wrapped) when a JWT's nbf claim is in the
// future beyond the configured leeway.
var ErrTokenNotValidYet = errors.New("token not valid yet")

// ErrNonceMismatch is returned by ValidateNonceClaim when the expected nonce
// is non-empty and either does not equal the claim or the claim is absent.
var ErrNonceMismatch = errors.New("nonce mismatch")

// ValidateNonceClaim returns nil when expectedNonce is empty; otherwise it
// requires claimNonce to equal expectedNonce under a constant-time compare.
func ValidateNonceClaim(claimNonce, expectedNonce string) error {
	if expectedNonce == "" {
		return nil
	}
	if claimNonce == "" {
		return fmt.Errorf("%w: claim absent", ErrNonceMismatch)
	}
	if subtle.ConstantTimeCompare([]byte(claimNonce), []byte(expectedNonce)) != 1 {
		return ErrNonceMismatch
	}
	return nil
}

// ValidateIDToken validates an ID token (JWT) using the provider's JWKS.
// This is used for SSO token forwarding where ID tokens are passed as Bearer tokens.
//
// Validation includes:
//   - Signature verification using JWKS (alg pinned to the supported asymmetric set)
//   - Expiration check (exp claim, required)
//   - Not-before check (nbf claim, validated if present)
//   - Issued-at validation (iat claim, validated if present)
//   - Clock skew tolerance (DefaultClockSkewLeeway = 30 seconds)
//   - Issuer validation (if expectedIssuer is non-empty)
//   - Audience validation (checks if any audience matches trustedAudiences)
//
// Returns the parsed claims if validation succeeds.
func ValidateIDToken(ctx context.Context, tokenString string, jwksClient *JWKSClient, jwksURI, expectedIssuer string, trustedAudiences []string) (*IDTokenClaims, error) {
	jwks, err := jwksClient.FetchJWKS(ctx, jwksURI)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrJWKSFetchFailed, err)
	}

	claims, err := parseAndValidateToken(tokenString, jwks)
	if errors.Is(err, ErrKeyNotFound) {
		// The cached JWKS predates an issuer key rotation: the token's kid is
		// absent from the cached set, but the issuer is now serving it. Force a
		// bounded refetch and retry once before rejecting, so a single rotation
		// doesn't fail every token until the process restarts.
		refreshed, refreshError := jwksClient.refetchForUnknownKid(ctx, jwksURI)
		if refreshError != nil {
			return nil, fmt.Errorf("%w on refetch for an unknown kid: %w", ErrJWKSFetchFailed, refreshError)
		}
		if refreshed != nil {
			claims, err = parseAndValidateToken(tokenString, refreshed)
		}
	}
	if err != nil {
		return nil, err
	}

	if err := validateTimeAndIssuer(claims, expectedIssuer); err != nil {
		return nil, err
	}

	if err := validateAudience(claims, trustedAudiences); err != nil {
		return nil, err
	}

	return claims, nil
}

// parseAndValidateToken parses a JWT, locates the matching key from the JWKS
// by kid, and verifies the signature. The jose.ParseSigned algorithm allowlist
// rejects HMAC and "none" before the keyfunc is consulted, blocking
// algorithm-confusion attacks at parse time.
func parseAndValidateToken(tokenString string, jwks *jose.JSONWebKeySet) (*IDTokenClaims, error) {
	parsed, err := josejwt.ParseSigned(tokenString, supportedSignatureAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	if len(parsed.Headers) == 0 {
		return nil, fmt.Errorf("token has no signature headers")
	}
	kid := parsed.Headers[0].KeyID
	if kid == "" {
		return nil, fmt.Errorf("token missing kid header")
	}
	keys := jwks.Key(kid)
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: kid %s", ErrKeyNotFound, kid)
	}

	// RFC 7517 §4.5 allows multiple keys with the same kid (used during
	// key-rotation overlap). Try each in turn — the first whose verify
	// succeeds wins. Without this loop, a JWKS that publishes both an old
	// and a new key under the same kid would reject any token signed by
	// whichever isn't keys[0].
	var claims IDTokenClaims
	var raw map[string]any
	var lastErr error
	for i := range keys {
		if err := parsed.Claims(keys[i].Key, &claims, &raw); err == nil {
			lastErr = nil
			break
		} else {
			lastErr = err
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("token validation failed: %w", lastErr)
	}

	if claims.Expiry == nil {
		return nil, fmt.Errorf("token validation failed: missing required exp claim")
	}

	claims.Raw = raw
	return &claims, nil
}

// validateTimeAndIssuer enforces exp/nbf/iat with leeway and the optional
// issuer match. go-jose returns its own sentinels; we wrap them so callers
// using errors.Is against ErrTokenExpired / ErrTokenNotValidYet /
// ErrIssuerMismatch see consistent results regardless of upstream message
// changes.
func validateTimeAndIssuer(claims *IDTokenClaims, expectedIssuer string) error {
	expected := josejwt.Expected{Time: time.Now()}
	if expectedIssuer != "" {
		expected.Issuer = expectedIssuer
	}

	err := claims.ValidateWithLeeway(expected, DefaultClockSkewLeeway)
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, josejwt.ErrInvalidIssuer):
		return fmt.Errorf("%w: got %q, expected %q", ErrIssuerMismatch, claims.Issuer, expectedIssuer)
	case errors.Is(err, josejwt.ErrExpired):
		return fmt.Errorf("%w: %v", ErrTokenExpired, err)
	case errors.Is(err, josejwt.ErrNotValidYet):
		return fmt.Errorf("%w: %v", ErrTokenNotValidYet, err)
	default:
		return fmt.Errorf("token validation failed: %w", err)
	}
}

// validateAudience checks that at least one token audience matches a trusted
// audience. Uses helpers.FindMatchingAudience for URL normalization and
// constant-time comparison, matching the SSO and self-issued JWT branches.
func validateAudience(claims *IDTokenClaims, trustedAudiences []string) error {
	if len(trustedAudiences) == 0 {
		return nil
	}

	if helpers.FindMatchingAudience([]string(claims.Audience), trustedAudiences) != "" {
		return nil
	}

	return fmt.Errorf("audience mismatch: token audiences %v not in trusted %v", []string(claims.Audience), trustedAudiences)
}

// ClearCache clears the JWKS cache.
func (c *JWKSClient) ClearCache() {
	c.cache.Range(func(key, _ any) bool {
		c.cache.Delete(key)
		return true
	})
	c.logger.Debug("JWKS cache cleared")
}
