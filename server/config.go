package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/security"
)

// ErrMissingIssuer is returned by Config.Validate when Config.Issuer is empty (RFC 8414 §2).
var ErrMissingIssuer = errors.New("issuer is required")

// AccessTokenFormat selects how the server encodes access tokens.
//
// Use AccessTokenFormatOpaque (the default) to issue 256-bit random strings
// keyed into the TokenStore. Use AccessTokenFormatJWT to issue signed JWTs
// per RFC 9068 ("JWT Profile for OAuth 2.0 Access Tokens"); downstream
// resource servers can then verify bearers locally against the published
// JWKS without per-request introspection round-trips.
type AccessTokenFormat string

const (
	// AccessTokenFormatOpaque issues 256-bit random strings as access tokens.
	// Every bearer is a database key into TokenStore; validation requires
	// a TokenStore lookup followed by a provider userinfo round-trip. This
	// is the default — existing deployments behave identically when
	// AccessTokenFormat is left empty.
	AccessTokenFormatOpaque AccessTokenFormat = "opaque"

	// AccessTokenFormatJWT issues signed JWTs as access tokens per RFC 9068.
	// Validation is local: signature verification against the public key plus
	// claim checks (iss, exp, aud, jti). Downstream resource servers fetch
	// the public key from the server's JWKS endpoint.
	AccessTokenFormatJWT AccessTokenFormat = "jwt"
)

// ForwardedSessionIdentity selects what the "ext-" session identifier of a
// validated bearer without a refresh-token family (forwarded ID token,
// trusted-issuer token, self-issued exchange JWT) is derived from. See
// Config.ForwardedSessionIdentity and docs/security.md for the trade-off.
type ForwardedSessionIdentity string

const (
	// ForwardedSessionIdentityBearer derives the session from the bearer's
	// bytes: every distinct token is a distinct session, and servers that
	// receive the same token agree on its session. This is the default.
	ForwardedSessionIdentityBearer ForwardedSessionIdentity = "bearer"

	// ForwardedSessionIdentityPrincipal derives the session from the
	// principal the token names: iss, sub, azp (or aud when azp is absent)
	// and the RFC 8693 act chain. A refreshed token for the same person,
	// client and actors keeps its session; a token for another person,
	// client or actor chain gets another one.
	ForwardedSessionIdentityPrincipal ForwardedSessionIdentity = "principal"
)

// JWT signing algorithms accepted in AccessTokenFormatJWT mode. The set is
// deliberately closed: HMAC variants are rejected because they require the
// resource server to share a symmetric secret with the issuer, defeating the
// "publish a JWKS, verify locally" model. "none" is rejected because it is
// not signing.
const (
	SigningAlgorithmRS256 = "RS256"
	SigningAlgorithmRS384 = "RS384"
	SigningAlgorithmRS512 = "RS512"
	SigningAlgorithmES256 = "ES256"
	SigningAlgorithmES384 = "ES384"
)

// supportedSigningAlgorithms is the closed set of algorithms accepted for
// access-token signing in AccessTokenFormatJWT mode.
var supportedSigningAlgorithms = map[string]bool{
	SigningAlgorithmRS256: true,
	SigningAlgorithmRS384: true,
	SigningAlgorithmRS512: true,
	SigningAlgorithmES256: true,
	SigningAlgorithmES384: true,
}

// URI scheme constants (shared with validation.go)
const (
	SchemeHTTP  = "http"
	SchemeHTTPS = "https"
)

// OAuth endpoint paths
const (
	// EndpointPathAuthorize is the authorization endpoint path
	EndpointPathAuthorize = "/oauth/authorize"

	// EndpointPathToken is the token endpoint path
	EndpointPathToken = "/oauth/token" // #nosec G101 -- This is a URL path, not a credential

	// EndpointPathRegister is the dynamic client registration endpoint path (RFC 7591)
	EndpointPathRegister = "/oauth/register"

	// EndpointPathClientManagement is the per-client management base path (RFC 7592).
	// The actual routes are GET/PUT/DELETE /oauth/register/{client_id}.
	EndpointPathClientManagement = "/oauth/register/"

	// EndpointPathRevoke is the token revocation endpoint path (RFC 7009)
	EndpointPathRevoke = "/oauth/revoke"

	// EndpointPathIntrospect is the token introspection endpoint path (RFC 7662)
	EndpointPathIntrospect = "/oauth/introspect"

	// EndpointPathUserInfo is the OIDC UserInfo endpoint path (OIDC Core 1.0 §5.3).
	// Returns claims about the authenticated user, gated by the access token's
	// granted scopes (openid required; profile/email/groups gate corresponding claims).
	EndpointPathUserInfo = "/oauth/userinfo"

	// EndpointPathProtectedResourceMetadata is the Protected Resource Metadata discovery path (RFC 9728)
	EndpointPathProtectedResourceMetadata = "/.well-known/oauth-protected-resource"

	// EndpointPathJWKS is the JSON Web Key Set discovery path (RFC 7517).
	// In AccessTokenFormatJWT mode the server publishes the public half of the
	// access-token signing key here so downstream resource servers can verify
	// bearers locally. In AccessTokenFormatOpaque mode the endpoint returns 404.
	EndpointPathJWKS = "/.well-known/jwks.json"
)

// Config holds OAuth server configuration
type Config struct {
	// Issuer is the server's issuer identifier (base URL)
	Issuer string

	// AuthorizationCodeTTL is how long authorization codes are valid
	AuthorizationCodeTTL int64 // seconds, default: 600 (10 minutes)

	// AccessTokenTTL is how long access tokens are valid
	AccessTokenTTL int64 // seconds, default: 3600 (1 hour)

	// AccessTokenFormat selects how the server encodes access tokens.
	//
	// AccessTokenFormatOpaque (default) — bearers are 256-bit random strings
	// keyed into TokenStore; ValidateToken calls the upstream provider's
	// userinfo endpoint on every request. Compatible with all providers
	// (including GitHub OAuth Apps which do not issue JWTs upstream).
	//
	// AccessTokenFormatJWT — bearers are signed JWTs per RFC 9068. Downstream
	// resource servers can verify locally against the published JWKS.
	// Requires AccessTokenSigningKey, AccessTokenSigningKeyID, and
	// AccessTokenSigningAlgorithm to be set.
	//
	// Default: "" (treated as AccessTokenFormatOpaque). Existing deployments
	// are unaffected.
	AccessTokenFormat AccessTokenFormat

	// AccessTokenSigningKey is the private key used to sign access tokens in
	// AccessTokenFormatJWT mode. Must be a *rsa.PrivateKey or *ecdsa.PrivateKey
	// whose type matches AccessTokenSigningAlgorithm (RSA keys for RS*, ECDSA
	// keys for ES*).
	//
	// Operators should load this from a mounted secret or KMS, never from
	// source. Required when AccessTokenFormat is AccessTokenFormatJWT;
	// ignored otherwise.
	AccessTokenSigningKey crypto.Signer

	// AccessTokenSigningKeyID is the JWK "kid" parameter advertised in JWT
	// headers and the JWKS endpoint. Resource servers use this to pick the
	// right verification key when the issuer publishes more than one. Must
	// be a stable, non-empty identifier — rotating the key in operator
	// configuration without changing the kid will silently break in-flight
	// tokens whose verifiers cached the old material.
	//
	// Required when AccessTokenFormat is AccessTokenFormatJWT.
	AccessTokenSigningKeyID string

	// AccessTokenSigningAlgorithm is the JWS "alg" used to sign access tokens.
	// Closed set: RS256, RS384, RS512, ES256, ES384. HMAC variants and
	// "none" are rejected at construction time — HMAC defeats the
	// publish-a-JWKS-and-verify-locally model, and "none" is not signing.
	//
	// Must match the type of AccessTokenSigningKey (RS* requires RSA, ES*
	// requires ECDSA on the matching curve). Required when AccessTokenFormat
	// is AccessTokenFormatJWT.
	AccessTokenSigningAlgorithm string

	// RefreshTokenTTL is how long refresh tokens are valid
	RefreshTokenTTL int64 // seconds, default: 7776000 (90 days)

	// ProviderTokenTTL is how long provider tokens (from upstream IdP like Dex/Google) are stored
	// for SSO token forwarding. This is INDEPENDENT of the access token's actual expiry.
	//
	// Provider tokens are saved by userID and email in HandleProviderCallback to enable:
	//   - SSO token forwarding (extracting id_token for downstream services)
	//   - Token refresh (using refresh_token to get new tokens)
	//
	// If the provider's access token has a short expiry (e.g., 5 minutes), this TTL ensures
	// the token remains available in storage for the user's session duration.
	// When a refresh_token is present, the server can refresh expired access tokens.
	//
	// Default: 86400 seconds (24 hours)
	// Recommended: Set to your expected session duration or longer
	ProviderTokenTTL int64 // seconds, default: 86400 (24 hours)

	// AllowRefreshTokenRotation enables refresh token rotation (OAuth 2.1)
	// Default: true (secure by default)
	AllowRefreshTokenRotation bool // default: true

	// OmitIDTokenInTokenResponse leaves the upstream provider's id_token out of
	// the token responses of the authorization_code and refresh_token grants.
	// The server still stores the provider token with its id_token, so the
	// host reads it server-side (ExtractIDToken, ProviderIDTokenFromContext).
	// The client receives only the tokens this server issues. The token passed
	// to the SessionCreationHandler is the client's token response, so it
	// carries no id_token either.
	// Default: false (the provider's id_token is returned to the client)
	OmitIDTokenInTokenResponse bool

	// RequiredUpstreamScopes is a local policy listing scopes to request from
	// the upstream provider in every authorization code flow, such as Dex's
	// federated:id. Each entry must be an RFC 6749 section 3.3 scope token
	// accepted by the provider's AuthorizationScopeResolver, when implemented.
	// It does not require the provider to grant these scopes or return claims.
	// The client's granted scope and StartIdentityFlow are unaffected.
	// Refresh requests retain the scopes of the original grant.
	//
	// Default: empty (the provider's scope resolution applies unchanged)
	RequiredUpstreamScopes []string

	// TrustProxy enables trusting X-Forwarded-For and X-Real-IP headers
	// WARNING: Only enable if behind a trusted reverse proxy (nginx, HAProxy, etc.)
	// When false, uses direct connection IP (secure by default)
	// Default: false
	TrustProxy bool // default: false

	// TrustedProxyCount is the number of trusted proxies in front of this server
	// Used with TrustProxy to correctly extract client IP from X-Forwarded-For
	// Example: If you have 2 proxies (CloudFlare + nginx), set this to 2
	// The client IP will be extracted as: ips[len(ips) - TrustedProxyCount - 1]
	// Default: 1
	TrustedProxyCount int // default: 1

	// MaxClientsPerIP limits client registrations per IP address
	// Prevents DoS via mass client registration
	// Default: 10
	MaxClientsPerIP int // default: 10

	// MaxRegistrationsPerHour limits client registrations per IP address per hour
	// This is a time-windowed rate limit that prevents resource exhaustion
	// through repeated registration/deletion cycles
	// Default: 10
	MaxRegistrationsPerHour int // default: 10

	// RegistrationRateLimitWindow is the time window for client registration rate limiting
	// Default: 1 hour
	RegistrationRateLimitWindow int64 // seconds, default: 3600 (1 hour)

	// ClockSkewGracePeriod is the grace period for token expiration checks (in seconds)
	// This prevents false expiration errors due to time synchronization issues
	// Default: 5 seconds
	ClockSkewGracePeriod int64 // seconds, default: 5

	// TokenRefreshThreshold is the time before token expiry (in seconds) when proactive
	// refresh should be attempted during token validation. If a token will expire within
	// this threshold and has a refresh token available, ValidateToken will attempt to
	// refresh it proactively to avoid validation failures.
	// This improves user experience by preventing expired token errors when refresh is possible.
	// Default: 300 seconds (5 minutes)
	TokenRefreshThreshold int64 // seconds, default: 300

	// TokenValidationTimeout bounds one bearer validation (Server.ValidateToken,
	// used by the handler's ValidateToken middleware and by introspection),
	// including every identity-provider call it makes: userinfo, discovery,
	// JWKS, and the provider-token refresh a stored token past expiry needs.
	// The near-expiry (proactive) refresh runs in the background and does not
	// count against it. A provider that does not answer within it yields
	// ErrProviderUnavailable, answered as 503 with
	// Retry-After, so the answer reaches clients whose own timeout is shorter
	// than the provider's request timeout. Sign-in, the token endpoint and
	// revocation keep the provider's own request timeout.
	// Zero or negative selects DefaultTokenValidationTimeout.
	TokenValidationTimeout time.Duration // default: 5s

	// ProviderRevocationTimeout is the timeout PER TOKEN for revoking tokens at the provider (Google/GitHub/etc)
	// during security events (code reuse, token reuse detection).
	// This prevents blocking indefinitely if the provider is slow or unreachable.
	// Default: 10 seconds per token (allows for network latency and rate limits)
	ProviderRevocationTimeout int64 // seconds, default: 10

	// ProviderRevocationMaxRetries is the maximum number of retry attempts for provider revocation
	// Retries use exponential backoff: 100ms, 200ms, 400ms, 800ms, 1600ms
	// Default: 3 retries (total max time per token: ~10s + ~3s retries = ~13s)
	ProviderRevocationMaxRetries int // default: 3

	// ProviderRevocationFailureThreshold is the maximum acceptable failure rate (0.0 to 1.0)
	// If more than this percentage of provider revocations fail, the entire operation fails
	// to ensure tokens aren't left valid at the provider during security events.
	// Default: 0.5 (50% - at least half must succeed)
	ProviderRevocationFailureThreshold float64 // default: 0.5

	// SupportedScopes supplies discovery metadata and limits authorization
	// requests, ID-JAG Access Token Requests, and local token exchange for PreRegisteredClients.
	// Stored-client local exchanges use issuer and subject scope bounds instead;
	// brokered exchanges use their audience and downstream scope policies.
	// If empty, no server-level scope restriction applies.
	SupportedScopes []string

	// ResourceMetadataByPath enables per-path Protected Resource Metadata (RFC 9728).
	// This allows different protected resources to advertise different authorization
	// requirements. When a client requests /.well-known/oauth-protected-resource/<path>,
	// the server returns metadata specific to that path.
	//
	// Keys are path prefixes (e.g., "/mcp/files", "/mcp/admin").
	// If a request path matches multiple prefixes, the longest match is used.
	// If no match is found, the default server-wide metadata is returned.
	//
	// Example:
	//   ResourceMetadataByPath: map[string]ProtectedResourceConfig{
	//       "/mcp/files": {ScopesSupported: []string{"files:read", "files:write"}},
	//       "/mcp/admin": {ScopesSupported: []string{"admin:access"}},
	//   }
	//
	// Discovery endpoints registered:
	//   - /.well-known/oauth-protected-resource (default metadata)
	//   - /.well-known/oauth-protected-resource/mcp/files (files-specific metadata)
	//   - /.well-known/oauth-protected-resource/mcp/admin (admin-specific metadata)
	ResourceMetadataByPath map[string]ProtectedResourceConfig

	// MaxScopeLength is the maximum allowed length for the scope parameter string
	// This prevents potential DoS attacks via extremely long scope strings.
	// The scope string is space-delimited, so this limits the total length including
	// all scopes and spaces, not individual scope names.
	// Default: 1000 characters (sufficient for most use cases)
	// Example: "openid profile email" = 22 characters
	MaxScopeLength int // default: 1000

	// MaxRequestBodySize is the maximum allowed size in bytes for incoming HTTP request bodies.
	// This prevents denial-of-service attacks via oversized POST bodies by wrapping the
	// request body with http.MaxBytesReader before parsing form data or JSON payloads.
	// Requests exceeding this limit receive a 413 Request Entity Too Large response.
	// Default: 1048576 (1 MiB, generous for OAuth form data which is typically a few KB)
	MaxRequestBodySize int64 // bytes, default: 1048576 (1 MiB)

	// DiscoveryCacheMaxAge is the max-age advertised on Cache-Control for the
	// three discovery endpoints (/.well-known/oauth-authorization-server,
	// /.well-known/oauth-protected-resource, /.well-known/openid-configuration)
	// per RFC 8414 §3 and RFC 9728 §3.
	// Zero or negative selects the 1h default. Set to a very small value to
	// effectively disable intermediary caching.
	DiscoveryCacheMaxAge time.Duration // default: 1h

	// DefaultChallengeScopes are the scopes to include in WWW-Authenticate challenges
	// When a 401 Unauthorized response is returned, these scopes indicate what
	// permissions would be needed to access the resource.
	// Per MCP 2025-11-25, this helps clients determine which scopes to request.
	// If empty, no scope parameter is included in WWW-Authenticate headers.
	DefaultChallengeScopes []string

	// DisableWWWAuthenticateMetadata selects a minimal Bearer challenge on 401 responses
	// for legacy clients. When true, the challenge is Bearer realm="oauth", followed by
	// error and error_description when the request carried a token that failed
	// authentication, and omits resource_metadata and scope. MCP discovery then requires
	// the RFC 9728 well-known metadata routes. Scope challenges on 403 responses still
	// include resource_metadata, scope, and error details.
	// Default: false (discovery, scope guidance, and error details enabled).
	DisableWWWAuthenticateMetadata bool

	// EndpointScopeRequirements maps HTTP paths to required scopes for MCP 2025-11-25 scope validation.
	// When a protected endpoint is accessed, the token's scopes are validated against these requirements.
	// If the token lacks required scopes, a 403 with insufficient_scope error is returned.
	//
	// Path Matching:
	//   - Exact match: "/api/files" matches only "/api/files"
	//   - Prefix match: "/api/files/*" matches "/api/files/..." (any sub-path)
	//
	// Example:
	//   EndpointScopeRequirements: map[string][]string{
	//     "/api/files/*":    {"files:read", "files:write"},
	//     "/api/admin/*":    {"admin:access"},
	//     "/api/user/profile": {"user:profile"},
	//   }
	//
	// Scope Validation Logic:
	//   - If no requirements configured for a path, access is allowed (no scope check)
	//   - If requirements exist, ALL required scopes must be present in the token
	//   - Scope validation follows OAuth 2.0 semantics (exact string matching)
	//
	// Default: nil (no endpoint-specific scope requirements)
	EndpointScopeRequirements map[string][]string

	// EndpointMethodScopeRequirements maps HTTP paths AND methods to required scopes.
	// This extends EndpointScopeRequirements with method-aware scope checking.
	// Useful when different HTTP methods require different scopes (e.g., GET vs POST).
	//
	// Path Matching (same as EndpointScopeRequirements):
	//   - Exact match: "/api/files" matches only "/api/files"
	//   - Prefix match: "/api/files/*" matches "/api/files/..." (any sub-path)
	//
	// Method Matching:
	//   - Use "*" as method to match any HTTP method (fallback)
	//   - Method names are case-sensitive and should be uppercase (GET, POST, etc.)
	//
	// Example:
	//   EndpointMethodScopeRequirements: map[string]map[string][]string{
	//     "/api/files/*": {
	//       "GET":    {"files:read"},
	//       "POST":   {"files:write"},
	//       "DELETE": {"files:delete", "admin:access"},
	//       "*":      {"files:read"},  // fallback for other methods
	//     },
	//   }
	//
	// Precedence:
	//   1. EndpointMethodScopeRequirements with exact method match
	//   2. EndpointMethodScopeRequirements with "*" method (fallback)
	//   3. EndpointScopeRequirements (method-agnostic)
	//   4. No requirements (access allowed)
	//
	// Default: nil (no method-specific scope requirements)
	EndpointMethodScopeRequirements map[string]map[string][]string

	// HideEndpointPathInErrors controls whether endpoint paths are included in error messages.
	// When true, error messages will not include the specific endpoint path, providing
	// defense against information disclosure.
	//
	// When false (default): Error messages include the path for debugging
	//   "Token lacks required scopes for endpoint /api/admin/users"
	//
	// When true: Error messages use a generic message
	//   "Token lacks required scopes for this endpoint"
	//
	// Security Consideration:
	// Including paths in error messages aids debugging but could reveal internal
	// API structure to attackers. Enable this in production if path disclosure is a concern.
	//
	// Default: false (paths included in errors for easier debugging)
	HideEndpointPathInErrors bool

	// AllowPKCEPlain allows the 'plain' code_challenge_method (NOT RECOMMENDED)
	// WARNING: The 'plain' method is insecure and deprecated in OAuth 2.1
	// Only enable for backward compatibility with legacy clients
	// When false, only S256 method is accepted (secure by default)
	// Default: false
	AllowPKCEPlain bool // default: false

	// RequirePKCE enforces PKCE for all authorization requests
	// WARNING: Disabling this significantly weakens security
	// Only disable for backward compatibility with very old clients
	// When true, code_challenge parameter is mandatory (secure by default)
	// Default: true
	RequirePKCE bool // default: true

	// AllowPublicClientsWithoutPKCE allows public clients to authenticate without PKCE
	// WARNING: This creates a significant security vulnerability to authorization code theft attacks
	// Public clients (mobile apps, SPAs) cannot securely store credentials, making them vulnerable
	// to authorization code interception if PKCE is not used (OAuth 2.1 Section 7.6)
	// Only enable this for backward compatibility with legacy clients that cannot be updated
	// SECURITY: Even when RequirePKCE=false, public clients MUST use PKCE unless this is explicitly enabled
	// Default: false (PKCE is REQUIRED for public clients per OAuth 2.1)
	AllowPublicClientsWithoutPKCE bool // default: false

	// MinStateLength is the minimum length of the state this server sends to
	// the upstream provider and checks on its callback. The client's state is
	// opaque and has no minimum (OAuth 2.1 §4.1.1).
	// Default and floor: 22 characters, the length of 16 random bytes (128 bits)
	// in unpadded base64url. A length check cannot measure entropy.
	MinStateLength int // default: 22

	// MaxStateLength caps the length of the client's and the provider's
	// `state`, to prevent audit-log inflation / DoS via oversized values.
	// Default: 512 characters (accommodates common JWT-encoded-state payloads).
	MaxStateLength int // default: 512

	// Deprecated: AllowNoStateParameter has no effect. The client's state is
	// OPTIONAL (OAuth 2.1 §4.1.1) and accepted without it; PKCE, enforced for
	// every authorization request, provides the CSRF protection (RFC 9700 §2.1).
	AllowNoStateParameter bool

	// AllowPublicClientRegistration controls two security aspects of client registration:
	// 1. Whether the DCR endpoint (/oauth/register) requires authentication (Bearer token)
	// 2. Whether public clients (native apps, CLIs with token_endpoint_auth_method="none") can be registered
	//
	// When false (SECURE DEFAULT):
	//   - DCR endpoint REQUIRES a valid InitialAccessToken in Authorization header
	//   - Public client registration is DENIED (only confidential clients can be registered)
	//   - This prevents both DoS attacks and unauthorized public client creation
	//
	// When true (PERMISSIVE, for development only):
	//   - DCR endpoint allows UNAUTHENTICATED registration (DoS risk)
	//   - Public clients CAN be registered by any requester
	//   - Should only be used in trusted development environments
	//
	// SECURITY RECOMMENDATION: Keep this false in production. Use InitialAccessToken
	// to authenticate trusted client developers, and only enable public clients if your
	// use case requires native/mobile apps.
	//
	// Default: false (authentication REQUIRED, public clients DENIED)
	AllowPublicClientRegistration bool // default: false

	// InitialAccessToken is the RFC 7591 §1.2 initial access token: the Bearer
	// token a client registration request must present when
	// AllowPublicClientRegistration is false (recommended for production). It
	// is not the RFC 7592 registration access token, which the registration
	// response issues to each client for its client configuration endpoint.
	//
	// Generate a cryptographically secure random token and share it ONLY with
	// trusted developers who need to register OAuth clients.
	//
	// Example generation: openssl rand -base64 32
	//
	// The token is validated using constant-time comparison to prevent timing attacks.
	// If AllowPublicClientRegistration is false but this is empty, ALL registration
	// attempts will fail (misconfiguration) unless TrustedPublicRegistrationSchemes
	// is configured and the client uses trusted redirect URI schemes.
	//
	// Default: "" (no token configured)
	InitialAccessToken string

	// Deprecated: set InitialAccessToken. New uses this value when
	// InitialAccessToken is empty and logs a deprecation warning.
	RegistrationAccessToken string

	// TrustedPublicRegistrationSchemes lists URI schemes that are allowed for
	// unauthenticated client registration. Clients registering with redirect URIs
	// using ONLY these schemes do NOT need an InitialAccessToken.
	//
	// Native clients without registration-token support can use this exemption
	// when registering custom-scheme callbacks. It does not authenticate the
	// application: any requester can submit a matching URI, and OS scheme
	// ownership is not verified. PKCE protects the authorization code exchange.
	// See docs/security.md for Cursor compatibility and the CIMD alternative.
	//
	// Scheme matching is case-insensitive (per RFC 3986 Section 3.1).
	// Schemes are normalized to lowercase during configuration validation.
	//
	// Example: ["cursor", "vscode", "vscode-insiders", "windsurf"]
	// Default: [] (all registrations require token unless AllowPublicClientRegistration=true)
	TrustedPublicRegistrationSchemes []string

	// trustedSchemesMap is a pre-computed map for O(1) lookup of trusted schemes.
	// This is populated during configuration validation from TrustedPublicRegistrationSchemes.
	// All schemes are normalized to lowercase for case-insensitive matching.
	// This field is internal and should not be set directly by users.
	trustedSchemesMap map[string]bool

	// TrustedPublicRegistrationRedirectURIs lists fully-qualified HTTPS redirect URIs
	// allowed to register without an InitialAccessToken. Matching is exact after
	// RFC 3986 normalization: scheme and host are lowercased, the HTTPS default port
	// (:443) is stripped, and trailing slashes are stripped from the path. Path and
	// query are then compared case-sensitively. All redirect URIs in a registration
	// request must be in this set; otherwise the token gate applies.
	//
	// Entries must be HTTPS, must not contain a fragment, userinfo, or a loopback,
	// private, link-local, or unspecified IP literal host. Invalid entries are dropped
	// at configuration time.
	//
	// Default: [].
	TrustedPublicRegistrationRedirectURIs []string

	// trustedRedirectURIsSet holds normalized entries from
	// TrustedPublicRegistrationRedirectURIs for O(1) lookup.
	trustedRedirectURIsSet map[string]bool

	// DisableStrictSchemeMatching explicitly disables strict scheme matching for deployments
	// that need to support clients with mixed redirect URI schemes (e.g., cursor:// AND https://).
	//
	// Strict scheme matching (enabled by default when TrustedPublicRegistrationSchemes is configured):
	//   - All redirect URIs MUST use schemes from TrustedPublicRegistrationSchemes
	//   - A mix of trusted and untrusted schemes requires the InitialAccessToken
	//   - Provides maximum security by preventing token leakage to untrusted URIs
	//
	// When disabled (permissive mode):
	//   - If ANY redirect URI uses a trusted scheme, registration is allowed
	//   - Other redirect URIs can use any scheme (including https://)
	//   - Use case: Clients that need both custom scheme and web-based callbacks
	//   - A security warning is logged when this mode is used
	//
	// WARNING: Disabling strict matching allows clients to register with untrusted redirect URIs
	// alongside trusted ones. While PKCE mitigates code interception, this reduces security.
	// Only set this to true if you have specific requirements for mixed scheme clients.
	// Default: false (strict matching is enabled when TrustedPublicRegistrationSchemes is configured)
	DisableStrictSchemeMatching bool

	// AllowedCustomSchemes is a list of allowed custom URI scheme patterns (regex)
	// Used for validating custom redirect URIs (e.g., myapp://, com.example.app://)
	// Empty list allows all RFC 3986 compliant schemes
	// Default: ["^[a-z][a-z0-9+.-]*$"] (RFC 3986 compliant schemes)
	AllowedCustomSchemes []string

	// ======================== REDIRECT URI SECURITY (RFC 6749, OAuth 2.1 BCP) ========================
	// These settings control security validation of redirect URIs during client registration
	// and authorization flows. They address SSRF and open redirect vulnerabilities.

	// ProductionMode refuses plain-HTTP redirect URIs on hosts that are not
	// loopback at registration (RFC 9700 §4.1.3; MCP Communication Security).
	// It has no other effect: private-IP, link-local and scheme checks apply
	// regardless.
	// Default: true (set by applySecurityDefaults unless DisableProductionMode).
	ProductionMode bool

	// DisableProductionMode accepts http:// redirect URIs on hosts that are not
	// loopback at registration. The authorization request still refuses them
	// while Issuer uses https://.
	//
	// Deprecated: remove it. New logs a deprecation warning unless Issuer is a
	// loopback URL (http://localhost, http://127.0.0.1, http://[::1]). Loopback
	// redirect URIs of native clients need no setting.
	// Default: false
	DisableProductionMode bool

	// AllowLocalhostRedirectURIs has no effect. Loopback redirect URIs
	// (http://localhost, http://127.0.0.0/8, http://[::1]) are always accepted
	// over plain HTTP, and a registered one matches a request on any port, as
	// RFC 8252 §7.3 requires for native clients.
	//
	// Deprecated: remove it; it is ignored whatever its value.
	AllowLocalhostRedirectURIs bool

	// RestrictRegistrationToLoopbackRedirectURIs accepts only http and https
	// redirect URIs on a loopback host (localhost, 127.0.0.0/8, [::1]) in
	// Dynamic Client Registration (RFC 7591) and client updates (RFC 7592).
	// A registration with any other redirect URI is refused with
	// invalid_redirect_uri. Client ID Metadata Documents, including
	// PreRegisteredClientIDMetadataDocuments, do not register at /oauth/register and are
	// not affected. Clients already in the store keep their redirect URIs
	// until they are updated. TrustedPublicRegistrationSchemes and
	// TrustedPublicRegistrationRedirectURIs admit no URI this option accepts.
	// A loopback redirect URI does not prove that a client is trusted or runs
	// on the user's machine; TrustedClients still decides which clients skip
	// the consent page.
	//
	// Default: false
	RestrictRegistrationToLoopbackRedirectURIs bool

	// AllowPrivateIPRedirectURIs accepts redirect URIs on every host that
	// resolves to a private IPv4 (RFC 1918) or IPv6 unique-local (RFC 4193)
	// address. This is browser-redirect policy, not SSRF protection: the server
	// never connects to a redirect URI.
	//
	// Default: false
	//
	// Deprecated: list the hosts in AllowPrivateIPRedirectURIHosts. Setting it
	// logs a deprecation warning and still lifts the check for every host.
	AllowPrivateIPRedirectURIs bool

	// AllowPrivateIPRedirectURIHosts lists the hostnames whose redirect URIs
	// may resolve to private IPv4 addresses (RFC 1918) or IPv6 unique-local
	// addresses (RFC 4193), or shared IPv4 addresses (RFC 6598), at registration and, with
	// ValidateRedirectURIAtAuthorization, at authorization. Entries match the
	// redirect URI's hostname case-insensitively, ignoring one trailing dot (no
	// port, no wildcard), like AllowPrivateIPClientMetadataHosts. Redirect URI
	// matching against the registered URIs stays an exact string comparison.
	// A literal IP redirect URI is not matched, and link-local addresses stay
	// governed by AllowLinkLocalRedirectURIs.
	//
	// This is browser-redirect policy, not SSRF protection: the server never
	// connects to a redirect URI. It keeps an authorization code from being
	// sent to an internal address the operator did not name.
	//
	// Default: empty (refused for every host)
	AllowPrivateIPRedirectURIHosts []string

	// AllowLinkLocalRedirectURIs allows link-local addresses (169.254.0.0/16, fe80::/10).
	// WARNING: the authorization code could be sent to a cloud metadata address
	// (169.254.169.254) or another link-local service in the browser's network.
	// This is browser-redirect policy: the server never connects to a redirect URI.
	// Only enable if you have specific requirements for link-local addresses.
	// Default: false (blocked for security)
	AllowLinkLocalRedirectURIs bool

	// AllowPrivateIPClientMetadata lets every CIMD (Client ID Metadata
	// Document) metadata URL resolve to private, loopback or link-local
	// addresses. The client chooses that URL, so this lifts the SSRF guard for
	// every client.
	//
	// Default: false
	//
	// Deprecated: pre-register the clients in PreRegisteredClientIDMetadataDocuments. Setting
	// it logs a deprecation warning and still lifts the guard for every host.
	AllowPrivateIPClientMetadata bool

	// AllowPrivateIPClientMetadataHosts lists the hostnames whose CIMD metadata
	// URLs may resolve to RFC 1918, RFC 4193 or RFC 6598 addresses. Loopback, link-local
	// (cloud metadata) and the other special-purpose ranges stay refused for a
	// listed host. Every other host keeps the SSRF guard, at validation and at
	// connection time, so DNS rebinding stays covered. Entries match the
	// client_id URL's hostname case-insensitively, ignoring one trailing dot (no
	// port, no wildcard), like TrustedIssuer.AllowPrivateIPJWKSHosts.
	//
	// Deprecated: pre-register the clients in PreRegisteredClientIDMetadataDocuments instead;
	// a pinned client needs no fetch. Setting the list logs a warning.
	//
	// This list deviates from draft-ietf-oauth-client-id-metadata-document-03
	// section 10.7, which forbids fetching a metadata URL that resolves to a
	// special-use address. The operator, not the client, names each host, and
	// a listed host still gets HTTPS with certificate verification, no
	// redirects, the size and content-type limits, and the client_id equality
	// check. URLs inside a document, jwks_uri included, are never fetched. The
	// compliant alternative is pre-registration of the client (section 9.2).
	// AllowPrivateIPClientMetadata has none of these limits on who chooses the
	// host.
	//
	// Default: empty (refused for every host)
	AllowPrivateIPClientMetadataHosts []string

	// ClientMetadataRootCAs is the CA pool used to verify the TLS certificate of
	// a CIMD metadata URL, for clients served under an internal CA. nil uses the
	// system pool. The pool replaces the system roots rather than extending them,
	// so include them (x509.SystemCertPool) when public CIMD clients must keep
	// working. It applies to every CIMD fetch, with or without a private-IP
	// allowance.
	ClientMetadataRootCAs *x509.CertPool

	// AllowPrivateIPJWKS lets every JWKS endpoint used to validate forwarded
	// SSO ID tokens (TrustedAudiences) resolve to private, loopback or
	// link-local addresses.
	//
	// Default: false
	//
	// Deprecated: list the hosts in AllowPrivateIPJWKSHosts. Setting it logs a
	// deprecation warning and still lifts the guard for every host.
	AllowPrivateIPJWKS bool

	// AllowPrivateIPJWKSHosts lists the hostnames whose JWKS endpoint, used to
	// validate forwarded SSO ID tokens (TrustedAudiences), may resolve to RFC
	// 1918, RFC 4193 or RFC 6598 addresses. Loopback, link-local, instance metadata and unspecified
	// addresses stay refused for a listed host. Every other host
	// keeps the SSRF guard at connection time. Entries match the JWKS URL's
	// hostname case-insensitively, ignoring one trailing dot (no port, no
	// wildcard), like TrustedIssuer.AllowPrivateIPJWKSHosts.
	//
	// The host of the provider's issuer URL is always treated as listed: the
	// server already reaches it for discovery and token calls. List a host
	// here only when the provider's jwks_uri is on a different host.
	//
	// Default: empty (only the issuer host may resolve privately)
	AllowPrivateIPJWKSHosts []string

	// JWKSRootCAs is the CA pool used to verify the JWKS endpoint's TLS
	// certificate when validating forwarded SSO ID tokens (TrustedAudiences)
	// against an internal-CA IdP (e.g. an internal Dex whose certificate is
	// signed by a private CA). nil uses the system pool.
	//
	// The consuming process must build and pass this pool explicitly; mcp-oauth
	// no longer reads a CA installed on http.DefaultTransport. It applies with or
	// without AllowPrivateIPJWKS. The pool replaces the system roots rather than
	// extending them.
	JWKSRootCAs *x509.CertPool

	// BlockedRedirectSchemes lists URI schemes that are always rejected for security.
	// These schemes can be used for XSS attacks (javascript:, data:, blob:) or local file/app access (file:, ms-appx:).
	// This is applied in ALL modes (production and development).
	// Default: ["javascript", "data", "file", "vbscript", "about", "ftp", "blob", "ms-appx", "ms-appx-web"]
	// Override to customize blocked schemes (empty list uses defaults).
	BlockedRedirectSchemes []string

	// DNSValidation enables DNS resolution of redirect URI hostnames to validate
	// they don't resolve to private/internal IPs (defense against DNS rebinding attacks).
	// When enabled, hostnames are resolved and the resulting IP is checked.
	// Default: true (secure by default - set automatically by applySecurityDefaults)
	// To disable, set DisableDNSValidation=true instead.
	DNSValidation bool

	// DisableDNSValidation explicitly disables DNS validation for redirect URI hostnames.
	// WARNING: Disabling DNS validation allows potential DNS rebinding attacks.
	// Only set this to true if DNS lookup latency during client registration is unacceptable.
	// Default: false (DNSValidation is enabled)
	DisableDNSValidation bool

	// DNSValidationStrict enables fail-closed behavior for DNS validation.
	// When true AND DNSValidation=true:
	// - DNS resolution failures BLOCK client registration (fail-closed)
	// - This prevents attackers from bypassing validation by causing DNS failures
	// When false:
	// - DNS resolution failures are logged but registration is allowed (fail-open)
	// - This may allow bypass of DNS validation via intentional DNS failures
	// Default: true (secure by default - set automatically by applySecurityDefaults)
	// To disable strict mode, set DisableDNSValidationStrict=true instead.
	DNSValidationStrict bool

	// DisableDNSValidationStrict explicitly disables fail-closed DNS validation.
	// WARNING: Disabling strict mode allows potential DNS validation bypass via intentional failures.
	// Only set this to true if DNS reliability issues cause unacceptable registration failures.
	// Default: false (DNSValidationStrict is enabled)
	DisableDNSValidationStrict bool

	// DNSValidationTimeout is the timeout for DNS resolution when DNSValidation=true.
	// Prevents slow DNS from blocking registration.
	// Default: 2 seconds
	DNSValidationTimeout time.Duration

	// DNSResolver overrides the resolver used for DNS lookups during redirect URI
	// validation. If nil, net.DefaultResolver is used.
	DNSResolver *net.Resolver

	// ValidateRedirectURIAtAuthorization enables re-validation of redirect URIs during
	// authorization requests, not just at client registration time.
	// This provides defense against TOCTOU (Time-of-Check to Time-of-Use) attacks where:
	// 1. Attacker registers with a hostname resolving to a public IP
	// 2. Later changes DNS to resolve to an internal IP (DNS rebinding)
	// When enabled, the same security checks applied at registration are repeated
	// at authorization time, catching DNS rebinding attacks.
	// Default: true (secure by default - set automatically by applySecurityDefaults)
	// To disable, set DisableAuthorizationTimeValidation=true instead.
	ValidateRedirectURIAtAuthorization bool

	// DisableAuthorizationTimeValidation explicitly disables redirect URI validation at authorization time.
	// WARNING: Disabling this allows DNS rebinding attacks between registration and use.
	// Only set this to true if authorization latency is critical and you accept the TOCTOU risk.
	// Default: false (ValidateRedirectURIAtAuthorization is enabled)
	DisableAuthorizationTimeValidation bool

	// AllowInsecureHTTP allows running OAuth server over HTTP (INSECURE - development only)
	// WARNING: OAuth over HTTP exposes all tokens and credentials to network interception
	// This should ONLY be enabled for local development (localhost, 127.0.0.1)
	// When false (default), the server enforces HTTPS for non-localhost deployments
	// Security: must be explicitly enabled to allow HTTP
	AllowInsecureHTTP bool

	// Storage and cleanup configuration
	StorageCleanupInterval     time.Duration // How often to clean up expired tokens/codes (default: 1 minute)
	RateLimiterCleanupInterval time.Duration // How often to clean up idle rate limiters (default: 5 minutes)

	// CORS settings for browser-based clients
	CORS CORSConfig

	// Interstitial configures the OAuth success interstitial page for custom URL schemes.
	// Per RFC 8252 Section 7.1, browsers may fail silently on 302 redirects to custom
	// URL schemes (cursor://, vscode://, etc.). The interstitial page provides visual
	// feedback and a manual fallback button.
	// Optional: if nil, the default interstitial page is used.
	Interstitial *InterstitialConfig

	// ResourceIdentifier is the canonical URI that identifies this MCP resource server (RFC 8707)
	// Used for audience validation to ensure tokens are only accepted by their intended resource server
	// If empty, defaults to Issuer value
	// Example: "https://mcp.example.com" or "https://api.example.com/mcp"
	// Security: This prevents token theft and replay attacks to different resource servers
	ResourceIdentifier string

	// TrustedAudiences lists the client IDs whose upstream ID tokens are
	// accepted as forwarded identities: by AcceptForwardedIDToken, and by
	// ValidateToken unless RequireResourceAccessTokens is set. A forwarded
	// token must be signed by the provider's issuer. ValidateToken leaves a
	// token carrying act or cnf to WithTrustedIssuers. Each acceptance is
	// audited as EventForwardedIDTokenAccepted and counted in
	// oauth.forwarded_id_token.accepted_total. Default: nil.
	TrustedAudiences []string

	// RequireResourceAccessTokens restricts ValidateToken to access tokens
	// bound to ResourceIdentifier: forwarded ID tokens are refused and a
	// trusted-issuer bearer must name ResourceIdentifier in aud in addition to
	// the entry's AllowedAudiences. Delegation then uses RFC 8693 token
	// exchange. Default: false.
	RequireResourceAccessTokens bool

	// TokenExchangeClientAudiences is the per-client allowlist for the
	// brokered RFC 8693 token-exchange flow. Keys are client IDs; values are
	// the audiences each client may request via the `audience` parameter.
	// A client requesting an audience not in its list receives invalid_target
	// (RFC 8693 §2.2.2).
	//
	// Only consulted when an Exchanger is configured (server.WithExchanger).
	// Entries should reference confidential clients only — the broker path
	// rejects public clients because an unauthenticated client_id would make
	// the allowlist spoofable.
	//
	// Default: nil (no client may request any audience).
	TokenExchangeClientAudiences map[string][]string

	// TokenExchangeAllowedResources caps the RFC 8707 resource values that the
	// self-issued RFC 8693 flow (Server.SelfIssuedExchange) will issue a token
	// for. When non-empty, a request whose resource is not in this list is
	// rejected with invalid_target (RFC 8693 §2.2.2). The server's own
	// ResourceIdentifier is always permitted, so a request that omits resource
	// (audience defaults to GetResourceIdentifier) is always served.
	//
	// Default: nil (any resource is accepted; the issued token's aud is the
	// requested resource, or the server's ResourceIdentifier when omitted).
	TokenExchangeAllowedResources []string

	// SessionIDHMACKey optionally replaces the default SHA-256 session-ID derivation
	// in Server.AcceptForwardedIDToken with HMAC-SHA-256 keyed by this value.
	//
	// Session IDs have the form "ext-<16 hex chars>". The digest input is
	// domain-separated with a versioned label so the key is safely reusable for
	// other keyed derivations without cross-purpose collision risk; see the
	// Server.AcceptForwardedIDToken godoc for the exact construction.
	//
	// Default (nil/empty): unkeyed SHA-256 over the domain-separated input.
	// Deterministic across deployments receiving the same token — this gives
	// cross-hop audit-log correlation when an aggregator (e.g. muster) fans a
	// single forwarded token out to multiple downstream MCP servers. Intended
	// for single-tenant deployments.
	//
	// Trade-off: anyone with audit-log access across two servers can link a user's
	// sessions across them via the token hash. For multi-tenant isolation, set this key
	// to a per-deployment secret — cross-hop correlation then holds only among servers
	// sharing the same key.
	//
	// Operator caveat: every MCP server in a correlation set must either all configure
	// the same key or all leave it empty. A single mismatched key silently breaks
	// correlation with no runtime error — the tokens still validate, the sessions just
	// no longer line up across hops. The library cannot detect the mismatch.
	//
	// Recommended: 32 random bytes from crypto/rand, loaded from a secret
	// manager or mounted file (not from an environment variable).
	SessionIDHMACKey []byte

	// ForwardedSessionIdentity selects the input of the "ext-" session ID that
	// Server.SessionIDForBearer, Server.AcceptForwardedIDToken and
	// Server.AcceptTrustedIssuerToken return for a validated bearer without a
	// refresh-token family.
	//
	// Default "" (treated as ForwardedSessionIdentityBearer): derived from the
	// token bytes, so a refreshed token is a new session.
	//
	// ForwardedSessionIdentityPrincipal: derived from iss, sub, azp (or aud)
	// and the act chain, so a resource server keeps per-session state (backend
	// connections, caches) across refreshes of an on-behalf-of token. A bearer
	// without a principal (not a JWT, or no iss/sub) keeps the bearer
	// derivation. Either way, SessionIDHMACKey keys the digest, and the
	// session ID is never a credential: every request's bearer is validated.
	ForwardedSessionIdentity ForwardedSessionIdentity

	// RequireNonceEcho enforces upstream id_token `nonce` claim matching on the
	// authorization-code callback. Derived from DisableNonceEchoRequirement
	// during config validation — operators should toggle the Disable* knob and
	// leave this field alone (same X / DisableX pattern as
	// ValidateRedirectURIAtAuthorization).
	RequireNonceEcho bool

	// DisableNonceEchoRequirement opts out of the upstream id_token `nonce`
	// echo check.
	DisableNonceEchoRequirement bool

	// EnableClientIDMetadataDocuments enables metadata discovery for URL client IDs
	// per MCP 2025-11-25. Configured and stored registrations take precedence;
	// otherwise the server resolves a pinned document or fetches it over HTTPS.
	// Default: false (disabled for backward compatibility)
	EnableClientIDMetadataDocuments bool

	// PreRegisteredClientIDMetadataDocuments pre-registers clients by their Client
	// ID Metadata Document (CIMD draft 03 section 9.2), for installations that
	// cannot or must not fetch the clients' documents. Requires
	// EnableClientIDMetadataDocuments. Exact client IDs only; these documents
	// never expire or trigger DNS/HTTP requests, and the library never refreshes
	// them. All other clients retain the normal CIMD fetch policy. Configure only
	// documents you reviewed against their live URL; updates require a server
	// restart. Authorization code clients still require consent. private_key_jwt
	// documents support only ID-JAG Access Token Requests (the JWT bearer grant).
	// A removed document falls back to the normal fetch policy; when that policy
	// refuses its client_id, the client is deprovisioned like a removed
	// PreRegisteredClients entry.
	PreRegisteredClientIDMetadataDocuments []ClientMetadata

	// PreRegisteredClientMetadata pre-registers Client ID Metadata Documents.
	// It cannot be combined with PreRegisteredClientIDMetadataDocuments.
	//
	// Deprecated: Use PreRegisteredClientIDMetadataDocuments.
	PreRegisteredClientMetadata []ClientMetadata

	// PreRegisteredClients are confidential clients registered out of band
	// with their RFC 7591 §2 metadata: a client_id that is not a URL,
	// token_endpoint_auth_method private_key_jwt with inline public jwks and a
	// pinned token_endpoint_auth_signing_alg (OIDC Registration §2), and grant_types
	// among authorization_code with refresh_token (which requires redirect_uris),
	// token exchange and the JWT bearer grant. They are served from memory ahead
	// of the client store and never written to it, so the configuration is their only
	// source: a change takes effect at the next start, and RFC 7592 client
	// management does not apply to them. A client_id is unique to the
	// authorization server (RFC 6749 section 2.2): the server does not start
	// when the client store registers or has retired a configured client_id,
	// and refuses to store one. Removing an entry deprovisions the client
	// (RFC 7592 section 2.3): its access and refresh tokens are refused at the
	// next start.
	PreRegisteredClients []ClientMetadata

	// RestrictClientMetadata limits metadata discovery to documents pinned in
	// PreRegisteredClientIDMetadataDocuments and hosts in ClientMetadataHosts.
	// Stored registrations take precedence. Other URL client IDs are refused
	// before DNS or HTTP (draft-ietf-oauth-client-id-metadata-document-03 sections 9.2
	// and 10.8). Requires EnableClientIDMetadataDocuments and at least one pin
	// or host.
	//
	// Default: false (any URL client_id is fetched under the SSRF guard)
	RestrictClientMetadata bool

	// ClientMetadataHosts lists the hosts whose metadata documents
	// RestrictClientMetadata lets the server fetch. Entries are exact
	// hostnames, matched case-insensitively and ignoring one trailing dot; no
	// wildcard, port or IP literal. A listed host gets no private-address
	// allowance: the fetch keeps the SSRF guard. Requires RestrictClientMetadata.
	ClientMetadataHosts []string

	// TrustedClients lists the clients whose authorization requests skip the
	// consent page, each with the exact https redirect URIs it may use. Every
	// other client, whether a Client ID Metadata Document URL or dynamically
	// registered, gets the consent page before the upstream identity provider.
	// Loopback redirect URIs cannot be listed. New refuses an invalid entry.
	//
	// Default: empty (every client gets the consent page)
	TrustedClients []TrustedClient

	// ConsentCookieKey optionally overrides the 32-byte AES-256-GCM key for
	// remembered grants and pending consent payloads. Replicas of one issuer
	// must use the same key. The memory and Valkey stores derive it from their
	// encryption key with HKDF; without encryption they keep a generated key
	// in the shared store. No additional configuration is required.
	ConsentCookieKey []byte

	// ClientMetadataFetchTimeout is the timeout for fetching client metadata from URL-based client_ids
	// This prevents indefinite blocking if a metadata URL is slow or unresponsive
	// Default: 10 seconds
	ClientMetadataFetchTimeout time.Duration

	// EnableRevocationEndpoint controls whether the OAuth 2.0 Token Revocation endpoint (RFC 7009)
	// is advertised in Authorization Server Metadata and available for use.
	// When true: revocation_endpoint will be included in /.well-known/oauth-authorization-server
	// When false: revocation_endpoint will NOT be advertised (endpoint not yet implemented)
	// SECURITY: Only enable when you have implemented the actual revocation endpoint handler
	// Default: false (not yet implemented)
	EnableRevocationEndpoint bool

	// EnableIntrospectionEndpoint controls whether the OAuth 2.0 Token Introspection endpoint (RFC 7662)
	// is advertised in Authorization Server Metadata and available for use.
	// When true: introspection_endpoint will be included in /.well-known/oauth-authorization-server
	// When false: introspection_endpoint will NOT be advertised (endpoint not yet implemented)
	// SECURITY: Only enable when you have implemented the actual introspection endpoint handler
	// Default: false (not yet implemented)
	EnableIntrospectionEndpoint bool

	// IntrospectionResourceServers lists client IDs permitted to introspect
	// tokens they do not own. Empty means strict same-client gating.
	//
	// SECURITY: an allowlisted resource server receives the full RFC 7662 §2.2
	// projection for any token issued to in-scope clients — including `sub`,
	// `email`, `name`, `scope`, and `aud`. Allowlist only services that are
	// already authorized to learn those attributes; this knob is not a
	// substitute for token-binding or DPoP if the goal is to gate on the
	// presenter rather than on the token's recipient.
	IntrospectionResourceServers []string

	// EnableUserInfoEndpoint controls whether the OIDC UserInfo endpoint
	// (OIDC Core 1.0 §5.3) is mounted and advertised. When true:
	//   - /oauth/userinfo is registered (RegisterOAuthRoutes).
	//   - `userinfo_endpoint` is included in the AS / OIDC discovery metadata.
	// Requires bearer-token-protected requests with the `openid` scope; the
	// `profile`, `email`, and `groups` scopes gate corresponding claims.
	// Default: false (opt-in to avoid exposing user data without operator consent).
	EnableUserInfoEndpoint bool

	// EnableClientManagementEndpoint controls whether RFC 7592 client management
	// routes (GET/PUT/DELETE /oauth/register/{client_id}) are mounted. When true:
	//   - management routes are registered (RegisterOAuthRoutes).
	//   - `registration_management_endpoint` is included in AS metadata (RFC 8414 §2).
	//   - `registration_access_token` and `registration_client_uri` are included in
	//     new DCR responses (RFC 7591 §3.2.1).
	// Default: false.
	EnableClientManagementEndpoint bool

	// DisableDynamicClientRegistration turns off RFC 7591 Dynamic Client
	// Registration: /oauth/register is not mounted, ServeClientRegistration
	// answers 404 and registration_endpoint is left out of the authorization
	// server metadata. EnableClientManagementEndpoint is refused with it.
	// Default: false.
	DisableDynamicClientRegistration bool

	// DisableAuthorizationServer makes the server a resource server only: New
	// accepts a nil provider, the authorization server routes and metadata
	// are not mounted and their handlers answer 404, the Server methods behind
	// them return ErrAuthorizationServerDisabled, and ValidateToken accepts
	// only JWTs from WithTrustedIssuers, which New then requires. A bearer
	// that is not such a JWT is refused without a store or provider lookup.
	// The protected resource metadata advertises only the authorization
	// servers listed in ResourceMetadataByPath. TrustedAudiences, the JWT
	// access token format and the introspection, userinfo and client
	// management endpoints are refused with it. Default: false.
	DisableAuthorizationServer bool

	// ClientMetadataCacheTTL is how long to cache a fetched client metadata
	// document whose response states no freshness lifetime. Cache-Control and
	// Expires take precedence; no-store, no-cache and expired responses are
	// not cached.
	// Default: 5 minutes
	ClientMetadataCacheTTL time.Duration
}

// CORSConfig holds CORS (Cross-Origin Resource Sharing) configuration for browser-based clients
// CORS is disabled by default for security. Only enable for browser-based MCP clients.
type CORSConfig struct {
	// AllowedOrigins is a list of allowed origin URLs for CORS requests.
	// Examples: ["https://app.example.com", "https://dashboard.example.com"]
	// Use "*" to allow all origins (requires AllowWildcardOrigin=true).
	// Empty list means CORS is disabled (default, secure).
	AllowedOrigins []string

	// AllowWildcardOrigin explicitly enables wildcard (*) origin support.
	// WARNING: This allows ANY website to make cross-origin requests to your OAuth server.
	// This creates significant CSRF attack surface and is NOT RECOMMENDED for production.
	// Only enable for development or when you fully understand the security implications.
	// Must be explicitly set to true when using "*" in AllowedOrigins.
	// Default: false (wildcard origins are rejected)
	AllowWildcardOrigin bool

	// AllowCredentials enables the Access-Control-Allow-Credentials header.
	// Required if your browser client needs to send cookies or authorization headers.
	// Must be true for OAuth flows that require Bearer tokens.
	// SECURITY: Cannot be used with wildcard origin (per CORS specification).
	// Default: false
	AllowCredentials bool

	// MaxAge is the maximum time (in seconds) browsers can cache preflight responses.
	// Default: 3600 (1 hour)
	MaxAge int
}

// InterstitialConfig configures the OAuth success interstitial page
// displayed when redirecting to custom URL schemes (cursor://, vscode://, etc.)
//
// Per RFC 8252 Section 7.1, browsers may fail silently on 302 redirects to custom
// URL schemes. The interstitial page provides visual feedback and a manual fallback.
//
// Configuration Priority:
//  1. CustomHandler - if set, takes full control of the response
//  2. CustomTemplate - if set, uses the provided HTML template
//  3. Branding - if set, customizes the default template's appearance
//  4. Default - uses the built-in template with standard styling
type InterstitialConfig struct {
	// CustomHandler allows complete control over the interstitial response.
	// When set, this handler is called instead of rendering any template.
	// The handler receives the redirect URL and app name as request context values.
	// Use oauth.InterstitialRedirectURL(ctx) and oauth.InterstitialAppName(ctx) to extract them.
	//
	// SECURITY: The handler MUST set appropriate security headers.
	// Use security.SetInterstitialSecurityHeaders() as a baseline.
	// If you include custom inline scripts, you must update CSP headers accordingly.
	//
	// Example:
	//   CustomHandler: func(w http.ResponseWriter, r *http.Request) {
	//       redirectURL := oauth.InterstitialRedirectURL(r.Context())
	//       appName := oauth.InterstitialAppName(r.Context())
	//       security.SetInterstitialSecurityHeaders(w, "https://auth.example.com")
	//       // Serve your custom response...
	//   }
	CustomHandler func(w http.ResponseWriter, r *http.Request)

	// CustomTemplate is a custom HTML template string using Go's html/template syntax.
	// Available template variables:
	//   - {{.RedirectURL}} - The OAuth callback redirect URL (marked safe for href)
	//   - {{.AppName}} - Human-readable application name (e.g., "Cursor", "Visual Studio Code")
	//   - All InterstitialBranding fields ({{.LogoURL}}, {{.Title}}, etc.)
	//
	// SECURITY: The template is parsed using html/template which auto-escapes HTML.
	// If you include inline scripts, you must update CSP headers accordingly.
	// Consider using security.SetInterstitialSecurityHeaders() with custom script hashes.
	//
	// Ignored if CustomHandler is set.
	CustomTemplate string

	// Branding allows customization of the default template's appearance.
	// This is the simplest way to add your organization's branding without
	// providing a complete custom template.
	//
	// Ignored if CustomHandler or CustomTemplate is set.
	Branding *InterstitialBranding
}

// ProtectedResourceConfig holds per-path configuration for Protected Resource Metadata (RFC 9728).
// This allows different protected resources on the same domain to advertise different
// authorization requirements (scopes, authorization servers, etc.).
//
// Per MCP 2025-11-25, sub-path discovery enables clients to understand the specific
// requirements for different endpoints on the same resource server.
//
// Example:
//
//	ResourceMetadataByPath: map[string]ProtectedResourceConfig{
//	    "/mcp/files": {
//	        ScopesSupported: []string{"files:read", "files:write"},
//	    },
//	    "/mcp/admin": {
//	        ScopesSupported: []string{"admin:access"},
//	    },
//	}
type ProtectedResourceConfig struct {
	// ScopesSupported lists the scopes required/supported for this specific resource path.
	// If empty, falls back to the server's default SupportedScopes configuration.
	// Per RFC 9728, this helps clients determine what access they need to request.
	ScopesSupported []string

	// AuthorizationServers lists the authorization server URLs for this resource.
	// If empty, defaults to the server's Issuer.
	// This allows different resource paths to point to different authorization servers.
	AuthorizationServers []string

	// BearerMethodsSupported specifies how bearer tokens can be sent.
	// Default: ["header"] (Authorization header only).
	// Options: "header", "body", "query" (per RFC 6750).
	// Note: "body" and "query" are discouraged for security reasons.
	BearerMethodsSupported []string

	// ResourceIdentifier is the canonical identifier for this specific resource.
	// If empty, derived from the server's ResourceIdentifier or Issuer + path.
	// Used for audience validation per RFC 8707.
	ResourceIdentifier string
}

// InterstitialBranding configures visual elements of the default interstitial page.
// All fields are optional - unset fields use the default values.
//
// Security Best Practices:
//   - LogoURL must use HTTPS (enforced at startup)
//   - Host logos on trusted CDNs or your own infrastructure
//   - Use immutable/versioned URLs for logos (e.g., include hash in filename)
//   - Note: Browsers don't support Subresource Integrity (SRI) for images,
//     so HTTPS and trusted hosting are your primary security controls
type InterstitialBranding struct {
	// LogoURL is an optional URL to a logo image (PNG, SVG, JPEG).
	// Must be HTTPS for security (validated at startup). HTTP is only allowed
	// when AllowInsecureHTTP is enabled for local development.
	// Leave empty to use the default animated checkmark icon.
	// Recommended size: 80x80 pixels or larger (displayed at 80px height).
	//
	// Security: Host on a trusted CDN with immutable URLs. The image is loaded
	// with crossorigin="anonymous" for better security isolation.
	LogoURL string

	// LogoAlt is the alt text for the logo image.
	// Required for accessibility if LogoURL is set.
	// Default: "Logo" (if LogoURL is set)
	LogoAlt string

	// Title replaces the "Authorization Successful" heading.
	// Example: "Connected to Acme Corp"
	Title string

	// Message replaces the default success message.
	// Use {{.AppName}} placeholder for the application name.
	// Example: "You have been authenticated with {{.AppName}}. You can now close this window."
	// Default: "You have been authenticated successfully. Return to {{.AppName}} to continue."
	Message string

	// ButtonText replaces the "Open [AppName]" button text.
	// Use {{.AppName}} placeholder for the application name.
	// Example: "Return to {{.AppName}}"
	// Default: "Open {{.AppName}}"
	ButtonText string

	// PrimaryColor is the primary/accent color for buttons and highlights.
	// Must be a valid CSS color value (hex, rgb, hsl, or named color).
	// Examples: "#4F46E5", "rgb(79, 70, 229)", "indigo"
	// Default: "#00d26a" (green)
	PrimaryColor string

	// BackgroundGradient is the body background CSS value.
	// Can be a solid color, gradient, or any valid CSS background value.
	// Example: "linear-gradient(135deg, #1e3a5f 0%, #2d5a87 100%)"
	// Default: "linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%)"
	BackgroundGradient string

	// CustomCSS is additional CSS to inject into the page.
	// This CSS is added after the default styles, allowing overrides.
	// SECURITY: Must not contain "</style>" to prevent injection attacks.
	// Validated at startup - server will panic if invalid.
	// Example: ".container { max-width: 600px; }"
	CustomCSS string
}

// AuthorizationEndpoint returns the full URL to the authorization endpoint
func (c *Config) AuthorizationEndpoint() string {
	return c.Issuer + EndpointPathAuthorize
}

// TokenEndpoint returns the full URL to the token endpoint
func (c *Config) TokenEndpoint() string {
	return c.Issuer + EndpointPathToken
}

// RegistrationEnabled reports whether RFC 7591 Dynamic Client Registration
// is served: the authorization server is on and registration is not turned
// off.
func (c *Config) RegistrationEnabled() bool {
	return !c.DisableAuthorizationServer && !c.DisableDynamicClientRegistration
}

// RegistrationEndpoint returns the full URL to the dynamic client registration endpoint
func (c *Config) RegistrationEndpoint() string {
	return c.Issuer + EndpointPathRegister
}

// ProtectedResourceMetadataEndpoint returns the full URL to the RFC 9728 Protected Resource Metadata endpoint
// This endpoint is used in WWW-Authenticate headers to help MCP clients discover authorization server information
func (c *Config) ProtectedResourceMetadataEndpoint() string {
	return helpers.ProtectedResourceMetadataURL(c.GetResourceIdentifier())
}

// RevocationEndpoint returns the full URL to the RFC 7009 token revocation endpoint
func (c *Config) RevocationEndpoint() string {
	return c.Issuer + EndpointPathRevoke
}

// IntrospectionEndpoint returns the full URL to the RFC 7662 token introspection endpoint
func (c *Config) IntrospectionEndpoint() string {
	return c.Issuer + EndpointPathIntrospect
}

// UserInfoEndpoint returns the full URL to the OIDC Core 1.0 §5.3 UserInfo endpoint.
func (c *Config) UserInfoEndpoint() string {
	return c.Issuer + EndpointPathUserInfo
}

// ClientManagementEndpoint returns the base URL for the RFC 7592 client
// management endpoint. Individual client endpoints append "/{client_id}".
func (c *Config) ClientManagementEndpoint() string {
	return c.Issuer + EndpointPathClientManagement
}

// JWKSEndpoint returns the full URL to the JWKS discovery endpoint (RFC 7517).
// Advertised in Authorization Server Metadata only when AccessTokenFormat is
// AccessTokenFormatJWT.
func (c *Config) JWKSEndpoint() string {
	return c.Issuer + EndpointPathJWKS
}

// IsJWTAccessTokenFormat reports whether the server should issue JWTs as
// access tokens. Empty AccessTokenFormat is treated as opaque so existing
// deployments remain unaffected.
func (c *Config) IsJWTAccessTokenFormat() bool {
	return c.AccessTokenFormat == AccessTokenFormatJWT
}

// Validate enforces invariants that cannot be expressed in the type system.
// It is called by [New] after [applySecureDefaults] and returns a non-nil
// error if the configuration would produce a server that is unsafe to run.
//
// Currently this checks AccessTokenFormat consistency: in JWT mode the
// signing key, kid, and algorithm must all be set, the algorithm must be in
// the closed accepted set, and the algorithm must match the key type
// (RS* with RSA, ES* with ECDSA on the matching curve). All other fields
// are validated at construction time via applySecureDefaults / the
// dedicated validate* helpers.
func (c *Config) Validate() error {
	if c.Issuer == "" {
		return ErrMissingIssuer
	}
	if err := helpers.ValidateScopes(c.RequiredUpstreamScopes); err != nil {
		return fmt.Errorf("RequiredUpstreamScopes: %w", err)
	}

	for _, check := range []func() error{
		c.validateIntrospectionResourceServers,
		func() error { return validatePreRegisteredClientIDMetadataDocuments(c) },
		func() error { return validatePreRegisteredClients(c) },
		func() error { return validateRestrictClientMetadata(c) },
		func() error { return validateTrustedClients(c.TrustedClients) },
		c.validateServerSwitches,
	} {
		if err := check(); err != nil {
			return err
		}
	}

	if len(c.ConsentCookieKey) > 0 {
		if _, err := security.NewEncryptor(c.ConsentCookieKey); err != nil {
			return fmt.Errorf("ConsentCookieKey: %w", err)
		}
	}

	switch c.ForwardedSessionIdentity {
	case "", ForwardedSessionIdentityBearer, ForwardedSessionIdentityPrincipal:
	default:
		return fmt.Errorf("ForwardedSessionIdentity %q is not recognized (allowed: %q, %q)",
			c.ForwardedSessionIdentity, ForwardedSessionIdentityBearer, ForwardedSessionIdentityPrincipal)
	}

	if !c.IsJWTAccessTokenFormat() {
		// AccessTokenFormatOpaque (or empty/unknown — treated as opaque).
		// Reject anything that is not the explicit opaque value or empty so
		// typos like "JWT" (uppercase) surface as configuration errors
		// rather than silently downgrading to opaque.
		switch c.AccessTokenFormat {
		case "", AccessTokenFormatOpaque:
			return nil
		default:
			return fmt.Errorf("AccessTokenFormat %q is not recognized (allowed: %q, %q)",
				c.AccessTokenFormat, AccessTokenFormatOpaque, AccessTokenFormatJWT)
		}
	}

	if c.AccessTokenSigningKey == nil {
		return fmt.Errorf("AccessTokenSigningKey is required when AccessTokenFormat is %q", AccessTokenFormatJWT)
	}
	if c.AccessTokenSigningKeyID == "" {
		return fmt.Errorf("AccessTokenSigningKeyID is required when AccessTokenFormat is %q", AccessTokenFormatJWT)
	}
	if c.AccessTokenSigningAlgorithm == "" {
		return fmt.Errorf("AccessTokenSigningAlgorithm is required when AccessTokenFormat is %q", AccessTokenFormatJWT)
	}
	if !supportedSigningAlgorithms[c.AccessTokenSigningAlgorithm] {
		return fmt.Errorf("AccessTokenSigningAlgorithm %q is not supported (allowed: %s); HMAC and \"none\" are rejected by design",
			c.AccessTokenSigningAlgorithm, supportedSigningAlgorithmsList())
	}
	return validateSigningKeyMatchesAlgorithm(c.AccessTokenSigningKey, c.AccessTokenSigningAlgorithm)
}

// validateServerSwitches refuses settings that need a part of the server
// that DisableAuthorizationServer or DisableDynamicClientRegistration turns
// off.
func (c *Config) validateServerSwitches() error {
	if c.DisableDynamicClientRegistration && c.EnableClientManagementEndpoint {
		return errors.New("EnableClientManagementEndpoint requires Dynamic Client Registration (RFC 7592)")
	}
	if !c.DisableAuthorizationServer {
		return nil
	}
	for _, setting := range []struct {
		name string
		set  bool
	}{
		{"TrustedAudiences", len(c.TrustedAudiences) > 0},
		{"AccessTokenFormat jwt", c.IsJWTAccessTokenFormat()},
		{"EnableIntrospectionEndpoint", c.EnableIntrospectionEndpoint},
		{"EnableUserInfoEndpoint", c.EnableUserInfoEndpoint},
		{"EnableClientManagementEndpoint", c.EnableClientManagementEndpoint},
	} {
		if setting.set {
			return fmt.Errorf("%s requires the authorization server, which DisableAuthorizationServer turns off", setting.name)
		}
	}
	return nil
}

// validateIntrospectionResourceServers rejects empty entries in the allowlist.
// An empty string would never match a requesting client (the requester gate
// bails when requestingClient == ""), so an empty entry can only mask
// operator intent — fail closed at startup.
func (c *Config) validateIntrospectionResourceServers() error {
	for i, entry := range c.IntrospectionResourceServers {
		if entry == "" {
			return fmt.Errorf("IntrospectionResourceServers[%d] is empty", i)
		}
	}
	return nil
}

// validateSigningKeyMatchesAlgorithm enforces that the configured private
// key family (RSA or ECDSA) matches the configured JWS algorithm. This is
// the construction-time defense against alg-confusion attacks: a
// misconfigured server that pairs an RSA key with ES256 (or vice versa)
// must fail to start, not start and emit unverifiable tokens.
func validateSigningKeyMatchesAlgorithm(key crypto.Signer, alg string) error {
	switch alg {
	case SigningAlgorithmRS256, SigningAlgorithmRS384, SigningAlgorithmRS512:
		if _, ok := key.(*rsa.PrivateKey); !ok {
			return fmt.Errorf("AccessTokenSigningAlgorithm %q requires an *rsa.PrivateKey, got %T", alg, key)
		}
		return nil
	case SigningAlgorithmES256:
		return validateECDSAKeyForCurve(key, alg, "P-256")
	case SigningAlgorithmES384:
		return validateECDSAKeyForCurve(key, alg, "P-384")
	default:
		return fmt.Errorf("AccessTokenSigningAlgorithm %q is not supported", alg)
	}
}

// validateECDSAKeyForCurve checks that key is an *ecdsa.PrivateKey on the
// curve required by alg. ES256 requires P-256 and ES384 requires P-384;
// RFC 7518 §3.1 binds curve to algorithm and any mismatch is treated as a
// configuration error.
func validateECDSAKeyForCurve(key crypto.Signer, alg, requiredCurve string) error {
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("AccessTokenSigningAlgorithm %q requires an *ecdsa.PrivateKey, got %T", alg, key)
	}
	if ec.Curve == nil {
		return fmt.Errorf("AccessTokenSigningAlgorithm %q requires curve %s, ECDSA key has nil curve", alg, requiredCurve)
	}
	if ec.Curve.Params().Name != requiredCurve {
		return fmt.Errorf("AccessTokenSigningAlgorithm %q requires curve %s, got %s", alg, requiredCurve, ec.Curve.Params().Name)
	}
	return nil
}

// supportedSigningAlgorithmsList returns the closed set of accepted
// algorithms as a comma-separated string, sorted for deterministic error
// messages.
func supportedSigningAlgorithmsList() string {
	algs := make([]string, 0, len(supportedSigningAlgorithms))
	for a := range supportedSigningAlgorithms {
		algs = append(algs, a)
	}
	sort.Strings(algs)
	return strings.Join(algs, ", ")
}

// GetResourceIdentifier returns the resource identifier for this server
// If ResourceIdentifier is explicitly configured, returns that value
// Otherwise, defaults to the Issuer value (secure default)
// Per RFC 8707, this identifier is used for token audience binding
func (c *Config) GetResourceIdentifier() string {
	if c.ResourceIdentifier != "" {
		return c.ResourceIdentifier
	}
	return c.Issuer
}

// PathResourceIdentifier returns the resource identifier advertised for the
// Protected Resource Metadata path resourcePath: pathConfig.ResourceIdentifier
// when set, else GetResourceIdentifier with the cleaned, slash-rooted
// resourcePath appended (the root path appends nothing). A
// ResourceMetadataByPath key and the request path it is served at therefore
// yield the same identifier.
func (c *Config) PathResourceIdentifier(resourcePath string, pathConfig ProtectedResourceConfig) string {
	if pathConfig.ResourceIdentifier != "" {
		return pathConfig.ResourceIdentifier
	}
	cleanPath := path.Clean("/" + strings.TrimPrefix(resourcePath, "/"))
	if cleanPath == "/" {
		return c.GetResourceIdentifier()
	}
	return c.GetResourceIdentifier() + cleanPath
}

// servesResource reports whether resource names a protected resource this
// server issues tokens for: GetResourceIdentifier or the identifier of a
// ResourceMetadataByPath entry. URLs are compared after normalization
// (scheme and host case, default port, trailing slash), as ValidateToken
// compares a token's audience.
func (c *Config) servesResource(resource string) bool {
	return slices.ContainsFunc(c.resourceIdentifiers(), func(identifier string) bool {
		return resourcesMatch(resource, identifier)
	})
}

// resourceIdentifiers returns GetResourceIdentifier followed by the
// identifier of every ResourceMetadataByPath entry, in path order.
func (c *Config) resourceIdentifiers() []string {
	identifiers := []string{c.GetResourceIdentifier()}
	for _, resourcePath := range slices.Sorted(maps.Keys(c.ResourceMetadataByPath)) {
		identifiers = append(identifiers, c.PathResourceIdentifier(resourcePath, c.ResourceMetadataByPath[resourcePath]))
	}
	return identifiers
}

// SetTrustedSchemesMap builds the pre-computed trusted schemes map from the given schemes.
// This is primarily used for testing purposes. In production, the map is built
// automatically by validateTrustedPublicRegistrationSchemes during config validation.
// Schemes are normalized to lowercase for case-insensitive matching.
func (c *Config) SetTrustedSchemesMap(schemes []string) {
	if len(schemes) == 0 {
		c.trustedSchemesMap = nil
		return
	}
	c.trustedSchemesMap = make(map[string]bool, len(schemes))
	for _, scheme := range schemes {
		// Normalize to lowercase for case-insensitive matching (RFC 3986)
		c.trustedSchemesMap[strings.ToLower(scheme)] = true
	}
}

// SetTrustedRedirectURIsSet builds the pre-computed trusted redirect URI set from the
// given URIs. URIs are normalized per RFC 3986 (lowercase scheme + host, default port
// stripped). Invalid entries are skipped.
func (c *Config) SetTrustedRedirectURIsSet(uris []string) {
	if len(uris) == 0 {
		c.trustedRedirectURIsSet = nil
		return
	}
	c.trustedRedirectURIsSet = make(map[string]bool, len(uris))
	for _, uri := range uris {
		if normalized, err := normalizeTrustedRedirectURI(uri); err == nil {
			c.trustedRedirectURIsSet[normalized] = true
		}
	}
	if len(c.trustedRedirectURIsSet) == 0 {
		c.trustedRedirectURIsSet = nil
	}
}
