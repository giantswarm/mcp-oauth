# Security Architecture

This document provides a deep technical reference for the security implementation of the `mcp-oauth` library. It details how OAuth 2.1 security best practices are implemented across the two-layer authentication system.

**For practical security configuration, see the [Security Guide](./docs/security.md).**

## Table of Contents

1. [Overview](#overview)
2. [Two-Layer Architecture](#two-layer-architecture)
3. [PKCE Implementation](#pkce-implementation)
4. [State Parameter Protection](#state-parameter-protection)
5. [Client Authentication](#client-authentication)
6. [Client ID Metadata Documents Security](#client-id-metadata-documents-security)
7. [Token Security](#token-security)
8. [DPoP Sender-Constraint (RFC 9449)](#dpop-sender-constraint-rfc-9449)
9. [Attack Mitigation](#attack-mitigation)
10. [Security Checklist](#security-checklist)

## Overview

The `mcp-oauth` library implements an OAuth 2.1-compliant proxy pattern where the OAuth server acts as an intermediary between MCP clients and identity providers (Google, GitHub, etc.). This architecture requires careful security implementation at multiple layers.

**Key Security Principle**: Defense in depth - multiple overlapping security mechanisms protect against various attack vectors.

## Two-Layer Architecture

```
┌─────────────┐           ┌──────────────┐           ┌──────────────┐
│             │  Layer 1  │              │  Layer 2  │              │
│ MCP Client  │ ◄────────►│ OAuth Server │ ◄────────►│   Provider   │
│ (Public)    │   PKCE    │(Confidential)│PKCE+Secret│ (Google,etc) │
│             │           │              │           │              │
└─────────────┘           └──────────────┘           └──────────────┘
```

### Layer 1: MCP Client ↔ OAuth Server

**Client Type**: Public (mobile apps, SPAs, command-line tools)

**Security Mechanisms**:
- **PKCE (Proof Key for Code Exchange)**: Mandatory
- **State Parameter**: CSRF protection
- **Short-lived authorization codes**: 10 minutes default
- **One-time use codes**: Prevents replay attacks

**Why PKCE is critical**:
- Public clients cannot securely store client secrets
- PKCE prevents authorization code interception attacks
- Cryptographically binds authorization request to token exchange

### Layer 2: OAuth Server ↔ Provider

**Client Type**: Confidential (server-side application)

**Security Mechanisms**:
- **Client Secret**: Server authentication to provider
- **PKCE**: OAuth 2.1 enhancement (defense-in-depth)
- **State Parameter**: Server-generated CSRF protection
- **HTTPS**: Mandatory for all communications

**Why both Client Secret AND PKCE**:
- Client secret: Authenticates the OAuth server to the provider
- PKCE: Prevents authorization code injection attacks
- OAuth 2.1 recommends PKCE for ALL client types, not just public clients

## PKCE Implementation

### Client-to-Server PKCE (Layer 1)

**Flow**:
1. MCP client generates random `code_verifier` (43-128 characters)
2. Client computes `code_challenge = SHA256(code_verifier)`
3. Client sends challenge to OAuth server in authorization request
4. OAuth server refuses with `invalid_request` a challenge that is not RFC 7636-shaped (S256: 43-character unpadded base64url SHA-256 hash), then stores it in authorization state
5. OAuth server returns authorization code to client
6. Client sends code + verifier to OAuth server for token exchange
7. OAuth server validates: `SHA256(received_verifier) == stored_challenge`

**Implementation**: `server/flows.go` - `ExchangeAuthorizationCode()`

**Security Properties**:
- Prevents code interception attacks
- Attacker needs both code AND original verifier
- Verifier never transmitted during authorization (only challenge)

### Server-to-Provider PKCE (Layer 2)

**Flow**:
1. OAuth server generates random `provider_code_verifier`
2. Server computes `provider_code_challenge = SHA256(provider_code_verifier)`
3. Server sends challenge to provider (Google) in authorization request
4. Server stores verifier in authorization state
5. Provider returns authorization code to server
6. Server sends code + verifier to provider for token exchange
7. Provider validates: `SHA256(received_verifier) == stored_challenge`

**Implementation**: `server/flows.go` - `StartAuthorizationFlow()`, `HandleProviderCallback()`

**Security Properties**:
- Prevents authorization code injection attacks
- Protects against compromised state parameters
- OAuth 2.1 compliance for confidential clients
- Defense-in-depth alongside client secret

**Why Both PKCE Layers**:
- Layer 1 PKCE: Protects public clients (cannot use secrets)
- Layer 2 PKCE: Protects against advanced attacks on confidential clients
- Each layer has different threat model and protection scope

## State Parameter Protection

The implementation uses **dual-layer state protection** for defense-in-depth:

### Client State (Layer 1)

The client's `state` is OPTIONAL and opaque to this server (OAuth 2.1
§4.1.1). The server only bounds its length (`MaxStateLength`) and returns it
unchanged in the redirect. The client compares it; PKCE, which the server
enforces on every authorization request, provides the same CSRF protection
(RFC 9700 §2.1). It never keys stored state: each flow is stored under a
server-generated `StateID`, so clients sending equal or short values cannot
collide.

**Purpose**: Lets the MCP client detect CSRF on its own redirect

**Validation**: `server/validation.go` - `validateClientStateParameter()` (length only)

### Provider State (Layer 2)

```go
// Generated by OAuth server
providerState := generateRandomToken() // 43 characters, 256 bits entropy

// Requirements:
// - Server-generated (trusted entropy source)
// - Different from client state
// - Single-use (deleted after validation)
// - Validated with constant-time comparison
```

**Purpose**: Protects OAuth server against callback injection attacks

**Validation**: `server/flows.go` - `HandleProviderCallback()`

### Why Two State Parameters?

1. **Different threat models**: Client-side CSRF vs. server-side callback injection
2. **Independent validation**: The client validates its own state; the server validates the provider state
3. **Defense-in-depth**: Compromise of one doesn't compromise the other
4. **Clear separation**: Client state for client, server state for provider

## Client Authentication

### Confidential Clients

**Authentication Method**: `client_secret_basic` or `client_secret_post`

```go
// Secret generation: 32 bytes (256 bits) random data
clientSecret := generateRandomToken() // 43 characters base64url

// Storage: bcrypt hash with constant-time comparison
hash := bcrypt.GenerateFromPassword([]byte(clientSecret), bcrypt.DefaultCost)
```

**Security Features**:
- Secrets never logged or exposed in errors
- Bcrypt with constant-time comparison (timing attack protection)
- Dummy hash comparison for non-existent clients (prevents enumeration)
- Minimum 256 bits entropy (exceeds OAuth recommendations)

**Implementation**: `storage/memory/memory.go` - `ValidateClientSecret()`

### Public Clients

**Authentication Method**: `none`

**Security Restrictions**:
- MUST use PKCE (enforced by default)
- Cannot access token introspection endpoint
- Cannot use refresh token rotation

## Client ID Metadata Documents Security

This section documents the security architecture for URL-based client identifiers per MCP 2025-11-25 and draft-ietf-oauth-client-id-metadata-document-00.

### Overview

The library supports using HTTPS URLs as `client_id` values, where the URL points to a JSON document containing client metadata. This enables OAuth flows where the authorization server and client have no pre-existing relationship.

**Feature Status**: Optional (disabled by default via `EnableClientIDMetadataDocuments`)

### SSRF Protection (Multi-Layered)

**Critical Security Requirement**: Prevent Server-Side Request Forgery attacks against internal infrastructure.

#### Layer 1: Initial URL Validation

```go
// validateAndSanitizeMetadataURL performs DNS resolution and blocks private IPs
func validateAndSanitizeMetadataURL(clientID string) (string, error) {
    // Resolve hostname to IP addresses
    ips, err := net.LookupIP(hostname)

    // Block private/internal ranges
    for _, ip := range ips {
        if isPrivateIP(ip) {
            return "", fmt.Errorf("SSRF protection: private IP detected")
        }
    }
    // Reconstruct URL from validated components
    return reconstructedURL, nil
}
```

#### Layer 2: Connection-Time Validation (DNS Rebinding Protection)

**Critical Enhancement**: Validates IPs at connection time, not just during initial validation.

```go
// createSSRFProtectedTransport validates IPs when actually connecting
Transport: &http.Transport{
    DialContext: func(dialCtx context.Context, network, addr string) {
        // Re-resolve DNS at connection time
        ips, err := net.DefaultResolver.LookupIPAddr(dialCtx, host)

        // Validate each resolved IP
        for _, ipAddr := range ips {
            if isPrivateIP(ipAddr.IP) {
                return nil, fmt.Errorf("SSRF protection at connection time")
            }
        }
    }
}
```

**Why This Matters**: Prevents DNS rebinding attacks where an attacker controls DNS and changes resolution between validation and connection time.

#### Blocked IP Ranges

Every guarded client (CIMD metadata, the `providers/oidc` SSRF-safe and host-scoped clients, and the public `outbound` transport) refuses the same addresses: every address that is not globally reachable, as `code.dny.dev/ssrf` classifies it. An IPv4 address in IPv6 form (`::ffff:10.0.0.1`) is checked as IPv4.

- **IPv4**: loopback `127.0.0.0/8`, RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), link-local `169.254.0.0/16` with the cloud metadata address, `0.0.0.0/8`, shared address space `100.64.0.0/10`, the documentation, benchmarking, multicast and reserved ranges, and broadcast.
- **IPv6**: everything outside the global unicast range `2000::/3` (`::`, `::1`, `fc00::/7`, `fe80::/10`, multicast, IPv4-mapped forms) and the special-purpose ranges inside it (6to4 `2002::/16`, documentation `2001:db8::/32`, ...). An address behind the NAT64 prefix `64:ff9b::/96` is checked as the IPv4 address it carries, so an IPv6-only cluster with DNS64 reaches public IPv4 destinations and `64:ff9b::a9fe:a9fe` stays refused.

A host on a private-host list (`AllowPrivateIPJWKSHosts`, `AllowPrivateIPClientMetadataHosts`, `outbound.Options.PrivateHosts`) additionally reaches RFC 1918 and RFC 4193 addresses, never loopback, link-local or unspecified.

**Implementation**: `internal/egress` (the guard, the dialer and the redirect policy), used by `server/cimd.go`, `providers/oidc` and `outbound`

The guarded dialers try every validated address in the order DNS returned them and use the first that connects. As `net.Dialer` does, each attempt gets the time left divided by the addresses left, with a two-second floor, so an address that drops packets does not use up the whole dial timeout.

#### Egress Proxies

The guarded dialers (CIMD metadata, the `providers/oidc` SSRF-safe and host-scoped clients, and the `outbound` transport) honor `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`: an `https` request uses `HTTPS_PROXY`, an `http` request (only to a listed private host) uses `HTTP_PROXY`, and either way the proxy is asked for a `CONNECT` tunnel. A host that `NO_PROXY` matches is dialed directly and keeps the full guard. A proxied connection is a `CONNECT` tunnel to the IP the guard validated, never to the hostname, so the proxy does not resolve the host again and the connection-time check still covers the address reached. TLS through the tunnel verifies the original hostname.

- The host is still resolved locally, so the server needs DNS for the hosts it fetches from.
- When `HTTPS_PROXY` is set, these fetches go through the proxy even if a direct connection would work. A proxy that only admits listed domain names refuses a `CONNECT` to an IP, and the fetch fails closed; list such hosts in `NO_PROXY` to reach them directly. For CIMD, pre-register the clients in `PreRegisteredClientMetadata` instead, so no fetch happens (draft-03 §9.2), and set `RestrictClientMetadata` to refuse every other client ID without a request. A `CONNECT` by hostname is not offered: it would move the last DNS lookup, and with it the §10.7 special-use check, into the proxy.
- Only `http://` and `https://` proxies are supported. An `https://` proxy is verified against the system trust store, not a client's custom CA pool. The proxy address itself is operator configuration and is not checked.
- Each validated address is its own `CONNECT`, tried in turn under the same time split as a direct dial. Reaching the proxy and its answer to `CONNECT` are bounded by the attempt's share of the dialer timeout.

**Implementation**: `internal/proxytunnel`

#### Redirects

net/http copies the first request's headers onto every redirect and drops only `Authorization`, `Cookie` and `WWW-Authenticate`, and only when the host leaves the original domain: a custom header such as `X-API-Key` follows every redirect. The SSRF-safe clients of `providers/oidc` and `outbound.NewClient` use `outbound.CheckRedirect` instead: once the chain leaves the first request's origin (scheme, host and port) it keeps only `Accept`, `Accept-Encoding`, `Accept-Language`, `Cache-Control`, `Content-Type`, `Mcp-Protocol-Version` and `User-Agent` (no `Referer`, whose query may carry a credential), and it refuses a 307 or 308 that would resend a request body to another origin. The guarded transport applies the same rule again when it sends the request, after the client has added cookie jar cookies, so the host-scoped clients and a client with another redirect policy are covered too. A redirect target is dialed through the same guard as the first request. The host-scoped clients refuse every redirect to another host or port.

#### TLS-intercepting proxies

TLS runs end to end through the `CONNECT` tunnel and is verified against the system trust store or the configured CA pool. A proxy that intercepts TLS fails that verification unless its CA is configured explicitly (`outbound.Options.InterceptingProxyCA`); such a proxy decrypts the traffic and sees every credential sent through it.

### DoS Protection (Multi-Level)

#### Rate Limiting (Per-Domain)

```go
// Default: 10 requests/second per domain, burst of 20
metadataFetchRateLimiter := security.NewRateLimiter(10, 20, logger)
```

**Why Per-Domain**: Prevents one attacker from exhausting resources for all domains.

#### Singleflight Deduplication

```go
// Prevents concurrent fetches of the same URL
result, err, _ := s.metadataFetchGroup.Do(clientID, func() {
    // Only one fetch in flight per URL
})
```

**Prevents**: DoS via simultaneous requests for the same uncached client_id.

#### Resource Limits

- **Document Size**: 1 MB maximum (prevents memory exhaustion)
- **Fetch Timeout**: 10 seconds default (prevents hanging connections)
- **Cache Size**: 1000 entries with LRU eviction (prevents unbounded growth)
- **Redirect Following**: Disabled (prevents redirect-based attacks)
- **Cache-Control max-age**: Capped at 1 hour (prevents excessive caching)

### Input Validation

#### URL Structure Validation

```go
func isClientIDMetadataDocumentURL(clientID string) bool {
    // MUST be HTTPS only
    if u.Scheme != "https" { return false }

    // SECURITY: Reject userinfo (credentials in URL)
    if u.User != nil { return false }

    // SECURITY: Reject query parameters (injection prevention)
    if u.RawQuery != "" { return false }

    // Fragment components are prohibited, including empty ones.
    if strings.Contains(clientID, "#") { return false }
}
```

**Prevented Attacks**:
- Credential leakage via `https://user:pass@evil.com`
- Injection via `https://example.com?redirect=http://evil.com`
- Path traversal via `https://example.com#../../etc/passwd`

#### Content-Type Validation

```go
// Strict Content-Type validation
contentType := resp.Header.Get("Content-Type")
if mediaType != "application/json" {
    return fmt.Errorf("must be application/json")
}

// Charset must be UTF-8 (JSON spec requirement)
if charset != "utf-8" && charset != "utf8" {
    return fmt.Errorf("only UTF-8 supported")
}
```

#### Client ID Matching (Critical Security)

```go
// MUST match exactly - prevents impersonation
if metadata.ClientID != clientID {
    return fmt.Errorf("client_id mismatch: document contains %q but fetched from %q",
        metadata.ClientID, clientID)
}
```

**Why Critical**: Without this check, an attacker could host a metadata document claiming to be any client_id.

### Redirect URI Validation

OAuth 2.1 requirements enforced for metadata-sourced redirect URIs:

- **HTTPS Required**: Except for localhost (127.0.0.1, ::1, localhost)
- **Scheme Restriction**: Only `http` and `https` allowed
- **Localhost HTTP**: Only loopback addresses permitted for HTTP

### Caching Security

#### Cache Characteristics

- **Type**: In-memory LRU cache
- **Max Size**: 1000 entries (prevents memory exhaustion)
- **TTL**: 5 minutes default, respects HTTP Cache-Control
- **Max Cache-Control**: Capped at 1 hour (prevents cache poisoning)
- **Cleanup**: Background goroutine removes expired entries every 5 minutes

#### Cache Metrics

The cache tracks performance metrics for monitoring:

```go
type cacheMetrics struct {
    hits       uint64 // Cache hits
    misses     uint64 // Cache misses (including expired)
    evictions  uint64 // LRU evictions
    fetches    uint64 // Successful metadata fetches
    fetchFails uint64 // Failed fetches
}
```

**Monitoring**: Access via `Server.metadataCache.GetMetrics()` for operational visibility.

### Security Assumptions

**Critical Assumptions** (operators must ensure these hold):

1. **DNS Trustworthiness**: The library relies on DNS resolution being trustworthy. In environments where DNS can be compromised by attackers, additional network-level protections are required.

2. **Network Boundary Enforcement**: The SSRF protection assumes that blocked IP ranges (10.x.x.x, etc.) are actually internal networks. If your infrastructure uses public IPs for internal services, you must implement additional firewall rules.

3. **Time Synchronization**: Cache TTL and token expiry depend on accurate system time. Ensure NTP or similar is configured.

4. **Rate Limit Tuning**: Default rate limits (10 requests/second per domain, burst 20) may need adjustment based on your deployment:
   - **Lower** for high-security environments
   - **Higher** for high-traffic deployments with many legitimate clients

5. **Feature Toggle**: URL-based client IDs are **disabled by default**. Enable only if you need this feature:
   ```go
   config.EnableClientIDMetadataDocuments = true
   ```

### Threat Model

**Threats Mitigated**:
- ✅ SSRF attacks against internal infrastructure (multi-layered protection)
- ✅ DNS rebinding attacks (connection-time validation)
- ✅ DoS via metadata fetch floods (rate limiting + singleflight)
- ✅ Cache poisoning (max-age capping, client_id validation)
- ✅ Memory exhaustion (size limits, cache eviction)
- ✅ Injection attacks (strict URL validation)
- ✅ Client impersonation (client_id matching requirement)

**Threats Requiring External Mitigations**:
- ⚠️ DNS compromise (requires DNS security measures)
- ⚠️ Public IPs for internal services (requires firewall rules)
- ⚠️ Time-based attacks (requires NTP configuration)

### Audit Logging

All security-relevant events are logged via the Auditor interface:

- `client_metadata_fetch_blocked` - SSRF protection triggered
- `client_metadata_fetched` - Successful metadata fetch
- `client_metadata_fetch_failed` - Fetch failure
- `client_metadata_cache_hit` - Cache hit
- `client_metadata_id_mismatch` - Client ID validation failure
- `client_metadata_rate_limited` - Rate limit exceeded

**Recommendation**: Monitor these events for security anomalies.

## OIDC Discovery Security

This section documents the security architecture for OIDC provider discovery, used by OIDC-based providers (Dex, Keycloak, Azure AD, etc.).

### Overview

The `providers/oidc` package implements secure OIDC discovery per RFC 8414 (OAuth Authorization Server Metadata) with additional security hardening beyond the standard.

**Security Principle**: OIDC discovery involves fetching configuration from external URLs, creating SSRF and DoS attack vectors that require careful mitigation.

### Issuer URL Validation

The issuer is operator configuration, not a URL a request or token selects, so
issuer validation checks syntax and relies on TLS and the issuer match for trust
rather than on network restrictions.

`ValidateIssuerURL` accepts an Issuer Identifier as defined by OpenID Connect
Core 1.0 section 1.2: an HTTPS URL with a host and optional port and path. It
refuses user information, query components and fragments, including empty `?`
and `#` delimiters. Private, loopback and link-local addresses are permitted.
It does not resolve DNS.

Trust in the configured issuer comes from:

- **TLS verification** against the system trust store or `dex.Config.RootCAs`.
- **Exact issuer match**: the discovery document's `issuer` must be identical
  to the configured issuer (OpenID Connect Discovery 1.0 section 4.3).

Endpoints selected by a request or token (JWKS URIs of trusted issuers, CIMD
client metadata, token endpoints from exchange requests) keep SSRF protection
through `ValidateExternalURL` and the SSRF-safe dialers.

**Implementation**: `providers/oidc/validation.go` - `ValidateIssuerURL()`

### HTTPS Enforcement

**Security Requirement**: All endpoints must use HTTPS to prevent credential interception.

**Validation Layers**:

1. **Issuer URL**: Validated before discovery request
2. **Discovery Document Endpoints**: Validated after parsing
   - `issuer`
   - `authorization_endpoint`
   - `token_endpoint`
   - `jwks_uri`
   - `userinfo_endpoint` (optional)
   - `revocation_endpoint` (optional)

**Implementation**: `providers/oidc/discovery.go` - `validateDocument()`

### DoS Protection (Multi-Layered)

#### Response Size Limit

```go
// Limit discovery document to 1MB (typically <10KB)
maxDiscoveryDocumentSize = 1024 * 1024 // 1MB
limitedBody := http.MaxBytesReader(nil, resp.Body, maxDiscoveryDocumentSize)
```

**Why This Matters**: Prevents memory exhaustion from malicious OIDC providers returning multi-GB responses.

#### HTTP Redirect Validation

```go
// Limit redirects and validate each redirect target
httpClient := &http.Client{
    CheckRedirect: func(req *http.Request, via []*http.Request) error {
        // Max 3 redirects
        if len(via) >= 3 {
            return fmt.Errorf("stopped after %d redirects", maxRedirects)
        }
        // SECURITY: Validate redirect target for SSRF protection
        if err := ValidateExternalURL(req.URL.String(), "redirect target"); err != nil {
            return fmt.Errorf("invalid redirect target: %w", err)
        }
        // SECURITY: Resolve the target host and refuse an internal address
        return refuseInternalRedirectTarget(req)
    },
}
```

**Prevents**:
- Redirect loops (DoS)
- SSRF via redirect to a private IP literal, or to a host name that resolves to an internal address (the same address rule as the guarded transport)
- Redirect chain length attacks

The issuer itself is operator configuration and may be private, so the default discovery client keeps the standard dialer: a private or loopback issuer and a proxy that allows by domain name keep working. The redirect check runs when the redirect is followed, not at connect time. Discovery sends no credentials.

#### Connection Timeout

```go
// 10-second timeout prevents hanging connections
httpClient := &http.Client{Timeout: 10 * time.Second}
```

#### Discovery Document Cache

```go
// Cache with 1-hour TTL (configurable)
// Reduces load on OIDC provider and attack surface
cacheTTL := 1 * time.Hour
```

**Security Benefits**:
- Reduces repeated requests to potentially malicious URLs
- Limits attack window for cache poisoning
- Performance improvement as side benefit

**Implementation**: `providers/oidc/discovery.go` - `DiscoveryClient`

### Input Validation

#### Connector ID Validation

For Dex-specific `connector_id` parameter:

```go
// Pre-compiled regex for performance
var connectorIDRegex = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

func ValidateConnectorID(connectorID string) error {
    // Character whitelist (prevents injection)
    if !connectorIDRegex.MatchString(connectorID) {
        return fmt.Errorf("invalid characters")
    }

    // Length limit (prevents DoS)
    if len(connectorID) > 64 {
        return fmt.Errorf("exceeds maximum length")
    }
}
```

**Implementation**: `providers/oidc/validation.go` - `ValidateConnectorID()`

#### Scopes and Groups Validation

```go
// Prevent DoS via excessive or oversized values
func ValidateScopes(scopes []string) error {
    // Max 50 scopes, 256 chars each
    validateStringSlice(scopes, "scopes", 50, 256)
}

// ValidateGroups validates and truncates groups.
// Truncates to maxGroups instead of rejecting; returns a defensive copy.
// Individual group names exceeding DefaultMaxGroupNameLength are rejected.
func ValidateGroups(groups []string, maxGroups int) ([]string, bool, error) {
    // If maxGroups <= 0, uses DefaultMaxGroups (600)
    // Validates all name lengths (rejects oversized names)
    // Truncates to maxGroups if exceeded, returns truncated=true
    // Always returns a defensive copy
}
```

**Implementation**: `providers/oidc/validation.go`

The Dex provider uses `ValidateGroups` in `ValidateToken` to truncate groups
instead of rejecting the entire authentication. The limit is configurable
via `dex.Config.MaxGroups` (default: 500).

### Known Limitations

#### DNS Rebinding Attacks

**Attack Scenario**:
1. Attacker controls DNS for `evil.example.com`
2. Initial DNS lookup returns public IP (passes validation)
3. OAuth server validates URL and proceeds
4. Attacker changes DNS to resolve to private IP (e.g., `10.0.0.1`)
5. HTTP client connects to private IP

**Risk Level**: LOW for most deployments

**Why This is Difficult to Prevent**:
- Application-layer cannot control when OS performs DNS resolution
- DNS can change between validation and connection
- Custom DNS resolver adds significant complexity
- Time-To-Live (TTL) caching at OS level outside application control

**Mitigations Available**:

1. **Network-Level Controls** (Recommended):
   - Egress firewall rules blocking private IP ranges
   - DNS security extensions (DNSSEC)
   - Internal DNS servers with split-horizon
   - Network segmentation

2. **Operational Controls**:
   - Allowlist known OIDC provider domains
   - Monitor DNS resolution patterns
   - Alert on connections to private IPs from OAuth process
   - Use managed OIDC providers (Google, Azure AD, Okta)

3. **Application-Level** (Partial):
   - Connection timeout limits exposure window
   - Redirect validation checks each hop
   - Cache reduces repeated lookups

**Risk Assessment**:
- **High-Security Environments**: Require network-level egress filtering
- **Standard Deployments**: Existing SSRF protections + managed providers sufficient
- **Development**: Accept risk (local testing with Dex on localhost)

**Implementation Status**: Documented limitation, network-level mitigation recommended

**References**:
- [DNS Rebinding Attacks](https://en.wikipedia.org/wiki/DNS_rebinding)
- [OWASP: Server-Side Request Forgery](https://owasp.org/www-community/attacks/Server_Side_Request_Forgery)

### Threat Model

**Threats Mitigated**:
- ✅ SSRF against internal infrastructure (IP blocking)
- ✅ SSRF via HTTP redirects (redirect validation)
- ✅ Memory exhaustion (response size limit)
- ✅ Slowloris/hanging connections (timeout)
- ✅ Credential interception (HTTPS enforcement)
- ✅ Injection attacks (input validation)
- ✅ DoS via repeated requests (caching)

**Threats Requiring External Mitigations**:
- ⚠️ DNS rebinding (requires network-level egress filtering)
- ⚠️ Compromised OIDC providers (use trusted providers)
- ⚠️ DNS cache poisoning (DNSSEC recommended)

### Security Testing

The OIDC discovery implementation includes comprehensive security tests:

```bash
# Run OIDC security tests
go test ./providers/oidc/... -v

# Tests include:
# - SSRF protection (private IPs, loopback, link-local)
# - HTTPS enforcement
# - Input validation
# - Cache behavior
# - Error handling
```

**Test Coverage**: 95.1% including all security-critical paths

## Token Security

### Token Generation

All tokens use cryptographically secure random generation:

```go
func generateRandomToken() string {
    b := make([]byte, 32) // 256 bits
    rand.Read(b)          // crypto/rand
    return base64.RawURLEncoding.EncodeToString(b)
}
```

**Properties**:
- 256-bit entropy (43 characters base64url)
- Cryptographically unpredictable
- No structured format (prevents token scanning)

### Token Types

| Token Type | Lifetime | Rotation | Validation |
|------------|----------|----------|------------|
| Authorization Code | 10 min | N/A (one-time use) | Atomic reuse detection |
| Access Token | 1 hour | No | Provider validation |
| Refresh Token | 7 days | Optional | Family-based reuse detection |

### Refresh Token Rotation (OAuth 2.1)

**Purpose**: Detect and mitigate refresh token theft

**Implementation**: Token families with generation tracking

```go
type RefreshTokenFamily struct {
    FamilyID    string // Identifies token lineage
    Generation  int    // Increments on each rotation
    Revoked     bool   // Marks compromised families
}
```

**Detection Logic**:
1. Client attempts to use old refresh token
2. Server detects generation mismatch or revoked family
3. All tokens in family immediately revoked
4. Security audit event logged

**Implementation**: `storage/memory/memory.go` - Refresh token family tracking

### Access Token Format Modes

The library issues access tokens in one of two formats. The choice is a server-level operator decision and is documented here so the trade-off is visible to anyone making it.

#### Why opaque was the v1 default

The original v1 design (commit `08fe123`, Nov 2025) was deliberate, not accidental:

1. **Topology**. The library was conceived as an OAuth 2.1 *Resource Server* sitting in front of Google as the *Authorization Server* (`doc.go:1-10`). Google itself issues opaque access tokens; only `id_token`s are JWTs. Mirroring the upstream IdP's token shape gave a clean delegation model where every request becomes `TokenStore.Get(opaque) → provider.ValidateToken(...) → /userinfo`.
2. **Encryption at rest**. `Config.EncryptionKey` enables AES-256-GCM encryption of the upstream provider's tokens (`id_token`, `access_token`, `refresh_token`, userinfo) inside `TokenStore`. The bearer the client holds is just a *database key* — the actual sensitive material never leaves the server. JWTs break this model because the bearer **is** the data.
3. **Provider heterogeneity**. GitHub OAuth Apps don't issue JWTs at all. Keeping issuance always-opaque kept the `provider.ValidateToken(...)` seam single-shaped. Issuing JWTs from a GitHub-backed session would have introduced a two-validation-path leakage.
4. **Revocation**. Opaque tokens revoke by row deletion. JWTs need a stateful denylist plus TTL bookkeeping.

#### What changed

The new deployment topology adds an MCP-aware proxy (e.g. `agentgateway`) in front of an MCP gateway (`muster`). Such proxies are themselves resource-server-shaped components and benefit from local bearer validation against a JWKS — no in-cluster HTTP round-trip per request. PR #266 (`AcceptForwardedIDToken`, Apr 2026) was the first crack in the all-opaque design; it added **inbound** JWT validation against `TrustedAudiences` via JWKS. JWT issuance mode extends the same direction: outbound, with the library signing access tokens itself and publishing the JWKS.

#### Trade-off table

| Property | Opaque mode | JWT mode |
|---|---|---|
| Bearer the client holds | server-side database key | self-describing signed payload |
| Sensitive upstream tokens at rest | encrypted via `Config.EncryptionKey` | unchanged for refresh tokens; access-token claims live in the bearer (not at rest) |
| Validation by downstream | `TokenStore.Get` + upstream `/userinfo` | local signature verification against published JWKS |
| Revocation | row deletion | `jti` denylist + TTL (+ family revocation) |
| Works with GitHub upstream | yes | yes — library's own signing key, not the upstream's |
| Token lifetime guidance | longer acceptable (revocable) | shorter recommended (5–15 min) — compensating control for stateless revocation |

The trade-off is explicit and operator-chosen. JWT mode is appropriate when the deployment has an MCP-aware proxy that benefits from local validation. Opaque mode remains appropriate otherwise. Default stays opaque so existing deployments are unaffected.

#### Configuration

```go
&server.Config{
    AccessTokenFormat:           server.AccessTokenFormatJWT,
    AccessTokenSigningKey:       privateKey, // *rsa.PrivateKey or *ecdsa.PrivateKey (P-256/P-384)
    AccessTokenSigningKeyID:     "kid-2026-Q1",
    AccessTokenSigningAlgorithm: server.SigningAlgorithmRS256, // or RS384, RS512, ES256, ES384
    AccessTokenTTL:              900, // 15 min recommended in JWT mode
}
```

`Config.Validate()` rejects `none`, HMAC variants, missing fields, and key/alg-family mismatches at startup.

#### JWT issuance flow

```
[client] /oauth/token (auth_code grant)
   │
   ▼
[server] ExchangeAuthorizationCode
   │
   ├── load UserInfo (TokenStore.GetUserInfo)
   ├── build AccessTokenClaims{sub, client_id, aud, scope, email, groups, family_id}
   ├── jwtIssuer.Issue → at+jwt with kid header, signed by AccessTokenSigningKey
   └── refresh_token = generateRandomToken() (still opaque)
```

#### JWT validation flow

```
[bearer] →  ValidateToken
   │
   ├── if iss == Config.Issuer  → self-issued JWT branch
   │     ├── signature verify (alg+kid pinned)
   │     ├── typ == "at+jwt"
   │     ├── exp within ClockSkewGracePeriod
   │     ├── aud == ResourceIdentifier OR in TrustedAudiences (RFC 8707)
   │     ├── jti not in RevokedTokenStore (RFC 7009)
   │     └── family_id, when present, references non-revoked family
   │
   ├── elif iss != Config.Issuer AND aud matches TrustedAudiences  → forwarded ID token branch (existing)
   │
   └── else  → opaque TokenStore + upstream userinfo (existing)
```

#### Threat model

| Threat | Mitigation in this design | Implementing function |
|---|---|---|
| `alg: none` | Rejected at config validation; explicit keyfunc in `jwt.Parse` enforces configured alg | `Config.Validate`, `parseAndVerifyJWTSignature` |
| HS256-with-public-key alg confusion | HMAC variants rejected at startup; key/alg type validated together | `validateSigningKeyMatchesAlgorithm` |
| `kid` injection | Closed set of one key controlled by the server; unknown kid rejected | `parseAndVerifyJWTSignature` |
| Token substitution across resource servers | RFC 8707 audience binding; same matching as opaque branch | `checkJWTAudience` |
| Replay after revocation | jti denylist consulted on every validation; entries auto-expire at exp | `checkJWTRevocation`, `RevokedTokenStore` |
| `typ` confusion with id_token | `typ: "at+jwt"` set on issuance, verified on validation per RFC 9068 §2.1 | `jwtIssuer.Issue`, `checkJWTHeaderAndIssuer` |
| Token logging | Never log full JWTs; log `helpers.HashForLogging(token)` as `token_hash`, never token characters | All log statements in `flows_jwt.go` |
| JWKS exposed when not used | 404 in opaque mode; `jwks_uri` omitted from discovery | `ServeJWKS`, `addOptionalMetadata` |
| Timing attacks on signature comparison | Use library parser (`github.com/go-jose/go-jose/v4`); no bespoke crypto | (delegated) |
| In-flight tokens after refresh-family revocation | `family_id` claim; family revocation invalidates all in-flight access tokens in the family | `checkJWTFamily`, `RefreshTokenFamilyByIDStore` |

#### Key management

- **Storage.** Load from a mounted Kubernetes Secret, an HSM, or a cloud KMS. The library accepts any `crypto.Signer`. Never check the key into source.
- **Rotation.** Manual: change `AccessTokenSigningKeyID` and `AccessTokenSigningKey` together, then restart. The JWKS endpoint serves the new public key on Cache-Control: 3600s, so resource servers refresh within an hour. To shorten the window, rotate during a low-traffic period and verify the JWKS endpoint shows the new kid before generating new tokens.
- **In-flight tokens during rotation.** Tokens signed by the old key continue to validate until they expire — there is no second key in the JWKS during the cutover. If you need overlap, run two server instances temporarily with their own kid each, behind a load balancer that hashes on bearer (not viable for general traffic), or accept the brief mass-reauth and keep TTLs short (5–15 min).
- **Compromised key.** Issue an emergency new key + kid, restart, and revoke any high-risk in-flight tokens via `/oauth/revoke`. The denylist holds entries until each token's natural exp; with short TTLs the recovery window is bounded.

#### Migration story

Validation already accepts both formats. To switch from opaque to JWT:
1. Set `AccessTokenFormat = AccessTokenFormatJWT` and the signing fields, restart.
2. New sessions get JWT bearers; existing opaque bearers continue to validate until they expire or their refresh token rotates (the rotation issues a new JWT).
3. No coordinated cutover needed across MCP server instances.

To switch back, unset `AccessTokenFormat` (or set to opaque). New sessions get opaque bearers; existing JWT bearers continue to validate until expiry.

### Resource Parameter Security (RFC 8707)

**Purpose**: Bind access tokens to specific resource servers to prevent token misuse across different services.

**Threat Model**: Without resource binding, a token issued for one service (e.g., `files.example.com`) could be misused to access a different service (e.g., `admin.example.com`), enabling lateral movement in case of token compromise.

**Configuration**:
```go
&server.Config{
    // Set the resource identifier for this server (RFC 8707)
    // Tokens will be bound to this resource server
    ResourceIdentifier: "https://files.example.com",
}
```

**Security Benefits**:
1. **Scope Limitation**: Tokens can only be used with the intended resource server
2. **Lateral Movement Prevention**: Compromised token for one service cannot access others
3. **Zero-Trust Architecture**: Enforces principle of least privilege at token level
4. **Compliance**: Supports multi-tenant and high-security environments

**How It Works**:
1. Client includes `resource` parameter in authorization request
2. OAuth server refuses a `resource` it does not serve (`ResourceIdentifier`, or a `ResourceMetadataByPath` identifier) with `invalid_target`, at the authorization and token endpoints
3. OAuth server binds the resource to the resulting access token
4. During token validation, server checks token's `aud` (audience) claim matches request
5. Mismatched resource results in 401 Unauthorized

**Validation Flow**:
```
Client → Authorization with resource=https://files.example.com
Server → Issues token with aud=https://files.example.com
Client → Presents token to https://files.example.com ✅ ALLOWED
Client → Presents same token to https://admin.example.com ❌ REJECTED (401)
```

**Implementation**: `server/validation.go` - Token audience validation

**Best Practices**:
- Use specific, well-defined resource URIs
- List every resource this server issues tokens for in `ResourceIdentifier` or `ResourceMetadataByPath`
- Monitor for tokens used against wrong resources (possible attack indicator)
- Consider requiring resource parameter for multi-service deployments

### Token Audience Validation

**Purpose**: Ensure tokens are only accepted by the intended resource server.

**OAuth 2.0 Claims**:
- `iss` (issuer): Who issued the token (the authorization server)
- `aud` (audience): Who the token is intended for (the resource server)
- `sub` (subject): Who the token represents (the user)

**Validation Logic**:
```go
// Pseudocode
func validateToken(token, expectedResource string) error {
    claims := parseToken(token)

    // Check issuer matches our server
    if claims.Issuer != config.Issuer {
        return ErrInvalidIssuer
    }

    // Check audience matches configured resource identifier
    if config.ResourceIdentifier != "" && claims.Audience != config.ResourceIdentifier {
        return ErrInvalidAudience
    }

    // Check expiration
    if claims.ExpiresAt < now() {
        return ErrTokenExpired
    }

    return nil
}
```

**Security Properties**:
- Prevents token replay across different resource servers
- Mitigates impact of token compromise
- Required for multi-tenant OAuth deployments
- Complements scope-based access control

**Audit Events**:
- `token_audience_mismatch`: Token used for wrong resource
- `token_validation_failed`: General validation failure
- `invalid_issuer`: Token from unknown issuer

## DPoP Sender-Constraint (RFC 9449)

DPoP binds access tokens to the client's private key. The implementation enforces two independent properties:

**1. Key binding at `ValidateToken`** — when a token's `cnf.jkt` claim (or `storage.TokenMetadata.JKT` for opaque tokens) is non-empty, the token must be presented as `Authorization: DPoP <token>`, not `Authorization: Bearer`. A bound token presented as Bearer is rejected with `401 invalid_token`. This closes the sender-constraint bypass where a stolen JWT could be replayed as a plain Bearer token.

**2. Proof key matching at `ValidateToken`** — after `DPoPMiddleware` validates the proof and stores the proof JKT in the request context, `ValidateToken` compares it against the token's bound JKT. A mismatch (attacker uses their own key to produce a valid proof for a stolen token) is rejected with `401 invalid_token`. This closes the key-substitution attack that the `ath` claim alone does not prevent.

**Middleware pipeline:**

```
DPoPMiddleware → ValidateToken → handler
```

`DPoPMiddleware` normalises `Authorization: DPoP <token>` to `Authorization: Bearer <token>` after proof validation, and stores the proof JKT in the request context. `ValidateToken` reads it. Reversing the order breaks sender-constraint.

**Multi-pod replay protection** — use `server.WithDPoPReplayCache(sharedStore)` to back the replay cache with the distributed store (e.g., Valkey). Without a shared cache each pod maintains an independent JTI set, so a proof replayed to a different pod succeeds. See [DPoP guide](./docs/dpop.md).

## Attack Mitigation

### Authorization Code Interception

**Attack**: Attacker intercepts authorization code in redirect

**Mitigations**:
1. PKCE (Layer 1): Code useless without original verifier
2. PKCE (Layer 2): Provider binding prevents injection
3. Provider state: binds the provider callback to the flow this server started
4. One-time use: Code immediately invalidated
5. Short lifetime: 10-minute window

### Authorization Code Injection

**Attack**: Attacker injects stolen code into victim's session

**Mitigations**:
1. Provider state: server-generated, single-use, looked up on the provider callback
2. PKCE on provider leg (OAuth 2.1 enhancement)
3. Client secret authentication
4. One-time use enforcement
5. Atomic reuse detection

**Why provider-leg PKCE matters**:
- Cryptographically binds authorization to token exchange
- Prevents injection even if state is compromised
- OAuth 2.1 best practice for ALL client types

### Cross-Site Request Forgery (CSRF)

**Attack**: Malicious site initiates OAuth flow for victim

**Mitigations**:
1. PKCE, enforced on every authorization request (RFC 9700 §2.1)
2. Client state, optional and checked by the client; provider state, server-generated and checked by this server
3. Constant-time comparison (timing attack protection)
4. One-time use (prevents replay)

**Implementation**: `server/validation.go` - State validation

### Token Theft

**Attack**: Stolen refresh token used by attacker

**Mitigations**:
1. Refresh token rotation (optional but recommended)
2. Token family tracking with reuse detection
3. Automatic revocation on reuse detection
4. Audit logging of suspicious activity

**Implementation**: `server/flows.go` - `RefreshAccessToken()`

### Timing Attacks

**Target**: Client secret validation, state comparison

**Mitigations**:
1. Bcrypt for password hashing (built-in constant-time)
2. `subtle.ConstantTimeCompare` for state validation
3. Dummy operations for non-existent entities
4. Consistent error messages

**Example**:
```go
// Always perform bcrypt comparison, even for non-existent clients
dummyHash := "$2a$10$N9qo8uLOickgx2ZMRZoMyeI..."
hashToCompare := dummyHash
if clientExists {
    hashToCompare = client.ClientSecretHash
}
bcrypt.CompareHashAndPassword([]byte(hashToCompare), []byte(secret))
```

### Open Redirect

**Attack**: Malicious redirect_uri to phish authorization codes

**Mitigations**:
1. Redirect URI pre-registration (required)
2. Exact match validation (no wildcards)
3. Fragment validation (fragments rejected)
4. HTTPS enforcement for production
5. Custom scheme validation (mobile apps)

**Implementation**: `server/validation.go` - `validateRedirectURISecurityEnhanced()`

### Man-in-the-Middle (MITM)

**Attack**: Interception of OAuth traffic

**Mitigations**:
1. HTTPS mandatory for production
2. Redirect URI HTTPS validation
3. HTTP allowed only for localhost development
4. Provider communication always over HTTPS

**Implementation**: `server/validation.go` - `validateHTTPSEnforcement()`

### WWW-Authenticate Information Disclosure

**Attack**: Attacker triggers 401 responses to enumerate available scopes and discovery endpoints

**Risk Level**: LOW (acceptable trade-off for better client experience)

**What is Exposed**:
- Protected Resource Metadata URL (`.well-known/oauth-protected-resource`)
- Configured scopes in `DefaultChallengeScopes`
- Endpoint-specific scope requirements
- Error codes and descriptions

**Mitigations**:
1. **Use General Scopes**: Configure broad scopes like `"mcp:access"` rather than `"internal:admin:database:write"`
2. **Rate Limiting**: Prevents enumeration floods
3. **Audit Logging**: Monitor unusual 401 response patterns
4. **Scope Design**: Don't encode sensitive information in scope names

**Why This is Acceptable**:
- OAuth 2.0/MCP 2025-11-25 specifications require this for client discovery
- Information disclosed is minimal and intentionally public
- Benefits of automatic client configuration outweigh minor information disclosure
- Similar to exposing `.well-known` metadata endpoints (required by OAuth)

**Example Attack Scenario**:
```bash
# Attacker enumerates endpoints
for path in /api/admin /api/files /api/users; do
    curl -i https://target.com$path 2>&1 | grep "WWW-Authenticate"
done

# Result: Discovers available scopes
# WWW-Authenticate: Bearer scope="admin:access"
# WWW-Authenticate: Bearer scope="files:read files:write"
# WWW-Authenticate: Bearer scope="users:read"
```

**Defense-in-Depth**:
- Rate limiting prevents rapid enumeration
- Audit logging detects reconnaissance patterns
- Scopes themselves don't grant access (proper authorization still required)
- Use coarse-grained scopes when possible

**Configuration**:
```go
// Secure scope configuration
&server.Config{
    // Good: General, non-descriptive scopes
    DefaultChallengeScopes: []string{"mcp:access"},

    // Avoid: Overly specific scopes that reveal internal structure
    // DefaultChallengeScopes: []string{"internal:admin:database:users:write"},
}
```

## Security Checklist

### Production Deployment

- [ ] Enable HTTPS for OAuth server (`Issuer` must be `https://`)
- [ ] Validate all redirect URIs use HTTPS (except localhost)
- [ ] Configure `InitialAccessToken` for dynamic client registration
- [ ] Enable audit logging (`Auditor` interface)
- [ ] Set up security monitoring for suspicious events
- [ ] Rotate client secrets periodically
- [ ] Configure rate limiting via `WithRateLimiter` and `WithUserRateLimiter` options
- [ ] Set appropriate token lifetimes (shorter = more secure)
- [ ] Enable refresh token rotation (`AllowRefreshTokenRotation=true`)
- [ ] Review and test revoked token cleanup
- [ ] Enforce PKCE (`RequirePKCE=true`, default)
- [ ] Disable plain PKCE (`AllowPKCEPlain=false`, default)

### Provider Configuration (Google Example)

```go
provider, err := google.NewProvider(&google.Config{
    ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
    ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"), // From secure storage
    RedirectURL:  "https://your-server.com/oauth/callback", // HTTPS!
    Scopes:       []string{"openid", "email", "profile"},
})
```

**Security Notes**:
- Store secrets in environment variables or secret management system
- Never commit secrets to version control
- Use HTTPS redirect URLs in production
- Minimal scopes (principle of least privilege)
- PKCE automatically enabled on provider leg (OAuth 2.1)

### Monitoring and Auditing

Enable audit logging for security events:

```go
auditor := security.NewAuditor(logger, true)

server, err := oauth.NewServer(provider, store, store, store, &oauth.ServerConfig{
    // ... other config
}, logger)

server.Auditor = auditor
```

**Critical Events to Monitor**:
- `auth_failure`: Failed authentication attempts
- `authorization_code_reuse`: Potential attack detected
- `token_reuse_detected`: Refresh token theft detected
- `rate_limit_exceeded`: Potential abuse
- `invalid_pkce`: PKCE validation failures
- `provider_state_mismatch`: Callback injection attempt

### Testing Security

```bash
# Run security-focused tests
go test ./security/... -v

# Run PKCE tests
go test ./server/... -run PKCE -v

# Run timing attack resistance tests
go test ./storage/memory/... -run TimingAttack -v

# Full test suite with coverage
go test ./... -cover
```

## References

### OAuth and MCP Standards

- [MCP Specification 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
- [OAuth 2.1 Draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-10)
- [RFC 6749: OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)
- [RFC 6750: Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)
- [RFC 7636: PKCE](https://datatracker.ietf.org/doc/html/rfc7636)
- [RFC 8414: OAuth Authorization Server Metadata](https://datatracker.ietf.org/doc/html/rfc8414)
- [RFC 8707: Resource Indicators for OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc8707)
- [RFC 9728: OAuth 2.0 Protected Resource Metadata](https://datatracker.ietf.org/doc/html/rfc9728)

### Security Resources

- [OAuth 2.0 Security Best Current Practice](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics)
- [OAuth 2.0 Threat Model (RFC 6819)](https://datatracker.ietf.org/doc/html/rfc6819)

### Library Documentation

- [Security Guide](./docs/security.md) - Practical security configuration
- [Getting Started](./docs/getting-started.md) - Setup guide
- [Configuration Guide](./docs/configuration.md) - All configuration options
- [Discovery Mechanisms](./docs/discovery.md) - OAuth discovery
- [MCP 2025-11-25 Guide](./docs/mcp-2025-11-25.md) - MCP specification features

## Contributing

When adding new security features:

1. Document the threat model
2. Explain the mitigation strategy
3. Add comprehensive tests (including attack scenarios)
4. Update this document
5. Update SECURITY.md with any disclosure information
6. Add CHANGELOG entry with security impact

---

**Security Disclosure**: For security vulnerabilities, please see SECURITY.md for responsible disclosure procedures.
