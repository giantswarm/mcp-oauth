# OAuth Discovery Mechanisms

`Server.ValidateToken` and `handler.UserInfoFromContext` expose `ClientID` from
the issued token's stored client binding or validated access-token `client_id`.
Forwarded OIDC ID tokens use the signed `azp`, or their sole audience when `azp`
is absent. Ambiguous client identity remains empty. Applications requiring
client-bound task access must refuse an empty value rather than infer it from
email, request arguments or transport session identifiers.

This document explains how OAuth discovery works in the `mcp-oauth` library, covering all standardized discovery mechanisms defined by OAuth 2.0, RFC 8414, RFC 9728, and MCP 2025-11-25.

## Contents

1. [Overview](#overview)
2. [Protected Resource Metadata (RFC 9728)](#protected-resource-metadata-rfc-9728)
3. [Authorization Server Metadata (RFC 8414)](#authorization-server-metadata-rfc-8414)
4. [WWW-Authenticate Discovery (RFC 6750)](#www-authenticate-discovery-rfc-6750)
5. [Client ID Metadata Documents](#client-id-metadata-documents)
6. [Discovery Flow Examples](#discovery-flow-examples)
7. [Best Practices](#best-practices)

## Overview

Discovery mechanisms allow OAuth clients to automatically find and configure themselves without hardcoded URLs or manual configuration. This is especially important for:

- **MCP Clients**: Automatically discover authorization requirements
- **Multi-Resource Systems**: Clients discover different authorization servers for different resources
- **Dynamic Environments**: Clients adapt to changing server configurations
- **Standardized Integration**: Reduces manual configuration and errors

### Supported Discovery Mechanisms

| Mechanism | Standard | Purpose | Endpoint |
|-----------|----------|---------|----------|
| Protected Resource Metadata | RFC 9728 | Discover authorization server for a resource | `/.well-known/oauth-protected-resource` |
| Authorization Server Metadata | RFC 8414 | Discover OAuth endpoints and capabilities | `/.well-known/oauth-authorization-server` |
| WWW-Authenticate Header | RFC 6750 | On-demand discovery via 401 responses | N/A (HTTP header) |
| Client ID Metadata | MCP 2025-11-25 | Verify client configurations | Client-provided HTTPS URL |

## Protected Resource Metadata (RFC 9728)

### Purpose

Helps clients discover which authorization server protects a resource and what scopes are supported.

### Endpoint

**Standard Path**: `/.well-known/oauth-protected-resource`

For a configured resource at `/mcp`, challenges advertise
`/.well-known/oauth-protected-resource/mcp`. A resource at `/tenant/mcp` uses
`/.well-known/oauth-protected-resource/tenant/mcp`. The returned metadata names
the configured resource identifier. Root and existing route aliases remain
available. A request without credentials receives a Bearer challenge without
an OAuth error code; a rejected credential receives `invalid_token`.

`ValidateToken` also adds the resource-specific Bearer challenge when a protected
handler returns 401 without one, as RFC 9110 requires of every 401. It preserves
the handler's response body, media type and existing challenge. The request
carried a validated access token, so the challenge names `invalid_token`
(RFC 6750 Section 3): the client may get a new access token and retry.

A 401 from a protected handler therefore declines the inbound access token.
When a downstream API rejects a credential the client cannot replace with a new
access token, such as a missing third-party authorization, answer 403 or 502
instead. Downstream APIs should use credentials issued for their own audiences:
the MCP authorization specification forbids passing the inbound access token
through.

### Configuration

The library automatically exposes this endpoint when you register routes:

```go
import (
    oauth "github.com/giantswarm/mcp-oauth"
    "github.com/giantswarm/mcp-oauth/handler"
)

func main() {
    h := handler.New(server, nil)
    mux := http.NewServeMux()

    // Register Protected Resource Metadata endpoint
    h.RegisterProtectedResourceMetadataRoutes(mux, "/mcp")

    http.ListenAndServe(":8080", mux)
}
```

### Response Format

```json
{
  "resource": "https://mcp.example.com",
  "authorization_servers": [
    "https://auth.example.com"
  ],
  "scopes_supported": [
    "mcp:access",
    "files:read",
    "files:write",
    "user:profile"
  ],
  "bearer_methods_supported": [
    "header"
  ]
}
```

### Fields Explained

- **`resource`**: The protected resource server identifier (usually the server's base URL)
- **`authorization_servers`**: Array of authorization server URLs that can issue tokens for this resource
- **`scopes_supported`**: List of all OAuth scopes this resource understands
- **`bearer_methods_supported`**: How bearer tokens should be sent (typically `["header"]`)

### Sub-Path Metadata Discovery (MCP 2025-11-25)

Different protected resources on the same domain can advertise different authorization requirements. This is useful when different API endpoints require different scopes.

#### Configuration

```go
import (
    oauth "github.com/giantswarm/mcp-oauth"
    "github.com/giantswarm/mcp-oauth/handler"
    "github.com/giantswarm/mcp-oauth/server"
)

func main() {
    config := &server.Config{
        Issuer:          "https://auth.example.com",
        SupportedScopes: []string{"default:scope"},  // Server-wide default

        // Per-path metadata configuration
        ResourceMetadataByPath: map[string]server.ProtectedResourceConfig{
            "/mcp/files": {
                ScopesSupported: []string{"files:read", "files:write"},
            },
            "/mcp/admin": {
                ScopesSupported:      []string{"admin:access"},
                AuthorizationServers: []string{"https://admin-auth.example.com"},
            },
        },
    }

    h := handler.New(server, nil)
    mux := http.NewServeMux()

    // Automatically registers:
    // - /.well-known/oauth-protected-resource (default)
    // - /.well-known/oauth-protected-resource/mcp/files
    // - /.well-known/oauth-protected-resource/mcp/admin
    h.RegisterProtectedResourceMetadataRoutes(mux, "")
}
```

#### ProtectedResourceConfig Fields

| Field | Description |
|-------|-------------|
| `ScopesSupported` | Scopes required for this path (falls back to server default if empty) |
| `AuthorizationServers` | Authorization server URLs (falls back to Issuer if empty) |
| `BearerMethodsSupported` | Bearer token methods: `header`, `body`, `query` (default: `["header"]`) |
| `ResourceIdentifier` | Resource identifier for RFC 8707 audience binding |

#### Path Matching

The library uses longest-prefix matching to find the most specific configuration:

- Request to `/.well-known/oauth-protected-resource/mcp/files/admin/users`
- Configured paths: `/mcp`, `/mcp/files`, `/mcp/files/admin`
- Matched: `/mcp/files/admin` (longest match)

#### Example Response for Sub-Path

Request to `/.well-known/oauth-protected-resource/mcp/files`:

```json
{
  "resource": "https://auth.example.com/mcp/files",
  "authorization_servers": [
    "https://auth.example.com"
  ],
  "scopes_supported": [
    "files:read",
    "files:write"
  ],
  "bearer_methods_supported": [
    "header"
  ]
}
```

### Client Usage

```bash
# 1. Client wants to access https://mcp.example.com/api/files
# 2. Client fetches Protected Resource Metadata
curl https://mcp.example.com/.well-known/oauth-protected-resource

# 3. Response tells client the authorization server
{
  "authorization_servers": ["https://auth.example.com"],
  "scopes_supported": ["files:read", "files:write"]
}

# 4. Client proceeds to authorization server metadata
curl https://auth.example.com/.well-known/oauth-authorization-server

# 5. Client starts OAuth flow using discovered endpoints
```

## Authorization Server Metadata (RFC 8414)

### Purpose

Describes the authorization server's capabilities, endpoints, and supported features.

This server is an OAuth authorization server, not an OpenID Provider. It issues
access tokens of its own; any upstream ID token returned in a token response
is issued by the upstream provider and does not make this server an OpenID
Provider. `OmitIDTokenInTokenResponse` controls that upstream token's inclusion.
`/.well-known/openid-configuration` remains an alias of the RFC 8414 document
for discovery compatibility. It advertises no ID-token signing algorithms,
subject types or OpenID claims. In JWT access-token mode, `jwks_uri` and
`access_token_signing_alg_values_supported` describe access-token verification.
`jwks_uri` is the standard key discovery field from RFC 8414 and RFC 9068.
`access_token_signing_alg_values_supported` is an implementation extension,
not an IANA-registered authorization-server metadata parameter. It reports
the configured signing algorithm; consumers must still enforce their own
algorithm policy when verifying JWTs.

### Endpoint

**Standard Path**: `/.well-known/oauth-authorization-server`

### Response Format

```json
{
  "issuer": "https://auth.example.com",
  "authorization_endpoint": "https://auth.example.com/oauth/authorize",
  "token_endpoint": "https://auth.example.com/oauth/token",
  "registration_endpoint": "https://auth.example.com/oauth/register",
  "response_types_supported": [
    "code"
  ],
  "grant_types_supported": [
    "authorization_code",
    "refresh_token"
  ],
  "code_challenge_methods_supported": [
    "S256"
  ],
  "token_endpoint_auth_methods_supported": [
    "client_secret_basic",
    "client_secret_post",
    "none"
  ],
  "scopes_supported": [
    "openid",
    "profile",
    "email"
  ],
  "authorization_response_iss_parameter_supported": true
}
```

Note: `revocation_endpoint`, `introspection_endpoint`, and `userinfo_endpoint` are only included when explicitly enabled via `EnableRevocationEndpoint`, `EnableIntrospectionEndpoint`, and `EnableUserInfoEndpoint` configuration options.

`jwks_uri` and `access_token_signing_alg_values_supported` appear only when `AccessTokenFormat` is `AccessTokenFormatJWT`. In opaque mode they are absent — the JWKS endpoint exists but returns 404, and advertising it would point clients at an endpoint with no keys.

Responses set `Cache-Control: public, max-age=<seconds>` (RFC 8414 §3) using `Config.DiscoveryCacheMaxAge` (default `1h`).

### JWKS Endpoint (RFC 7517)

**Path**: `/.well-known/jwks.json`

**Behavior**:
- **JWT mode**: Returns the JSON Web Key Set containing the public half of `Config.AccessTokenSigningKey`, with `kid`, `alg`, `use="sig"`, and the key material. Cache-Control: `public, max-age=3600`. Content-Type: `application/jwk-set+json`.
- **Opaque mode**: Returns 404. Resource servers do not need to verify locally; validation is delegated to the issuing OAuth server via `/oauth/introspect`.

**Example response (JWT mode, RSA)**:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "alg": "RS256",
      "kid": "kid-2026-Q2",
      "n": "0vx7agoebGcQSuuPiLJXZpt...",
      "e": "AQAB"
    }
  ]
}
```

**Example response (JWT mode, ECDSA P-256)**:

```json
{
  "keys": [
    {
      "kty": "EC",
      "use": "sig",
      "alg": "ES256",
      "kid": "kid-ec-1",
      "crv": "P-256",
      "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
      "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
    }
  ]
}
```

The set contains exactly one key; rotation is operator-driven (change `AccessTokenSigningKeyID` and `AccessTokenSigningKey` together, restart). Resource servers caching the JWKS for the advertised hour will refresh within an hour of the change.

### Key Fields

- **`issuer`**: Canonical authorization server identifier
- **`authorization_endpoint`**: Where clients start OAuth flow
- **`token_endpoint`**: Where clients exchange codes for tokens
- **`registration_endpoint`**: Dynamic client registration (if enabled)
- **`code_challenge_methods_supported`**: PKCE methods (`["S256"]` for secure-by-default)
- **`grant_types_supported`**: Supported OAuth flows

### Client Usage

```go
// Pseudocode: Client autodiscovery
func discoverAuthServer(issuer string) (*Config, error) {
    // Fetch metadata
    resp := GET(issuer + "/.well-known/oauth-authorization-server")
    metadata := parseJSON(resp)

    // Configure OAuth client
    return &Config{
        AuthURL:      metadata.authorization_endpoint,
        TokenURL:     metadata.token_endpoint,
        Scopes:       metadata.scopes_supported,
        PKCEMethod:   "S256", // From code_challenge_methods_supported
    }
}
```

## WWW-Authenticate Discovery (RFC 6750)

### Purpose

Provides on-demand discovery when clients attempt to access protected resources without valid credentials.

**MCP 2025-11-25 Update**: WWW-Authenticate discovery is one of two acceptable mechanisms. Servers **MUST** implement either WWW-Authenticate header-based discovery OR well-known URI discovery (both are not required simultaneously). Clients **MUST** support both mechanisms and fall back to well-known paths if the header is not present.

### How It Works

When a client makes an unauthorized request, the server returns a 401 response with a `WWW-Authenticate` header:

```http
GET /mcp HTTP/1.1
Host: mcp.example.com
Authorization: Bearer expired-access-token

HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource",
                         scope="mcp:access files:read",
                         error="invalid_token",
                         error_description="Token has expired"
```

### Configuration

```go
&server.Config{
    Issuer: "https://auth.example.com",

    // Configure scopes to advertise in WWW-Authenticate challenges
    DefaultChallengeScopes: []string{"mcp:access", "files:read"},

    // Enhanced WWW-Authenticate headers enabled by default
    // DisableWWWAuthenticateMetadata: false,
}
```

### WWW-Authenticate Parameters

Optional `scope`, `error`, and `error_description` values must follow RFC 6750
Section 3's character restrictions. Invalid values are omitted from the header.
Scopes are not rewritten into different permission names. The JSON error body
retains its description independently of the optional header description.

`DisableWWWAuthenticateMetadata` selects a minimal challenge for legacy clients:
401 responses send `Bearer realm="oauth"` and omit `resource_metadata` and
`scope`. A request without credentials gets only the realm (RFC 6750 Section
3.1); a rejected or expired token adds `error` and `error_description`, as in
`Bearer realm="oauth", error="invalid_token", error_description="Token expired"`.
MCP discovery then uses the registered RFC 9728
well-known metadata routes. Insufficient-scope 403 responses still include their
discovery, scope, and error parameters.

| Parameter | Purpose | Required |
|-----------|---------|----------|
| `resource_metadata` | URL to Protected Resource Metadata | Conditional (if using WWW-Authenticate discovery) |
| `scope` | Scopes needed to access resource | Recommended |
| `error` | OAuth error code | Optional |
| `error_description` | Human-readable error | Optional |

### Client Discovery Flow

```
1. Client → GET /mcp
2. Server → 401 + WWW-Authenticate: resource_metadata="..."
3. Client → GET /.well-known/oauth-protected-resource
4. Server → JSON with authorization_servers
5. Client → GET /.well-known/oauth-authorization-server
6. Client → Starts OAuth flow with discovered endpoints
```

### Endpoint-Specific Scopes

The library can include endpoint-specific scopes in WWW-Authenticate headers:

```go
&server.Config{
    EndpointScopeRequirements: map[string][]string{
        "/api/files/*":  {"files:read", "files:write"},
        "/api/admin/*":  {"admin:access"},
    },
}
```

When accessing `/api/files/document.txt`:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="...",
                         scope="files:read files:write"
```

This tells the client exactly which scopes are needed for this specific endpoint.

## Client ID Metadata Documents

### Purpose

Allows clients to publish their configuration at a well-known URL, enabling distributed verification and trust establishment.

### Format

Client ID is an HTTPS URL pointing to a metadata document:

```
client_id: https://client.example.com/.well-known/client-configuration
```

### Metadata Document

```json
{
  "client_id": "https://client.example.com/.well-known/client-configuration",
  "client_name": "Example MCP Client",
  "client_uri": "https://client.example.com",
  "redirect_uris": [
    "https://client.example.com/callback"
  ],
  "grant_types": [
    "authorization_code",
    "refresh_token"
  ],
  "token_endpoint_auth_method": "none",
  "logo_uri": "https://client.example.com/logo.png",
  "policy_uri": "https://client.example.com/privacy",
  "tos_uri": "https://client.example.com/terms"
}
```

### Server Configuration

```go
&server.Config{
    // Enable Client ID Metadata Document support
    EnableClientIDMetadataDocuments: true,

    // Configure caching (default: 5 minutes)
    ClientMetadataCacheTTL: 5 * time.Minute,

    // Configure timeout for fetching metadata (default: 10 seconds)
    ClientMetadataFetchTimeout: 10 * time.Second,
}
```

### Security

The library implements multi-layered SSRF protection including DNS rebinding prevention. See [Security Architecture: Client ID Metadata Documents](../SECURITY_ARCHITECTURE.md#client-id-metadata-documents-security) for the detailed threat model and mitigations.

## Discovery Flow Examples

### Example 1: Basic MCP Client Discovery

```bash
# Client wants to access MCP server at https://mcp.example.com

# Step 1: Try to access protected resource
curl -i https://mcp.example.com/mcp

# Step 2: Receive 401 with discovery hint
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"

# Step 3: Fetch Protected Resource Metadata
curl https://mcp.example.com/.well-known/oauth-protected-resource

# Response:
{
  "authorization_servers": ["https://auth.example.com"],
  "scopes_supported": ["mcp:access"]
}

# Step 4: Fetch Authorization Server Metadata
curl https://auth.example.com/.well-known/oauth-authorization-server

# Response:
{
  "authorization_endpoint": "https://auth.example.com/oauth/authorize",
  "token_endpoint": "https://auth.example.com/oauth/token",
  ...
}

# Step 5: Start OAuth flow with discovered endpoints
# Client redirects user to authorization_endpoint
```

### Example 2: Scope Discovery

```bash
# Client doesn't know which scopes to request

# Step 1: Access resource without token
curl -i https://mcp.example.com/api/files/doc.txt

# Step 2: Check WWW-Authenticate for scope guidance
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="...",
                         scope="files:read files:write"

# Step 3: Client requests those specific scopes
# OAuth flow with scope=files:read files:write
```

### Example 3: Insufficient Scope Recovery

```bash
# Client has basic token but needs elevated access

# Step 1: Try to access admin endpoint
curl -i -H "Authorization: Bearer <basic-token>" \
    https://mcp.example.com/api/admin/users

# Step 2: Receive 403 with required scopes
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer scope="admin:access",
                         error="insufficient_scope"

# Response body:
{
  "error": "insufficient_scope",
  "error_description": "Token lacks required scopes: admin:access",
  "scope": "admin:access"
}

# Step 3: Client initiates step-up authorization
# New OAuth flow requesting additional "admin:access" scope

# Step 4: Retry with new token
curl -i -H "Authorization: Bearer <elevated-token>" \
    https://mcp.example.com/api/admin/users

# Success!
HTTP/1.1 200 OK
```

## Best Practices

### For Server Operators

1. **Always Enable Discovery**
   ```go
   // Register discovery routes for all protected resources
   h.RegisterProtectedResourceMetadataRoutes(mux, "/mcp")
   ```

2. **Configure Meaningful Scopes**
   ```go
   &server.Config{
       SupportedScopes: []string{
           "mcp:access",      // General MCP access
           "files:read",      // Specific capabilities
           "files:write",
           "admin:access",
       },
       DefaultChallengeScopes: []string{"mcp:access"}, // Start with basics
   }
   ```

3. **Use Endpoint-Specific Scopes Sparingly**
   ```go
   // Good: Broad categories
   EndpointScopeRequirements: map[string][]string{
       "/api/files/*": {"files:access"},
       "/api/admin/*": {"admin:access"},
   }

   // Avoid: Too granular
   EndpointScopeRequirements: map[string][]string{
       "/api/files/read":   {"files:read:doc:type:pdf"},
       "/api/files/write":  {"files:write:doc:type:pdf:metadata:title"},
   }
   ```

4. **Monitor Discovery Endpoints**
   - Track access patterns to `/.well-known/*` endpoints
   - Alert on unusual spike in 401 responses (possible reconnaissance)
   - Log first discovery per client for analytics

### For Client Developers

1. **Implement Full Discovery Chain**
   ```
   401 → WWW-Authenticate → Protected Resource Metadata → Authorization Server Metadata → OAuth Flow
   ```

2. **Cache Metadata Appropriately**
   - Cache Protected Resource Metadata (rarely changes)
   - Cache Authorization Server Metadata (relatively stable)
   - Respect cache headers from server
   - Implement fallback for cache misses

3. **Handle Scope Selection Per MCP 2025-11-25**
   - First priority: `scope` from WWW-Authenticate header
   - Second priority: `scopes_supported` from Protected Resource Metadata
   - Request only needed scopes (don't over-request)

4. **Implement Graceful Degradation**
   ```go
   // Pseudocode
   func accessResource(url string) error {
       resp := GET(url)

       if resp.StatusCode == 401 {
           // Try discovery
           metadata := discoverFromWWWAuthenticate(resp)
           if metadata != nil {
               token := performOAuthFlow(metadata)
               return GET(url, token)
           }
       }

       return handleResponse(resp)
   }
   ```

### For Multi-Resource Deployments

1. **Consistent Metadata Across Resources**
   ```go
   // Share configuration across resource servers
   sharedConfig := &server.Config{
       SupportedScopes: commonScopes,
       // ...
   }
   ```

2. **Configure Resource Identifier**
   ```go
   // Set resource identifier for token audience binding (RFC 8707)
   &server.Config{
       ResourceIdentifier: "https://api.example.com",
   }
   ```

3. **Coordinate Authorization Servers**
   - Single authorization server for multiple resources (simplest)
   - Or: Use federation with consistent metadata

## See Also

### Library Documentation

- [Getting Started](./getting-started.md) - Setup guide
- [Configuration Guide](./configuration.md) - All configuration options
- [Security Guide](./security.md) - Security features and best practices
- [MCP 2025-11-25 Guide](./mcp-2025-11-25.md) - MCP specification features
- [Security Architecture](../SECURITY_ARCHITECTURE.md) - Deep technical security reference

### Standards

- [RFC 6750 - Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)
- [RFC 8414 - Authorization Server Metadata](https://datatracker.ietf.org/doc/html/rfc8414)
- [RFC 9728 - Protected Resource Metadata](https://datatracker.ietf.org/doc/html/rfc9728)
- [MCP Specification 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization)
