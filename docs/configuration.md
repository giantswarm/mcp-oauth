# Configuration Guide

This guide covers all configuration options for the mcp-oauth library.

## Resolved setup

`oauthconfig.Setup` accepts resolved settings and constructs the provider, storage,
authorization server and handler. Exactly one of `Dex`, `Google` or `GitHub` must
be set. Configuration loaders and CLI flags remain the caller's responsibility;
the programmatic entry point reads no environment variables.

```go
runtime, cleanup, err := oauthconfig.Setup(oauthconfig.Settings{
    Server: &server.Config{Issuer: "https://manager.example.com"},
    Dex: &dex.Config{
        IssuerURL:    issuerURL,
        ClientID:     clientID,
        ClientSecret: clientSecret,
        RedirectURL:  "https://manager.example.com/oauth/callback",
    },
    RootCAFile:     caFile,
    Logger:         logger,
    ProtectedPaths: []string{"/api/v1", "/mcp"},
})
if err != nil {
    return err
}
runtime.Handler.RegisterOAuthRoutes(mux, handler.OAuthRoutesOptions{
    MCPPath: "/mcp", IncludeMetadata: true,
})
```

Call `cleanup` with the process shutdown context after HTTP requests drain.
Cleanup is idempotent. `RootCAFile` extends system trust for Dex and JWKS requests;
`oauthconfig.LoadRootCAs` provides the same trust pool for other caller-owned HTTP
clients. Storage defaults to memory. Setting `Valkey` requires an `Encryptor`
before any persistent connection is opened. `Logger` is also the Dex provider's
logger unless `Dex.Logger` is set.

The audit log is on: `Setup` writes OAuth audit records (`security_audit`) to
`Logger`. Pass `server.WithAuditor` as an option to replace the auditor, for
example `security.NewAuditor(logger, true, security.WithPIIRedaction(true))`
to hash client IDs and addresses, or `security.NewAuditor(nil, false)` to turn
the audit log off.

`ProtectedPaths` lists the server's own paths, such as its MCP endpoint or a
REST API prefix, that get protected resource metadata of their own (RFC 9728)
when `Server.ResourceMetadataByPath` (or `OAUTH_ADDITIONAL_RESOURCES`) does not
already describe them. Each added path advertises the main resource's
authorization servers.

The individual environment loaders retain their environment names and secret-file
precedence and use the same provider and storage constructors. Valkey storage
requires encryption through these entry points too.

### Environment setup

`oauthconfig.SettingsFromEnv` combines the server, provider, trusted issuer, storage
and encryption loaders. Pass its result to `Setup`, then register the returned
handler's routes. `SettingsFromEnvWithPrefix` supports a caller-supplied prefix.
`SettingsFromLookup` takes the prefix and a function with the signature of
`os.LookupEnv`, and reads every variable through it, `<NAME>_FILE` included. A
server that still accepts its earlier variable names resolves them there instead
of copying them into the process environment.
These environment variables and camelCase JSON objects are library configuration
based on OAuth concepts; they are not a standardized metadata document format.

The tables below list every variable `SettingsFromEnv` reads, with the default
prefix `OAUTH_`. Unset variables keep the `server.Config` default. Each secret,
marked "secret", also reads `<NAME>_FILE`, a path to a mounted file that wins over
the variable; the file loses one trailing newline. Group/other write access and
world read access log a warning, or are refused with
`OAUTH_REQUIRE_TIGHT_SECRET_PERMISSIONS=true` (always read without a prefix).
Group read access passes only when another user owns the file and its group is
one of the server process's effective or supplementary groups. Unknown ownership
does not qualify for this exemption.

Every member of an exempted group must be trusted to read the secret. The check
uses process group membership, including groups inherited from the container
image; it does not identify a pod's `fsGroup` or evaluate ACLs and capabilities.

Kubernetes Secret volumes [default to mode `0644`](https://kubernetes.io/docs/tasks/inject-data-application/distribute-credentials-secure/#set-posix-permissions-for-secret-keys).
For a root-owned Secret volume, `defaultMode: 0400` together with the pod's
`fsGroup` produces group-readable `0440` files that a non-root server in that
group can read. The kubelet adds group access without removing existing world
access, so the `0644` default still warns or fails strict mode.

**Server**

| Variable | Behavior |
| --- | --- |
| `OAUTH_ISSUER` | Required. This server's issuer identifier (RFC 8414) and the base of its endpoints |
| `OAUTH_ALLOW_INSECURE_HTTP` | Permit an `http://` issuer; loopback issuers never need it (RFC 8252 7.3); default `false` |
| `OAUTH_TRUST_PROXY` | Read the client IP from `X-Forwarded-For` and `X-Real-IP`; only behind a trusted proxy; default `false` |
| `OAUTH_OMIT_ID_TOKEN_IN_TOKEN_RESPONSE` | Leave the upstream provider's `id_token` out of token responses; the server still stores it; default `false` |
| `OAUTH_ACCESS_TOKEN_TTL` | Go duration of issued access tokens; default `1h` |
| `OAUTH_REFRESH_TOKEN_TTL` | Go duration of issued refresh tokens; default 90 days |
| `OAUTH_FORWARDED_SESSION_IDENTITY` | Session identity of a forwarded token: `bearer` (default) or `principal` |
| `OAUTH_SESSION_ID_HMAC_KEY` | Secret. Base64 32-byte key replacing the SHA-256 session ID derivation; every replica needs the same key |
| `OAUTH_ENCRYPTION_KEY` | Secret. 32-byte AES-GCM key, base64 or hex, encrypting stored tokens; required with Valkey. `NewRequestStateSealerFromEnv` derives the key sealing the `requestState` a server returns in an `InputRequiredResult` from it (`security.Encryptor.RequestStateKey`, HKDF-SHA256), so replicas sharing it open each other's `requestState`. Changing it invalidates `requestState` in flight |
| `OAUTH_ACCESS_TOKEN_FORMAT` | `opaque` (default) or `jwt`: issue RFC 9068 JWT access tokens. See [JWT access token signing key](#jwt-access-token-signing-key) |
| `OAUTH_ACCESS_TOKEN_SIGNING_KEY` | Secret. Optional PEM private key (PKCS #8, SEC 1 or PKCS #1) signing JWT access tokens; requires `OAUTH_ACCESS_TOKEN_FORMAT=jwt`. Normally set through `OAUTH_ACCESS_TOKEN_SIGNING_KEY_FILE` |

### JWT access token signing key

With `OAUTH_ACCESS_TOKEN_FORMAT=jwt` (or `Server.AccessTokenFormat` set to
`server.AccessTokenFormatJWT`), `Setup` signs access tokens with, in order:

1. the configured key: `OAUTH_ACCESS_TOKEN_SIGNING_KEY[_FILE]` or
   `Server.AccessTokenSigningKey`;
2. else a P-256 key derived from the encryption key
   (`security.Encryptor.AccessTokenSigningKey`, HKDF-SHA256 with a fixed,
   versioned label), so every replica sharing the encryption key signs with the
   same key and its tokens survive restarts. Valkey storage takes this
   path when no signing key is configured, as it requires the encryption key;
3. else, with in-memory storage and no encryption key, a P-256 key generated at
   startup. A restart replaces it, as it replaces every stored token.

The `kid` defaults to the RFC 7638 JWK thumbprint of the key and the `alg` to
the one its type calls for (`ES256` for P-256, `ES384` for P-384, `RS256` for
RSA). The public key is served at the JWKS endpoint.

**Changing the encryption key replaces a derived signing key.** Every access
token signed with the old key then fails validation, at this server and at
every resource server that checks it against the JWKS, and clients must
refresh or sign in again. Set `OAUTH_ACCESS_TOKEN_SIGNING_KEY_FILE` to keep the
signing key independent of the encryption key.

### Request-state key migration

Each server needs its own encryption key; replicas of that server share it.
`NewRequestStateSealerFromEnv` derives its key from `OAUTH_ENCRYPTION_KEY`
(or its `_FILE` variant) by default. `requestState` and `InputRequiredResult`
are MCP terms; HKDF labels and the AES-GCM envelope are local implementation
details, not an MCP or OAuth wire format.

`OAUTH_REQUEST_STATE_KEY` and `OAUTH_REQUEST_STATE_PREVIOUS_KEY`, including
their `_FILE` variants, are deprecated compatibility settings. An explicit
`OAUTH_REQUEST_STATE_KEY` takes precedence over the encryption key, logs a
deprecation warning, and retains previous-key overlap. Before removing it,
let pending operations finish or expire: switching to the derived key makes
previously sealed state unreadable and clients must restart those operations.
Preserve the encryption key to keep existing stored tokens readable.

Changing the encryption key invalidates derived request state in flight.
The derived-key environment loader has no previous-key overlap. Callers
needing overlap can construct a `requeststate.Sealer` with
`security.NewKeyRing` and retain previous derived keys until their state expires.

**Protected resources and accepted tokens**

| Variable | Behavior |
| --- | --- |
| `OAUTH_RESOURCE` | Main protected resource identifier (RFC 8707), normally the MCP endpoint URL; defaults to `OAUTH_ISSUER` |
| `OAUTH_AUTHORIZATION_SERVERS` | Comma-separated authorization server issuer identifiers advertised by the main resource (RFC 9728); defaults to `OAUTH_ISSUER`, or to none with the authorization server off |
| `OAUTH_ADDITIONAL_RESOURCES` | JSON array of `{resource, scopesSupported, authorizationServers}` on the main resource's origin; an omitted authorization server list inherits the main list |
| `OAUTH_TRUSTED_ISSUERS` | JSON array of accepted external JWT issuers; unset, `[]` and `null` select none |
| `OAUTH_REQUIRE_RESOURCE_ACCESS_TOKENS` | Require the resource audience when validating trusted-issuer bearers and disable forwarded ID-token acceptance; default `false` for 1.x compatibility |
| `OAUTH_TRUSTED_AUDIENCES` | Comma-separated client IDs whose forwarded provider ID tokens are accepted as bearers; characters `[a-zA-Z0-9_-]` |
| `OAUTH_ALLOW_PRIVATE_IP_JWKS_HOSTS` | Comma-separated hostnames whose JWKS endpoint may resolve to a private address |

**Authorization server and endpoints**

| Variable | Behavior |
| --- | --- |
| `OAUTH_ENABLE_AUTHORIZATION_SERVER` | `false` runs a resource server only: no provider, every bearer checked against `OAUTH_TRUSTED_ISSUERS`; default `true` |
| `OAUTH_ENABLE_DYNAMIC_CLIENT_REGISTRATION` | `false` removes RFC 7591 `/oauth/register` and `registration_endpoint`; default `true` |
| `OAUTH_ENABLE_CLIENT_ID_METADATA_DOCUMENTS` | Accept URL client IDs (Client ID Metadata Documents); default `false` |
| `OAUTH_ENABLE_INTROSPECTION_ENDPOINT` | Enable RFC 7662 introspection; default `false` |
| `OAUTH_ENABLE_USERINFO_ENDPOINT` | Enable the UserInfo endpoint (OpenID Connect Core 5.3); default `false` |
| `OAUTH_ENABLE_CLIENT_CONFIGURATION_ENDPOINT` | Enable the RFC 7592 Client Configuration Endpoint; default `false`, refused with Dynamic Client Registration off |

**Clients**

| Variable | Behavior |
| --- | --- |
| `OAUTH_INITIAL_ACCESS_TOKEN` | Secret. The RFC 7591 initial access token required at `/oauth/register`. `OAUTH_REGISTRATION_ACCESS_TOKEN` is its deprecated name and logs a warning. |
| `OAUTH_ALLOW_PUBLIC_CLIENT_REGISTRATION` | Allow registration without the initial access token and of public clients; default `false`, for development only |
| `OAUTH_TRUSTED_REDIRECT_SCHEMES` | Comma-separated custom URI schemes (for example `cursor,vscode`) a client may register without the initial access token |
| `OAUTH_TRUSTED_REDIRECT_URIS` | Comma-separated HTTPS redirect URIs a client may register without the initial access token |
| `OAUTH_RESTRICT_REGISTRATION_TO_LOOPBACK_REDIRECT_URIS` | Accept only loopback redirect URIs (`http://127.0.0.1`, `http://[::1]`, `http://localhost`) at `/oauth/register`; other redirect URIs get `invalid_redirect_uri`; clients already registered keep theirs, and `OAUTH_TRUSTED_REDIRECT_SCHEMES` and `OAUTH_TRUSTED_REDIRECT_URIS` have no effect; default `false` |
| `OAUTH_MAX_CLIENTS_PER_IP` | Registrations allowed per client IP; default `10` |
| `OAUTH_TRUSTED_CLIENTS` | JSON array of `{client_id, redirect_uris}` clients that skip the consent page |
| `OAUTH_CONSENT_COOKIE_KEY` | Secret. 32-byte AES-GCM key for consent cookies, base64 or hex; defaults to a key the store derives per issuer |
| `OAUTH_PRE_REGISTERED_CLIENT_ID_METADATA_DOCUMENTS` | JSON array of Client ID Metadata Documents used without a fetch |
| `OAUTH_PRE_REGISTERED_CLIENT_METADATA` | Deprecated alias; nonempty old and new values cannot be combined |
| `OAUTH_PRE_REGISTERED_CLIENTS` | JSON array of the RFC 7591 metadata of confidential `private_key_jwt` clients registered out of band; unknown fields are refused. See [Pre-registered clients](private-key-jwt.md#pre-registered-clients) |
| `OAUTH_RESTRICT_CLIENT_METADATA` | Accept only pre-registered client IDs and those on `OAUTH_CLIENT_METADATA_HOSTS`; default `false` |
| `OAUTH_CLIENT_METADATA_HOSTS` | Comma-separated hostnames whose Client ID Metadata Documents may be fetched under `OAUTH_RESTRICT_CLIENT_METADATA` |
| `OAUTH_ALLOW_PRIVATE_IP_REDIRECT_URI_HOSTS` | Comma-separated hostnames whose redirect URIs may resolve to a private address |
| `OAUTH_ALLOW_PRIVATE_IP_CLIENT_METADATA_HOSTS` | Deprecated: pre-register the client in `OAUTH_PRE_REGISTERED_CLIENT_ID_METADATA_DOCUMENTS` |
| `OAUTH_ALLOW_LOCALHOST_REDIRECT_URIS` | Deprecated, no effect: loopback redirect URIs are always allowed |

**Upstream provider** (refused with the authorization server off)

| Variable | Behavior |
| --- | --- |
| `OAUTH_PROVIDER` | `dex`, `google` or `github`; required with the authorization server on |
| `OAUTH_DEX_ISSUER_URL` | Required for Dex |
| `OAUTH_DEX_CLIENT_ID` | Required for Dex |
| `OAUTH_DEX_CLIENT_SECRET` | Secret, required for Dex |
| `OAUTH_DEX_REDIRECT_URL` | Defaults to `OAUTH_ISSUER` + `/oauth/callback` |
| `OAUTH_DEX_CONNECTOR_ID` | Dex connector to skip Dex's connector choice, for example `github` |
| `OAUTH_DEX_SCOPES` | Comma-separated Dex scopes; an explicit list must contain `openid`. With an explicit client `scope`, Dex merges configured `openid`, `email`, `profile`, `groups`, `offline_access` and audience scopes; to always request `federated:id`, also set the Go option [`RequiredUpstreamScopes`](#core-settings) |
| `OAUTH_DEX_AUDIENCES` | Comma-separated Dex cross-client IDs, requested through Dex's `audience:server:client_id:<id>` scopes |
| `OAUTH_DEX_CA_FILE` | PEM bundle added to system trust; the combined loader shares the resolved pool between Dex and JWKS validation |
| `OAUTH_GOOGLE_CLIENT_ID`, `OAUTH_GOOGLE_REDIRECT_URL` | Required for Google |
| `OAUTH_GOOGLE_CLIENT_SECRET` | Secret, required for Google |
| `OAUTH_GOOGLE_FORCE_CONSENT` | Show Google's consent screen on every authorization; default `true` |
| `OAUTH_GITHUB_CLIENT_ID`, `OAUTH_GITHUB_REDIRECT_URL` | Required for GitHub |
| `OAUTH_GITHUB_CLIENT_SECRET` | Secret, required for GitHub |
| `OAUTH_GITHUB_ALLOWED_ORGANIZATIONS` | Comma-separated organizations whose members may sign in |
| `OAUTH_GITHUB_REQUIRE_VERIFIED_EMAIL` | Require a verified email; default `true` |

**Storage**

| Variable | Behavior |
| --- | --- |
| `OAUTH_STORAGE_BACKEND` | `memory` (default) or `valkey` |
| `OAUTH_VALKEY_ADDR` | Required for Valkey, `host:port` |
| `OAUTH_VALKEY_PASSWORD` | Secret |
| `OAUTH_VALKEY_USERNAME` | Optional ACL username; empty uses `default`. See [Valkey ACL configuration](../storage/valkey/README.md) |
| `OAUTH_VALKEY_DB` | Database number; default `0` |
| `OAUTH_VALKEY_TLS` | Connect with TLS; default `false` |
| `OAUTH_VALKEY_TLS_INSECURE_SKIP_VERIFY` | Skip certificate verification; default `false`, for development only |
| `OAUTH_VALKEY_KEY_PREFIX` | Key prefix; default `mcp:` |
| `OAUTH_VALKEY_REFRESH_TOKEN_TTL` | Go duration a refresh token is kept; default 90 days |
| `OAUTH_VALKEY_MAX_TOKEN_DATA_SIZE` | Largest stored token record in bytes; default 600 KiB |
| `OAUTH_VALKEY_STARTUP_TIMEOUT` | Go duration to wait for Valkey at startup; default `60s` |

Accepted token issuers and advertised authorization servers are separate policies.
Each advertised issuer must be `OAUTH_ISSUER` or an entry in
`OAUTH_TRUSTED_ISSUERS`; with the authorization server off, only an entry in
`OAUTH_TRUSTED_ISSUERS`. Root discovery uses the main resource's configured metadata
when no separate root resource is configured. Additional resources can advertise
their own authorization server list. A request under an additional resource's path accepts a
token whose audience names that resource or the main resource. Elsewhere, a token this
server issued for an additional resource is refused, and so is a trusted issuer token
under `OAUTH_REQUIRE_RESOURCE_ACCESS_TOKENS`; without it, a trusted issuer token is
accepted on every path when its audience is in the entry's `audiences`.

Each trusted issuer object requires `issuer`, `jwksURI` and a non-empty `audiences`
array. Optional fields are `subjectClaim`, `acceptedTypHeaders`, `allowedClaims`,
`caFile`, `allowPrivateIPJWKSHosts` and `openIDProvider`. `subjectClaim` is `sub` by default; `email`
requires verified email and is a compatibility mapping, not a stable OIDC identity.
The `jwksURI` spelling describes the JWKS endpoint; RFC 8414 metadata itself uses
`jwks_uri`. The `audiences` array constrains the JWT `aud` claim. These trust
settings also apply to token-exchange subject validation.

`openIDProvider: true` marks the OpenID Provider people sign in with, such as Dex:
`handler.ProviderIDTokenFromContext` returns a bearer accepted through that entry
as the ID token. The entry needs `acceptedTypHeaders` without `at+jwt`, since an
RFC 9068 access token is not an ID token.

With `OAUTH_ENABLE_AUTHORIZATION_SERVER=false`, `OAUTH_PROVIDER` is refused and
`OAUTH_TRUSTED_ISSUERS` is required. The authorization server routes answer 404 and
their metadata is not served. Settings that need the authorization server are
refused: `TrustedAudiences`, JWT access tokens, and the introspection, UserInfo and
client configuration endpoints. A resource that advertises no authorization server
starts with a warning; MCP requires one. A client registers with the advertised
authorization server, not with this server: Dex supports neither Dynamic Client
Registration nor Client ID Metadata Documents, so each MCP client needs a static
client in Dex. With `OAUTH_REQUIRE_RESOURCE_ACCESS_TOKENS`
also set, an issuer whose `audiences` do not name the main resource is refused at
startup.

Unknown fields, trailing JSON values, duplicate issuer entries and invalid resource
paths are refused at load time. `Setup` and the server constructors return an error
for a programmatic trusted-issuer list with a missing issuer or JWKS field or an
invalid actor policy.

Resource metadata URLs preserve escaped path segments and query components.
Trailing slashes below the origin are significant and receive exact routes rather
than subtree patterns. Prefer the slash-free canonical form unless a slash has
meaning for the resource. Origin comparisons use scheme, hostname and effective
port, so HTTPS with omitted port and explicit port 443 share an origin; the
configured resource identifiers remain unchanged.
Equivalent escaped spellings that collide at one metadata route are refused, and so
are two resources that differ only by a trailing slash; an encoded slash remains
distinct from a path separator.

See [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html#section-3) for discovery,
[RFC 7592](https://www.rfc-editor.org/rfc/rfc7592.html#section-2) for the Client
Configuration Endpoint, and [Dex cross-client trust](https://dexidp.io/docs/configuration/custom-scopes-claims-clients/#cross-client-trust-and-authorized-party)
for Dex audience scopes.

## Values shape for charts

A chart that deploys an MCP server built on this library takes one `oauth:` block in
the two roles RFC 6749 defines and renders it into the variables above. Secrets are
`secretKeyRef: {name, key}` and reach the container as `_FILE` paths.

| Key | Holds | Variables |
| --- | --- | --- |
| `resourceServer.resource` | the main protected resource, by its full URL | `OAUTH_RESOURCE` |
| `resourceServer.additionalResources[]` | extra protected resources, each by its full URL | `OAUTH_ADDITIONAL_RESOURCES` |
| `resourceServer.authorizationServers[]` | issuer identifiers the main resource advertises; extras use it unless they set their own | `OAUTH_AUTHORIZATION_SERVERS` |
| `resourceServer.trustedIssuers[]` | the issuers whose tokens are accepted: `issuer`, `audiences`, `jwksURI`, CA, subject claim | `OAUTH_TRUSTED_ISSUERS` |
| `resourceServer.requireResourceAccessTokens` | accept only tokens for this resource | `OAUTH_REQUIRE_RESOURCE_ACCESS_TOKENS` |
| `authorizationServer.enabled`, `issuer` | this server's own authorization server | `OAUTH_ENABLE_AUTHORIZATION_SERVER`, `OAUTH_ISSUER` |
| `authorizationServer.upstream` | the OpenID Provider people sign in with: type, issuer, client, scopes, connector, CA | `OAUTH_PROVIDER`, `OAUTH_DEX_*`, `OAUTH_GOOGLE_*`, `OAUTH_GITHUB_*` |
| `authorizationServer.dynamicClientRegistration` | `enabled`, `initialAccessToken` | `OAUTH_ENABLE_DYNAMIC_CLIENT_REGISTRATION`, `OAUTH_INITIAL_ACCESS_TOKEN` |
| `authorizationServer.clientIDMetadataDocuments` | `enabled` | `OAUTH_ENABLE_CLIENT_ID_METADATA_DOCUMENTS` |
| `authorizationServer.endpoints` | introspection, userinfo and client management; revocation is always served | `OAUTH_ENABLE_*_ENDPOINT` |
| `authorizationServer.storage` | memory or Valkey; Valkey requires an encryption key, which also yields the `requestState` key | `OAUTH_STORAGE_BACKEND`, `OAUTH_VALKEY_*`, `OAUTH_ENCRYPTION_KEY` |

The trusted issuer list and its CA are trust anchors: whoever can change them can get
tokens accepted. Take them only from the release's own values or from a
GitOps-managed ConfigMap in a namespace only installation administrators write, and
the CA only from a Secret or ConfigMap the chart creates.

## Validated request identity

`handler.UserInfoFromContext` exposes `providers.UserInfo` after `ValidateToken`.
`ID` is the account's identifier at its issuer, the `sub` claim for OpenID
Connect; with `Issuer` it identifies one account (OpenID Connect Core 5.7), so key
stored state on that pair. `Username` is the name this server knows the user by:
the claim a trusted issuer's `subjectClaim` selects, such as a verified email, and
`ID` otherwise.
`Issuer` identifies the validated bearer issuer, including forwarded ID tokens
and locally issued tokens. `IsOBO` recognizes a validated actor for every token
source, including self-issued access tokens. Applications must use these fields
for delegation decisions instead of parsing the bearer again.

Wrap a handler with `RequireProviderIDToken` inside `ValidateToken` when it needs
the provider's ID token. `handler.ProviderIDTokenFromContext` returns that token;
it never substitutes an access token or application credential. Missing provider
credentials return 401; storage outages return 503. Applications retain their own
authorization and token-audience policies.

## Contents

1. [Server Configuration](#server-configuration)
2. [Dex Issuer](#dex-issuer)
3. [CORS Configuration](#cors-configuration)
4. [Proxy Configuration](#proxy-configuration)
5. [Interstitial Page Customization](#interstitial-page-customization)
6. [Token Behavior](#token-behavior)
7. [Storage Backend](#storage-backend)
8. [Session & Token Lifecycle Callbacks](#session--token-lifecycle-callbacks)
9. [Client Registration](#client-registration)
10. [Scope Configuration](#scope-configuration)

## Server Configuration

The `ServerConfig` struct controls the OAuth server behavior:

```go
import "github.com/giantswarm/mcp-oauth/server"

config := &server.Config{
    // Required: Your server's canonical URL
    Issuer: "https://auth.example.com",

    // Optional: All other fields have sensible defaults
}
```

### Core Settings

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `Issuer` | `string` | *required* | Canonical URL of your OAuth server |
| `ResourceIdentifier` | `string` | `""` | Resource identifier for token audience binding (RFC 8707); defaults to `Issuer`. A `resource` parameter that is neither this value nor a `ResourceMetadataByPath` identifier is refused with `invalid_target` |
| `SupportedScopes` | `[]string` | `nil` | Discovery scopes and limits for authorization requests, ID-JAG Access Token Requests, and local token exchange for `PreRegisteredClients`; not a global issuance limit. See [scope policy](#scope-policy) |
| `RequiredUpstreamScopes` | `[]string` | `nil` | Local policy adding scopes to every upstream authorization code request, for example Dex `federated:id`. Entries must be valid RFC 6749 scope tokens and accepted by the provider's scope resolver. This does not guarantee a grant or claims. Client grants and identity flows are unaffected; refreshes retain the original grant. Go-only, with no environment variable |

### Scope Policy

`SupportedScopes` supplies discovery metadata and limits authorization requests, ID-JAG Access Token Requests, and local token exchange for confidential clients in `PreRegisteredClients`. An empty list imposes no server-level scope restriction on those flows.

Local token exchanges for stored clients retain their issuer and subject scope bounds; they do not enforce `SupportedScopes` or the stored client's scope list. Brokered exchanges use their audience and downstream scope policies. See [token exchange](token-exchange.md) for the applicable limits and defaults.

### Security Settings

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `RequirePKCE` | `bool` | `true` | Require PKCE for all authorization requests |
| `AllowPKCEPlain` | `bool` | `false` | Allow insecure 'plain' PKCE method |
| `AllowRefreshTokenRotation` | `bool` | `true` | Enable refresh token rotation |
| `OmitIDTokenInTokenResponse` | `bool` | `false` | Leave the upstream provider's `id_token` out of `authorization_code` and `refresh_token` token responses; the server still stores it for `ExtractIDToken` and `ProviderIDTokenFromContext` |
| `MinStateLength` | `int` | `22` | Minimum length of the state sent to the provider and checked on its callback; the client's `state` has no minimum |

### Discovery Settings

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `DisableWWWAuthenticateMetadata` | `bool` | `false` | Disable enhanced WWW-Authenticate headers |
| `DefaultChallengeScopes` | `[]string` | `nil` | Scopes to include in 401 challenges |
| `EnableClientIDMetadataDocuments` | `bool` | `false` | Enable URL-based client IDs; `oauthconfig` reads `OAUTH_ENABLE_CLIENT_ID_METADATA_DOCUMENTS` (or the custom prefix). Unset or empty is false; malformed booleans return an error |

### Example: Production Configuration

```go
config := &server.Config{
    Issuer:          "https://auth.example.com",
    SupportedScopes: []string{"openid", "email", "profile", "mcp:access"},

    // Security (all defaults are secure)
    RequirePKCE:               true,
    AllowPKCEPlain:            false,
    AllowRefreshTokenRotation: true,

    // Discovery
    DefaultChallengeScopes: []string{"mcp:access"},

    // Resource binding
    ResourceIdentifier: "https://api.example.com",
}
```

## Dex Issuer

`dex.Config.IssuerURL` identifies the operator-selected OpenID Provider. It must
use HTTPS with a hostname and may include a port and path. User information,
query components and fragments are refused, including empty `?` and `#`
delimiters. Private, loopback and link-local addresses are permitted without a
separate setting. Validation does not resolve DNS. The JWKS fetch that
validates forwarded SSO ID tokens may also reach the issuer's host on an
RFC 1918, RFC 4193 or RFC 6598 address without a setting; a `jwks_uri` on another host
needs `AllowPrivateIPJWKSHosts`.

Discovery verifies the provider's TLS certificate using the system trust store
or `dex.Config.RootCAs`, and the returned `issuer` must match `IssuerURL` exactly.
`oidc.ValidateExternalURL` and the SSRF-safe HTTP clients apply separate network
restrictions to endpoints selected by a request or token.

## CORS Configuration

Enable CORS (Cross-Origin Resource Sharing) for browser-based MCP clients:

```go
config := &server.Config{
    Issuer: "https://auth.example.com",

    CORS: server.CORSConfig{
        AllowedOrigins: []string{
            "https://app.example.com",
            "https://dashboard.example.com",
        },
        AllowCredentials: true,
        MaxAge:           3600, // Preflight cache duration in seconds
    },
}
```

### Handling Preflight Requests

```go
http.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
    if r.Method == http.MethodOptions {
        handler.ServePreflightRequest(w, r)
        return
    }
    handler.ServeToken(w, r)
})
```

### CORS Settings

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `AllowedOrigins` | `[]string` | `nil` | Allowed origin URLs (empty = CORS disabled) |
| `AllowCredentials` | `bool` | `false` | Allow cookies and authorization headers |
| `MaxAge` | `int` | `3600` | Preflight response cache duration |

**Security Warning**: Avoid wildcard origins (`*`) in production. This allows any website to make requests to your OAuth server.

## Proxy Configuration

When running behind a reverse proxy (nginx, HAProxy, CloudFlare):

```go
config := &server.Config{
    Issuer: "https://auth.example.com",

    TrustProxy:        true,  // Enable proxy header trust
    TrustedProxyCount: 2,     // Number of proxies in chain
}
```

### How It Works

Client IP extraction from `X-Forwarded-For`:
- `TrustedProxyCount: 1` - Uses the last IP in the chain
- `TrustedProxyCount: 2` - Skips last 2 IPs, uses the one before

**Example nginx configuration:**

```nginx
location / {
    proxy_pass http://oauth-server:8080;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
}
```

**Important**: Only enable `TrustProxy` when behind a trusted reverse proxy. Without proper configuration, attackers can spoof IPs to bypass rate limiting.

## Interstitial Page Customization

When OAuth redirects to custom URL schemes (like `cursor://`, `vscode://`), browsers may fail silently. The library serves an HTML interstitial page as a fallback. You can customize this page.

### Simple Branding

```go
config := &server.Config{
    Issuer: "https://auth.example.com",

    Interstitial: &server.InterstitialConfig{
        Branding: &server.InterstitialBranding{
            LogoURL:            "https://cdn.example.com/logo.svg",
            LogoAlt:            "Example Corp",
            Title:              "Connected to Example Corp",
            Message:            "You have been authenticated successfully.",
            ButtonText:         "Return to App",
            PrimaryColor:       "#4F46E5",
            BackgroundGradient: "linear-gradient(135deg, #1e3a5f 0%, #2d5a87 100%)",
            CustomCSS:          ".container { max-width: 600px; }",
        },
    },
}
```

### Branding Options

| Field | Description |
|-------|-------------|
| `LogoURL` | Custom logo image (HTTPS required) |
| `LogoAlt` | Alt text for accessibility |
| `Title` | Page heading |
| `Message` | Success message (supports `{{.AppName}}` placeholder) |
| `ButtonText` | Button label (supports `{{.AppName}}` placeholder) |
| `PrimaryColor` | CSS color for buttons/highlights |
| `BackgroundGradient` | CSS background value |
| `CustomCSS` | Additional CSS (validated for security) |

### Custom Template

For more control, provide a custom HTML template:

```go
config := &server.Config{
    Interstitial: &server.InterstitialConfig{
        CustomTemplate: `<!DOCTYPE html>
<html>
<head><title>{{if .Title}}{{.Title}}{{else}}Success{{end}}</title></head>
<body>
    <h1>Welcome, authenticated with {{.AppName}}!</h1>
    <a href="{{.RedirectURL}}">Continue</a>
</body>
</html>`,
    },
}
```

**Template Variables:**
- `{{.RedirectURL}}` - OAuth redirect URL
- `{{.AppName}}` - Human-readable app name
- All branding fields are also available

### Custom Handler

For complete control:

```go
import "github.com/giantswarm/mcp-oauth/security"

config := &server.Config{
    Interstitial: &server.InterstitialConfig{
        CustomHandler: func(w http.ResponseWriter, r *http.Request) {
            redirectURL := oauth.InterstitialRedirectURL(r.Context())
            appName := oauth.InterstitialAppName(r.Context())

            // Set security headers (recommended)
            security.SetInterstitialSecurityHeaders(w, "https://auth.example.com")

            w.Header().Set("Content-Type", "text/html")
            fmt.Fprintf(w, "<html><body><a href='%s'>Open %s</a></body></html>",
                redirectURL, appName)
        },
    },
}
```

## Token Behavior

### Proactive Token Refresh

The server can refresh tokens before they expire, improving user experience:

```go
config := &server.Config{
    // Refresh tokens when they expire within this window (seconds)
    TokenRefreshThreshold: 300, // 5 minutes (default)

    // Grace period for clock synchronization issues (seconds)
    ClockSkewGracePeriod: 5,
}
```

**How it works:**
1. During validation, if token expires within `TokenRefreshThreshold`
2. AND the token has a refresh token
3. Server refreshes it with the provider in the background; validation continues with the stored token, which is still valid
4. On success: Updated token saved and `TokenRefreshHandler` fired
5. On failure: Logged and audited; validation is unaffected. This server sends no other proactive refresh for that provider token for 30 seconds, so a provider outage does not draw one refresh per request

### A Refresh Token the Provider Rejects

A provider that answers a refresh with `invalid_grant` has rejected the refresh token for good: it expired, was revoked, or was replaced, as Dex replaces a user's refresh token for a client on each new sign-in. Only a new sign-in can fix it, so the server sends a rejected refresh token once and never again:

- The stored provider token keeps its access token and loses its refresh token, on every replica that shares the store. Validation accepts the access token until it expires and does not try to refresh it.
- A provider token whose access token has expired as well is deleted.
- Later refresh grants for the user are answered `400 invalid_grant` without a call to the provider. The client has to sign in again.
- A new sign-in of the user stores a new provider token. With a store that keeps one provider token per user (`storage.UserProviderTokenStore`, as the in-tree stores do), the user's other sessions refresh with it again.

A provider that does not answer (a timeout, a network error, status 5xx or 429, or the error code `temporarily_unavailable` or `server_error` whatever the status) has rejected nothing: the stored token is kept and the refresh grant is answered `503` with `Retry-After`.

### Validation Deadline

Bearer validation (the `handler.ValidateToken` middleware, `/userinfo` and `/introspect`) runs under one deadline that covers provider userinfo, forwarded-ID-token and trusted-issuer JWKS fetches, and provider-token refresh for a stored token past expiry. The proactive refresh of a token near expiry runs in the background and does not count against it.

```go
config := &server.Config{
    // Default: server.DefaultTokenValidationTimeout (5s). Zero or negative selects the default.
    TokenValidationTimeout: 3 * time.Second,
}
```

A provider that does not answer within it, or answers 5xx or 429 (or `temporarily_unavailable` or `server_error`), has rejected nothing, so the bearer is answered `503 Service Unavailable` with `Retry-After: 5` (see [Behaviour During a Storage Outage](#behaviour-during-a-storage-outage) for the response shape) instead of `401 invalid_token`. Keep the deadline below the request timeout of the clients in front of the server so they see the 503 and back off. A provider-token refresh that starts during validation finishes in the background after the deadline and stores its result, so a provider that rotates refresh tokens never loses a rotation. Sign-in, the token endpoint and revocation keep the provider's own request timeout.

### Token Lifetimes

Token lifetimes are typically controlled by the identity provider. For server-issued tokens:

```go
config := &server.Config{
    // Authorization code lifetime (default: 10 minutes)
    AuthorizationCodeTTL: 600,
}
```

### Access Token Format (Opaque vs JWT)

The library issues access tokens in one of two formats. Default is opaque; JWT is opt-in.

| Field | Type | Default | Required when | Notes |
|---|---|---|---|---|
| `AccessTokenFormat` | `server.AccessTokenFormat` | `AccessTokenFormatOpaque` | always (use default) | `AccessTokenFormatOpaque` (256-bit random key) or `AccessTokenFormatJWT` (RFC 9068 signed JWT). Empty string is treated as opaque for backward compatibility. Other values rejected at startup. |
| `AccessTokenSigningKey` | `crypto.Signer` | `nil` | JWT mode | `*rsa.PrivateKey` or `*ecdsa.PrivateKey` (P-256 / P-384). Load from a mounted Secret, HSM, or KMS. Never check into source. |
| `AccessTokenSigningKeyID` | `string` | `""` | JWT mode | Stable JWK `kid`. Rotated together with the key on operator changes. |
| `AccessTokenSigningAlgorithm` | `string` | `""` | JWT mode | One of `RS256`, `RS384`, `RS512`, `ES256`, `ES384`. HMAC variants and `none` are rejected by design. Must match the key family. |

**Validation rules** (`Config.Validate()`, run by `server.New`):

- Opaque mode (default): no signing fields are needed; if any are set, they're ignored.
- JWT mode: all three signing fields must be set. `oauthconfig.Setup` fills them when they are not; see [JWT access token signing key](#jwt-access-token-signing-key).
- Algorithm must be in the closed accepted set; HMAC and `none` are rejected.
- Key family must match the algorithm: `RS*` requires `*rsa.PrivateKey`; `ES256` requires P-256; `ES384` requires P-384.

**Example: JWT mode**

```go
key, _ := rsa.GenerateKey(rand.Reader, 4096) // load from secret in production

cfg := &server.Config{
    Issuer:                       "https://auth.example.com",
    ResourceIdentifier:           "https://api.example.com",
    AccessTokenFormat:            server.AccessTokenFormatJWT,
    AccessTokenSigningKey:        key,
    AccessTokenSigningKeyID:      "kid-2026-Q2",
    AccessTokenSigningAlgorithm:  server.SigningAlgorithmRS256,
    AccessTokenTTL:               900, // 15 min — recommended for stateless JWT mode
}
```

**Example: opaque mode (default — same as v1)**

```go
cfg := &server.Config{
    Issuer:             "https://auth.example.com",
    ResourceIdentifier: "https://api.example.com",
    AccessTokenTTL:     3600, // 1 hour — refresh-token rotation provides session control
}
```

For the opaque-vs-JWT trade-off and threat model, see [SECURITY_ARCHITECTURE.md → Access Token Format Modes](../SECURITY_ARCHITECTURE.md#access-token-format-modes).

## Storage Backend

### Operation Deadline

Every operation of the Valkey store runs under a per-operation deadline layered on the request's context, so an unreachable or unresponsive Valkey fails a store call within that budget instead of holding the request for as long as the outage lasts. The same value bounds the client's TCP dial and per-connection write/response wait.

```go
import "github.com/giantswarm/mcp-oauth/storage/valkey"

store, err := valkey.New(valkey.Config{
    Address: "valkey.example.com:6379",
    // Deadline for each store operation, dial and connection wait.
    // Default: storage.DefaultOperationTimeout (3s). Negative values are rejected.
    OperationTimeout: 2 * time.Second,
})
```

The in-memory store performs no I/O and never blocks, so it needs no deadline.

### Authorization Code Retention

A store keeps an authorization code it marked used for `storage.AuthorizationCodeRetention` (10 minutes) past its expiry and the 5 s clock-skew grace; an unused code is removed at expiry. Until then a second presentation of the used code is answered as a reuse and revokes the tokens the code produced (OAuth 2.1 §4.1.2), and an exchange that marked its code used in the code's last second still finds it when it reads it back after storing its tokens.

### Behaviour During a Storage Outage

Stored bearer validation requires an access-token provider mapping and readable metadata with `TokenType: "access"` and an explicit resource audience. Custom stores must implement `storage.TokenMetadataStore` and `storage.TokenMetadataGetter`; both in-tree stores do. An absent mapping, absent metadata or audience, or a different token type is a 401 rejection without a provider call. Metadata alone cannot authenticate a bearer. Provider-token refresh does not extend a recorded local access-token expiry.

The constructor rejects token stores missing either metadata interface. Legacy stores without `UserProviderTokenStore` must also implement `ProviderRefreshLockStore`. Both grants persist required token mappings, metadata, and refresh-family records before consuming the grant; required write failures return a storage error with the grant available for retry. `TrustedAudiences` also lets `ValidateToken` accept forwarded ID tokens; `RequireResourceAccessTokens` restricts it to resource-bound access tokens (see [security.md](./security.md#sso-token-forwarding)).

A store call that fails for a reason other than one of the storage sentinels (record not found, expired, authorization code already used, revoked family, rejected client credentials) means the record's state is unknown. Every request path that depends on such a call answers the failure with:

| | |
|---|---|
| Status | `503 Service Unavailable` |
| Body | a plain-text description (`Content-Type: text/plain`), not an OAuth error response |
| Header | `Retry-After: 5` |

The response carries no `WWW-Authenticate` challenge and no OAuth `error` code: it is not a rejection. RFC 6749 §5.2 and RFC 6750 §3.1 define no error code for an outage (`temporarily_unavailable` is registered for the authorization endpoint only, RFC 6749 §4.1.2.1), so the status and `Retry-After` carry it, as RFC 7009 §2.2.1 does for revocation. A client retries on the 503 status, not on a body field. The paths, and what a storage failure is never answered as on each:

| Path | Store reads that gate it | Never answered as |
|---|---|---|
| Token endpoint, every grant (refresh token, authorization code, token exchange) and the client authentication before it | client lookup and secret check, refresh-token lookup and consumption, shared provider token, refresh lock, authorization-code mark, JWT revocation list and family record | `400 invalid_grant` / `401 invalid_client` — nothing is consumed, rotated or revoked: the refresh token and its family, the authorization code and the subject token are exactly as presented, and the client retries the same request |
| Bearer validation, `handler.ValidateToken` middleware in front of the protected resource (MCP endpoints, `/userinfo`) | for a self-issued JWT the revocation list and family record; for an opaque token the provider token behind it and its audience metadata; for both the token's stored metadata (scopes, session). A forwarded ID token or a trusted-issuer JWT is validated by signature alone and does not read the store | `401 invalid_token` — the client keeps its access token and retries; a 401 would make it discard the token and start a new authorization |
| Token introspection, `/introspect` | the same reads as bearer validation, plus the token's metadata for the requester gate | `200 {"active": false}` — which a resource server reads as a dead token |

In-process callers see the same classification as `server.ErrStorageUnavailable` (match with `errors.Is`) from `RefreshAccessToken`, `ExchangeAuthorizationCode`, `SelfIssuedExchange`, `BrokeredExchange`, `GetClient`, `ValidateClientCredentials`, `ValidateToken`, `ValidateTokenForResource`, `TokenMetadata` and `IntrospectToken`. Every other `ValidateToken` error is a rejection to answer as 401. The audit log records the failure as an authentication failure with reason `transient_storage_error` and the failed operation; the HTTP metric counts the 503 under the endpoint it hit (`token`, `validate_token`, `introspect`).

## Session & Token Lifecycle Callbacks

The server provides three lifecycle callbacks that let consumers react to key events during OAuth session management. All callbacks are **synchronous** -- they execute in the HTTP request goroutine before the response is sent. If your handler performs slow or blocking operations (network calls, database writes), derive a new context with its own deadline and run the work asynchronously.

Register callbacks via functional options on `oauth.NewServer` / `server.New`.

### SessionCreationHandler

Fires when a new session is created during authorization code exchange.

```go
srv, err := oauth.NewServer(provider, store, store, store, cfg, logger,
    oauth.WithSessionCreationHandler(func(ctx context.Context, userID, familyID string, token *oauth2.Token) {
        log.Printf("New session: user=%s session=%s", userID, familyID)
        // Initialize per-session state, establish downstream connections, etc.
    }),
)
```

Requires the token store to implement `storage.RefreshTokenFamilyStore`. A warning is logged at registration if it does not.

### SessionRevocationHandler

Fires when a session is revoked (e.g., on logout or token family revocation).

```go
oauth.WithSessionRevocationHandler(func(ctx context.Context, userID, familyID string) {
    log.Printf("Session revoked: user=%s session=%s", userID, familyID)
    // Tear down per-session state, close downstream connections, etc.
})
```

### TokenRefreshHandler

Fires after a provider token is refreshed, either proactively (near-expiry) or reactively (expired token encountered during validation). This eliminates the need for separate token polling or caching layers in consumers.

```go
oauth.WithTokenRefreshHandler(func(ctx context.Context, userID, familyID string, newToken *oauth2.Token) {
    idToken, _ := newToken.Extra("id_token").(string)
    log.Printf("Token refreshed: user=%s session=%s has_id_token=%v", userID, familyID, idToken != "")
    // Update downstream caches, forward fresh ID tokens, etc.
})
```

The handler always receives a non-empty `userID` and `familyID`. The validation path resolves both from the access token's metadata and drops the event when either is missing, so a token store that does not implement `storage.TokenMetadataGetter` never reaches the handler from that path. A warning is logged at registration for such a store.

### Synchronous Execution

All three handlers run in the request goroutine, except `TokenRefreshHandler` after a proactive refresh, which runs in that refresh's background goroutine. `TokenRefreshHandler` receives a context carrying the request's values without its cancellation or deadline. To avoid increasing response latency:

```go
oauth.WithTokenRefreshHandler(func(ctx context.Context, userID, familyID string, newToken *oauth2.Token) {
    go func() {
        asyncCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        defer cancel()
        updateDownstreamCache(asyncCtx, userID, familyID, newToken)
    }()
})
```

## Client Registration

[MCP 2026-07-28 deprecates Dynamic Client Registration (DCR)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#dynamic-client-registration).
Prefer pre-registration for known clients and [CIMD](./cimd.md) for unfamiliar
clients. DCR remains a compatibility fallback: the registration configuration,
endpoints and discovery advertisement continue to work.
The [specification's deprecated registry](https://modelcontextprotocol.io/specification/2026-07-28/deprecated)
allows removal in the first specification revision released on or after
2027-07-28. This is not a library removal date.

[MCP 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#dynamic-client-registration)
keeps DCR as an optional mechanism without deprecation, and clients written
against it may support only DCR. DCR therefore stays on by default.
`DisableDynamicClientRegistration` (`OAUTH_ENABLE_DYNAMIC_CLIENT_REGISTRATION=false`)
turns it off: `/oauth/register` is not mounted and `registration_endpoint` is left
out of the metadata. Turn it off only when every client is pre-registered or
supports CIMD; with both DCR and `EnableClientIDMetadataDocuments` off the server
logs a warning.

Control dynamic client registration:

```go
config := &server.Config{
    // Require authentication for /oauth/register
    AllowPublicClientRegistration: false,

    // Initial access token (share only with trusted developers)
    InitialAccessToken: os.Getenv("INITIAL_ACCESS_TOKEN"),

    // Accept only loopback redirect URIs (RFC 8252 §7.3) at /oauth/register
    RestrictRegistrationToLoopbackRedirectURIs: true,

    // Limit registrations per IP
    MaxClientsPerIP: 10,

    // Rate limiting
    MaxRegistrationsPerHour:     10,
    RegistrationRateLimitWindow: 3600, // seconds
}
```

### Client Types

**Confidential clients** (server-side apps with secrets):
```bash
curl -X POST https://auth.example.com/oauth/register \
  -H "Authorization: Bearer $REGISTRATION_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "My Web App",
    "redirect_uris": ["https://myapp.com/callback"],
    "token_endpoint_auth_method": "client_secret_basic"
  }'
```

**Public clients** (native/CLI apps, requires `AllowPublicClientRegistration: true`):
```bash
curl -X POST https://auth.example.com/oauth/register \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "My Native App",
    "redirect_uris": ["myapp://callback"],
    "token_endpoint_auth_method": "none"
  }'
```

### Custom Redirect URI Schemes

Support native/mobile apps with custom URI schemes:

```go
config := &server.Config{
    AllowedCustomSchemes: []string{
        "^myapp$",                  // Exact: myapp://
        "^com\\.example\\.",        // Prefix: com.example.*://
        "^[a-z][a-z0-9+.-]*$",      // RFC 3986 (default)
    },
}
```

Dangerous schemes (`javascript`, `data`, `file`) are always blocked.

## Scope Configuration

### Server-Wide Scopes

```go
config := &server.Config{
    // All scopes this server supports
    SupportedScopes: []string{
        "openid",
        "email",
        "profile",
        "mcp:access",
        "files:read",
        "files:write",
        "admin:access",
    },

    // Scopes to advertise in 401 challenges
    DefaultChallengeScopes: []string{"mcp:access"},
}
```

### Endpoint-Specific Scopes

Require specific scopes for different endpoints:

```go
config := &server.Config{
    // Path-based requirements (wildcards supported)
    EndpointScopeRequirements: map[string][]string{
        "/api/files/*":  {"files:read", "files:write"},
        "/api/admin/*":  {"admin:access"},
    },

    // Method + path requirements
    EndpointMethodScopeRequirements: map[string]map[string][]string{
        "/api/files/*": {
            "GET":    {"files:read"},
            "POST":   {"files:write"},
            "DELETE": {"files:delete", "admin:access"},
        },
    },
}
```

### Per-Path Metadata

Different API paths can advertise different requirements:

```go
config := &server.Config{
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
```

See [Discovery Mechanisms](./discovery.md) for more on per-path metadata.

## Next Steps

- [Security Guide](./security.md) - Security features and production checklist
- [Observability](./observability.md) - Metrics and tracing
- [Discovery Mechanisms](./discovery.md) - OAuth discovery configuration
