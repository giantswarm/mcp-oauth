# Identity Assertion JWT Authorization Grants (ID-JAG)

A server can act as the Resource Authorization Server of
[draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06):
a client that holds an Identity Assertion JWT Authorization Grant (ID-JAG) from
a trusted IdP Authorization Server exchanges it for an access token of this
server, without a sign-in of its own. The [MCP Enterprise-Managed Authorization
extension](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/stable/enterprise-managed-authorization/2026-07-28/enterprise-managed-authorization.mdx)
uses this flow.

## Enabling it

List the IdP Authorization Server with `WithIdPAuthorizationServers`. It requires
JWT access tokens (`OAUTH_ACCESS_TOKEN_FORMAT=jwt`; `oauthconfig.Setup` provides the
signing key, see [JWT access token signing key](configuration.md#jwt-access-token-signing-key))
and the authorization server.

```go
server.WithIdPAuthorizationServers([]server.IdPAuthorizationServer{{
    Issuer: "https://dex.example.com",
}})
```

With `oauthconfig`, list it in `OAUTH_IDP_AUTHORIZATION_SERVERS`:

```json
[{"issuer": "https://dex.example.com", "caFile": "/etc/dex/ca.crt"}]
```

Without `JwksURL` (the `jwksURI` configuration key), the server reads `jwks_uri`
from OAuth authorization server metadata (RFC 8414 §3, draft §7.1). On HTTP
404 or 410, it tries the OpenID Connect discovery document (OpenID Connect
Discovery 1.0 §4). The metadata's issuer must match exactly. Valid metadata is
cached for an hour. An ID-JAG names this server's issuer as `aud` and carries
`typ: oauth-id-jag+jwt`, so neither audiences nor typ values are configured.

Trusting an IdP Authorization Server accepts its ID-JAGs only. Its access or ID
tokens are bearer tokens only when the issuer is also in `WithTrustedIssuers`
(`OAUTH_TRUSTED_ISSUERS`).

`TrustedIssuer.IdPAuthorizationServer` (`"idPAuthorizationServer": true` in
`OAUTH_TRUSTED_ISSUERS`) is deprecated: it also accepts the issuer's bearer
tokens. It still works and logs a deprecation warning. When moving the issuer
to `OAUTH_IDP_AUTHORIZATION_SERVERS`, remove the old flag. Keep the unflagged
`OAUTH_TRUSTED_ISSUERS` entry if the server still needs to accept those bearer
tokens. Copy any `subjectClaim` into the new entry to preserve the issued
access token's subject.

The server then accepts `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`
at its token endpoint and advertises it in `grant_types_supported`, with
`authorization_grant_profiles_supported: ["urn:ietf:params:oauth:grant-profile:id-jag"]`
(§7.2). The issuers themselves are not advertised (§9.7).

## The client

This library requires a confidential client whose `grant_types` include
`urn:ietf:params:oauth:grant-type:jwt-bearer`. Dynamic registration does not
grant it. Configure a `private_key_jwt` client in `PreRegisteredClients` or
`OAUTH_PRE_REGISTERED_CLIENTS` with that grant in `grant_types` (see
[pre-registered clients](private-key-jwt.md#pre-registered-clients)), save a client
with `Server.SaveClient`, or, with Client ID Metadata Documents enabled, let the
client publish a [`private_key_jwt` metadata document](cimd.md#private_key_jwt-clients),
fetched or pinned in `PreRegisteredClientIDMetadataDocuments`. Its client ID is the `client_id` the IdP
Authorization Server writes into the ID-JAGs for this server (§5.1).

MCP Enterprise-Managed Authorization §5 lets a client that is not pre-registered
use its Client ID Metadata Document as its client ID "and optionally authenticate
using private_key_jwt". This library makes that authentication mandatory: it
does not accept public clients in ID-JAG Access Token Requests. `Server.GetGrantClient`
is the single place that decides which registrations a grant may resolve.

The Access Token Request carries the ID-JAG as `assertion` and authenticates the
client (§4.4):

```http
POST /oauth/token
Authorization: Basic <client credentials>
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=<ID-JAG>
```

The response is a standard token response without a refresh token (§4.4.2,
§4.4.4). A DPoP proof on the request binds the access token (RFC 9449).

## What the server checks

The request fails with `invalid_grant` unless the ID-JAG:

- carries `typ: oauth-id-jag+jwt` (§3) and is signed by an IdP Authorization
  Server, within its `AllowedClaims` and `Actors`;
- names this server's issuer as its only `aud` (§4.4.1);
- names the authenticated client as `client_id` (§4.4.1);
- carries `sub`, `iat`, `exp` and `jti`, and is not expired;
- carries a `resource` claim whose every identifier exactly matches a resource
  this server governs: its main identifier or a `ResourceMetadataByPath` entry,
  including paths advertised by `oauthconfig.Settings.ProtectedPaths`. The draft
  makes the claim optional and lets the server require it; this server does;
- carries no `cnf`: sender-constrained ID-JAGs (§9.11) are not supported;
- has not been presented before. Each `jti` is accepted once (§4.4.4), through
  the store set with `WithAssertionReplayStore`, which replicas must
  share. Server construction uses the token store's replay capability, then
  the client store's; Valkey supplies it automatically, including through
  `oauthconfig.Setup`. An explicit option takes precedence. Custom stores
  without that capability require an explicit shared replay store for replicas;
  the in-memory fallback protects only one process and holds at most
  `server.DefaultMemoryDPoPReplayCacheMaxEntries` (100000) unexpired entries;
  when it is full, an ID-JAG exchange answers HTTP 503 until entries expire.

The access token's `aud` is the first resource in the claim; all identifiers are
validated before that one-resource subset is selected (§4.4.1). The issued
token's `sub` is the ID-JAG's `sub` by default. Configure `SubjectClaim`
(`subjectClaim` in JSON) if the issuer provides the local subject in a different
verified claim. Mapping from `email` requires `email_verified: true`. All
configured issuers must map to the server's local subject namespace without
collisions (§3.1, §5.2). Its scope is the ID-JAG's
`scope`, bounded by the issuer's `AllowedScopes`, the server's `SupportedScopes`
and the registered client's scopes; `invalid_scope` when nothing
remains. The request may carry a `scope` parameter to narrow that scope (RFC
7521 §4.1): every scope it names must be among the scopes the ID-JAG grants,
otherwise the request fails with `invalid_scope`. An ID-JAG without a `scope`
claim, from an issuer without `AllowedScopes`, grants no scope, so nothing can
be requested with it. An `act` claim is carried over under the existing trusted
issuer actor policy, using RFC 8693 §4.1 semantics. This is a local extension:
ID-JAG draft-06 §9.10 leaves actor delegation to profiles and extensions.
The ID-JAG's `email` is carried only
when the ID-JAG also asserts `email_verified: true`, as for every other token
this server issues.

## Outbound client

`providers/oidc.IDJAGClient` composes the RFC 8693 Token Exchange that obtains the ID-JAG and the RFC 7523 Access Token Request that exchanges it for an access token (`Exchange` runs both, `RequestAccessToken` the second alone; a failure names its leg in `IDJAGError.Stage`). The caller supplies the discovered backend issuer and token endpoint, the RFC 8707 resource, its IdP exchange credentials and an ES256 P-256 `crypto.Signer` for client authentication. `security.Encryptor.ClientAssertionSigningKey(version)` derives one from the token encryption key, so no private key is provisioned:

```go
signer, err := encryptor.ClientAssertionSigningKey(1)
client := oidc.NewIDJAGClient(oidc.TokenExchangeClientOptions{HTTPClient: httpClient})
token, err := client.Exchange(ctx, oidc.IDJAGRequest{
    TokenExchange: oidc.TokenExchangeRequest{
        TokenEndpoint: "https://idp.example.com/token",
        SubjectToken: idToken,
        ConnectorID: "employees",
        ClientID: "application",
        ClientSecret: clientSecret,
    },
    Issuer: "https://authorization.example.com/",
    TokenEndpoint: "https://authorization.example.com/token",
    Resource: "https://api.example.com/mcp",
    ClientID: "application",
    ClientAssertionSigner: signer,
})
```

The assertion's `kid` is the key's RFC 7638 thumbprint unless `ClientAssertionKeyID` names another. `oidc.ClientAssertionPublicJWK(signer)` returns the public key with that `kid`, for the client's registered `jwks` or its Client ID Metadata Document. Each version of the derived key is an independent key: publish version N+1 beside version N before signing with N+1 ([OpenID Connect Core 1.0 §10.1.1](https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys)), so relying servers holding a cached JWKS keep accepting the client during rotation.

The issuance request always sends `resource` and the backend issuer as `audience`. The Access Token Request uses the scopes in the ID-JAG, including any restriction applied by the IdP; it does not resend the original requested scope. Client authentication uses a fresh `client-authentication+jwt` assertion whose `aud` is that exact issuer, including its trailing slash, as required by [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html). The client assertion is distinct from the ID-JAG: the client signs the former and the IdP signs the latter. The IdP grant's `client_id` must identify the client registered at the backend, including any audience-specific client mapping configured at the IdP.

The client follows no token-endpoint redirects, bounds response sizes and exposes `IDJAGError` without response bodies or tokens in its error text. It returns an expiring bearer without a refresh token. The caller owns discovery, source-token refresh, key loading, cache isolation and renewal; another attempt obtains a fresh grant rather than replaying an ID-JAG.

This client implements the single-resource, bearer-token profile of ID-JAG draft-06. Requiring HTTPS resources, positive `expires_in`, ES256 client authentication and no refresh token are client policy restrictions, not universal OAuth requirements. `connector_id` is a Dex extension, not an OAuth or MCP parameter. The returned scope is the authorization server's granted scope; callers must preserve it rather than substitute the requested scope.

## Unsupported server features

- Multi-tenant IdP Authorization Servers: configure only single-tenant issuers,
  where `iss` alone identifies the tenant (§6.1). Grants carrying `tenant` or
  `aud_tenant` are rejected with `invalid_grant` rather than resolving a subject
  without its tenant context. `aud_sub` is not used for subject resolution.
- `authorization_details` (RFC 9396): grants carrying it are rejected with
  `invalid_grant`. No rich authorization policy is implemented.
- `sub_id` (RFC 9493) is not used for subject resolution.
- Sender-constrained ID-JAGs and the `jwt-dpop` grant (§9.11.1).

These are local policy restrictions, not requirements imposed by MCP or OAuth.
Requiring JWT access tokens is an implementation restriction; neither protocol
requires that format. Signing-key derivation is local key management, not an
ID-JAG or MCP mechanism.
The ID-JAG flow does not implement an A2A binding or Agent Card discovery;
an A2A service must advertise its own authentication scheme separately.
