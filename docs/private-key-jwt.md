# Private key client authentication

Confidential clients can authenticate with `private_key_jwt` (RFC 7523 §2.2,
updated by RFC 10070 §4, and OIDC Core §9). The authorization code flow still
requires S256 PKCE. Assertions authenticate the client; they do not grant access
to an MCP resource or replace its access token.

Register with the existing registration bearer token:

```json
{
  "client_name": "gateway",
  "redirect_uris": ["https://gateway.example.com/oauth/callback"],
  "token_endpoint_auth_method": "private_key_jwt",
  "token_endpoint_auth_signing_alg": "ES256",
  "jwks": {
    "keys": [{
      "kty": "EC",
      "crv": "P-256",
      "alg": "ES256",
      "use": "sig",
      "kid": "gateway-2026-01",
      "x": "<base64url public X coordinate, 32 bytes>",
      "y": "<base64url public Y coordinate, 32 bytes>"
    }]
  }
}
```

Replace the redirect URI and public coordinates with the client's values.
For AWS KMS ECC_NIST_P256, these are the coordinates of the public key returned
by GetPublicKey, each encoded as an unsigned 32-byte value without base64 padding.
The private key stays in KMS. No client secret is generated.

ES256 requires EC P-256. RS256 and PS256 require RSA keys of at least 2048 bits.
The signing algorithm must be explicitly pinned per client. Private key
parameters, symmetric keys, unsupported algorithms and `jwks_uri` are rejected.
An optional JWK `alg` must match the pin; `use` must be absent or `sig`, and
`key_ops`, if present, must contain only `verify`.

## Pre-registered clients

A client can instead be registered out of band, from configuration
(`server.Config.PreRegisteredClients`, or `OAUTH_PRE_REGISTERED_CLIENTS` with
`oauthconfig`). Each entry supplies a fixed `client_id` (RFC 6749 §2.2),
the supported subset of RFC 7591 §2 client metadata, and the `token_endpoint_auth_signing_alg`
metadata defined by OpenID Connect Dynamic Client Registration §2:

```json
[{
  "client_id": "gateway",
  "client_name": "Gateway",
  "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
  "token_endpoint_auth_method": "private_key_jwt",
  "token_endpoint_auth_signing_alg": "ES256",
  "jwks": {"keys": [{"kty": "EC", "crv": "P-256", "kid": "gateway-2026-01", "x": "...", "y": "..."}]}
}]
```

- `client_id` is required and is not a URL; Client ID Metadata Documents are
  pinned in `PreRegisteredClientIDMetadataDocuments` instead. This is a local distinction
  between configuration paths, not an OAuth restriction on client identifiers.
- `token_endpoint_auth_method` must be `private_key_jwt`, and `jwks` and
  `token_endpoint_auth_signing_alg` follow the rules above.
- `grant_types` is required: `authorization_code` (with `redirect_uris`),
  `refresh_token`, `urn:ietf:params:oauth:grant-type:token-exchange` or
  `urn:ietf:params:oauth:grant-type:jwt-bearer` for [ID-JAG Access Token Requests](id-jag.md).
  This implementation requires `authorization_code` and `refresh_token` together
  because its authorization-code flow issues refresh tokens. This is local
  policy, not an OAuth requirement. Configured clients cannot use grants absent
  from their `grant_types`, including interactive authorization and refresh.
- `response_types`, when present, may contain only `code` and requires the
  `authorization_code` grant. Other grants have no authorization-endpoint
  response type. `scope`, when present, limits scopes for interactive authorization,
  ID-JAG Access Token Requests and local token exchange. Brokered exchanges use their own
  audience and downstream scope policies (see [token exchange](token-exchange.md)).

Redirect URIs must name a host and must not contain userinfo or a fragment,
including an empty `#` fragment delimiter. HTTPS is required except for loopback
HTTP callbacks. These constraints are checked at startup, without DNS requests.

The server keeps these clients in memory and never writes them to the client
store. Configuration changes take effect at the next start of each replica.
A `client_id` is unique to the authorization server (RFC 6749 §2.2): the server
does not start when the client store registers or has retired a configured
`client_id`, and `Server.SaveClient` and `Server.EnsureConfidentialClient`
refuse one. Deleting a stored registration retires its `client_id`, so a client
moved from the store to the configuration needs a new `client_id`. Removing a client from the configuration deprovisions it (RFC 7592
§2.3): from the next start, its access tokens fail validation, introspection
reports them inactive and its refresh tokens are refused. Resource servers that
verify self-issued JWTs offline accept them until they expire. Configured
clients have no registration access token, so RFC 7592 management does not
apply; rotate keys by publishing old and new keys in the configuration,
switching the client to the new key, then removing the old one.

## Assertions

Send `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`
and `client_assertion=<signed compact JWT>` as form fields to the token endpoint
for both code exchange and refresh. The same authentication works for revocation,
introspection and token exchange, subject to their existing authorization rules.
In an ID-JAG Access Token Request, `assertion` carries the IdP-issued authorization grant
and `client_assertion` carries the client's own authentication JWT. They are
different tokens with different issuers, subjects and validation rules (RFC 7523
§2.1 and §2.2).
Do not send Basic credentials or a client secret alongside an assertion.

Discovery advertises authentication methods and signing algorithms separately
for the token, revocation and introspection endpoints. Client assertion
authentication resolves stored registrations before Client ID Metadata Documents,
including at revocation and introspection. Public CIMD revocation uses the issued
token's client binding. Confidential CIMD clients use inline public keys from
a pinned or fetched [metadata document](cimd.md#private_key_jwt-clients).
Token exchange resolves configured or stored registrations only; it never
discovers CIMD clients.
Revocation verifies token ownership before invalidating a token or its family.

Claims must contain `iss = sub = client_id`, `exp`, `iat` and a unique
nonempty `jti`. An optional form `client_id` must match. The audience is the exact
authorization-server issuer identifier, expressed as a string or a one-element
array. The token endpoint and additional audience values are rejected. No URL
normalization or request-host inference is performed. The same issuer audience
applies at revocation and introspection. New clients should use the protected
`typ` header `client-authentication+jwt`; an absent `typ` alone is not rejected.

Requiring `iat` and enforcing `0 < exp - iat <= 300 seconds` are this server's
local security policy, stricter than the baseline OIDC assertion definition.
Expiry, future issuance and optional `nbf` allow 30 seconds of clock skew.
An assertion can therefore be accepted up to 30 seconds after its expiry.
Each assertion is consumed once across all client-authentication endpoints;
use a fresh assertion for every request and retry.

The signature must use the registered algorithm and a registered key matching
the protected `kid`. If `kid` is absent, exactly one registered key is required.
Keys or URLs in assertion headers never select a verification key.

Invalid body assertions return HTTP 400 `invalid_client`. Failed authentication
through the Authorization header returns HTTP 401 with its scheme's challenge.
Mixing assertions with secret credentials returns HTTP 400 `invalid_request`. Client lookup or replay
storage outages return HTTP 503 with `Retry-After`, without consuming a grant.
Audit events contain a specific failure reason without assertion contents.

## Replay storage and rotation

Server construction uses the token store's replay capability, then the client
store's. Valkey supplies it automatically, including through `oauthconfig.Setup`.
With in-memory storage, the default protects one process only and holds at most
`server.DefaultMemoryDPoPReplayCacheMaxEntries` (100000) unexpired assertions;
when it is full, client authentication with an assertion answers HTTP 503 until
entries expire. Custom stores
without that capability must supply a shared `AssertionReplayStore`
through `WithAssertionReplayStore` when running multiple replicas; an
explicit option takes precedence over storage selection.
`storage/valkey.NewAssertionReplayStore` uses atomic SET NX EX with an
application-supplied prefix. Entries are scoped to client and JTI, retained until
expiry plus skew, with TTL rounded up. Storage failures fail closed and remain
retryable rather than being reported as invalid credentials.

Dynamically registered clients use the RFC 7592 management endpoint and their
registration access bearer token to replace the inline JWKS. Configured clients
update the configuration instead. For rotation, publish old and new keys together with
distinct nonempty `kid` values, switch signing to the new key, then replace the
set with only the new key. Management retains its separate bearer credential.
Failed metadata validation leaves the existing registration unchanged.
