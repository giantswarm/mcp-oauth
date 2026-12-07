# Client Management (RFC 7592)

RFC 7592 extends Dynamic Client Registration (RFC 7591) with a per-client management endpoint. Clients that registered dynamically can read, update, or delete their own registration without operator involvement.

An update must include the registered client ID. If `client_secret` is supplied,
it must match the issued secret; empty, null and mismatched values are rejected
without changing metadata or rotating the registration access token. Standard
`scope` strings use RFC 6749 scope tokens separated by single ASCII spaces.
Unknown `client_type` values and public clients requesting secret authentication
are rejected as invalid client metadata.

For inline JWKS validation and key rotation, see [Private key client authentication](private-key-jwt.md). Management uses its separate registration access bearer token for all client authentication methods.

Deleting a registration permanently retires its client ID. Memory and Valkey keep a revocation marker. Every validation of an issued opaque or self-issued JWT access token requires its client to be registered: pre-registered in the configuration, stored, or a Client ID Metadata Document URL that the configuration still accepts and that has no revocation marker. Existing access tokens, refresh requests and further client authentication are refused after deletion; another client's grants remain usable. A storage read failure returns an unavailable response instead of accepting a token or presenting an outage as invalid credentials.

Retired IDs cannot be registered again. Provision a new client for replacement; use metadata updates for signing-key rotation without deleting the client. Valkey stores the compact marker in the client record without an expiry, so replica reconnects do not lose retirement state. Persistence and backup policies must preserve these records: restoring an older snapshot can restore older authorization state. Upgrade all authorization-server replicas before relying on this behavior; old binaries do not check retirement markers.

Custom client stores must implement `storage.ClientRevocationStore` for server-side deletion. A store without that capability cannot complete a deletion that would leave its access tokens valid. This capability does not revoke the shared upstream identity-provider token, which may serve other clients belonging to the same person.

Restoring client records from before a deletion can make previously retired, unexpired self-issued JWTs validate again if their signing keys are retained. After such a rollback, JWT deployments must replace the access-token signing keys or keep protected traffic closed until previously issued tokens have expired. A complete wipe removes the client records, so their tokens are refused.

Token revocation identifies public CIMD clients without fetching metadata, even
on a replica with no cached metadata. Token ownership is checked before mutation;
unknown, already revoked and other-client tokens receive the same HTTP 200 response.
With built-in stores, revoking a refresh token invalidates its family's access
tokens while leaving other families and clients usable.
Family-scoped revocation preserves the shared upstream provider grant. Explicit
broader security operations, such as authorization-code reuse handling, can
revoke that grant and require the user's other clients to sign in again.
The stores fence concurrent family issuance and retain revocation state through
every issued token's acceptance horizon, including configured clock skew.
A storage write failure returns HTTP 503 with `Retry-After`; retry the same
revocation because some writes may already have completed. Unknown, invalid and
other-client tokens retain the RFC 7009 success response for authenticated clients.
Client deletion and rejected use of a deleted client's tokens emit audit reasons
`client_deleted` and `client_revoked`; a token whose client is not registered
emits `client_unknown`.
With audit logging enabled, a successful `PUT` emits the local audit event
`client_updated`. Its `changed` list contains metadata and credential field names
(for example `jwks`, `token_endpoint_auth_signing_alg` or
`registration_access_token`), never their values or hashes. These names describe
the persisted changes for investigation; they are not an OAuth or MCP event schema.

## Snapshot and rollback recovery

After a store rollback, keep authorization endpoints and protected-resource
traffic closed until the current authorization state is independently established
or reset. Restoring an older snapshot can restore deleted clients, revoked tokens,
old signing-key metadata and old registration access tokens.

Audit records are best-effort forensic evidence, not a recovery journal. Storage
writes and audit delivery are separate: a crash, an uncertain write result or a
log-sink failure can leave a committed change without an event. Logs spanning the
whole interval do not prove that every change was recorded. Replaying only client
and family events misses individual `token_revoked` and direct `all_tokens_revoked`
operations; `token_revoked` does not identify the individual token to delete.
`authorization_code_reuse_detected` contains a hashed user ID, and PII redaction
can also hash client IDs. Targeted action requires an independently maintained
mapping to the original identifiers. Do not weaken audit redaction for recovery.

When the post-snapshot state or required identity mappings cannot be established,
stop all old writers and restart every authorization-server replica against a
fresh, empty key prefix. Do not import backed-up clients or token records into it.
Re-provision clients with fresh credentials and require every user to sign in
again. A new prefix does not invalidate self-issued JWTs: remove the old
access-token verification keys from every accepting server, or keep protected
traffic closed until all previously issued tokens have expired, including clock
skew. Reopen traffic only after that prerequisite is satisfied. Registrations
created after the snapshot must register again in either recovery path.

## Enabling

### Valkey revocation index migration

Fresh storage namespaces used exclusively by the new release use a direct family
revocation lookup. Existing namespaces
keep the compatibility lookup until their older revocation records are migrated.
No revoked result is discarded, and storage errors continue to refuse requests.
Drain writers older than v1.17.2 before upgrading, including when no token
families currently exist: a namespace without family records is indexed at
startup.

#### While serving traffic

For standalone Valkey with an unindexed namespace, once no binary built from a
release older than v1.17.2 writes to the key prefix, set
`MigrateFamilyRevocationIndex` in the Valkey `Config` of the OAuth servers.
With Valkey Cluster or Sentinel, the setting does not migrate: the store logs
an error and keeps compatibility lookups. Migrate such a namespace with the
stopped-traffic command and a stable topology. Once a namespace is indexed, the
setting has no effect on any topology.

The migrating replica runs `SCAN`, `EVAL` and `INFO`. Valkey ACLs place `INFO`
in the `@dangerous` category, so a user restricted with `-@dangerous` needs
`+info`; without it, every walk fails and is retried.

```go
store, err := valkey.New(valkey.Config{
    Address:                      address,
    KeyPrefix:                    prefix,
    MigrateFamilyRevocationIndex: true,
})
```

The store keeps serving with compatibility lookups and backfills the index in
the background. Replicas that share the prefix take turns through a lease,
so one walks the namespace at a time. When the walk completes, every replica on
this release switches to indexed lookups within 30 seconds, whether or not it
sets `MigrateFamilyRevocationIndex`. A walk during which the Valkey server
restarts or fails over counts as failed, because `SCAN` only covers every key
within one server run. Failed walks keep compatibility lookups and are retried
after a delay that doubles from 30 seconds up to the ten-minute lease. A walk must finish within the lease. If it exceeds that
deadline, the replica logs an error and stops automatic migration while
continuing to poll for completion by another replica. Disable the setting and
use the stopped-traffic command with a larger `-timeout` for such namespaces.

Releases from v1.17.2 on record a family revocation in the shared marker before
they touch its members, so revocations made during the walk are already
indexed. Older releases do not: a revocation they write to a migrated namespace
is invisible to indexed lookups. Drain them before enabling the setting.
The setting trusts an existing index completion key and does not rebuild it.
After a rollback or snapshot restore involving incompatible writers, stop every
OAuth server replica and other writer, run the stopped-traffic command below, and
restart every OAuth server before restoring traffic. Re-enabling the setting
does not repair an index after incompatible writers have used the namespace.

#### With traffic stopped

Stop every OAuth server replica and every other writer to the key prefix,
including background migration workers, until the command succeeds. Keep Valkey's
topology stable during migration. Build the migration tool from the same
library release that the OAuth servers will use:

```bash
go build -o "$HOME/.cache/tmp/mcp-oauth-migrate-family-revocations" ./cmd/migrate-family-revocations
"$HOME/.cache/tmp/mcp-oauth-migrate-family-revocations" \
  -address "$VALKEY_ADDRESS" -key-prefix "$OAUTH_KEY_PREFIX" \
  -password-file /run/secrets/valkey-password -tls -writers-stopped
```

Use the installation's exact address, key prefix, database (`-db`) and TLS settings.
Omit `-password-file` or `-tls` only when the backend does not use them. The command
reads the password from the file and never prints it. It preserves both key layouts,
extends revocation retention when necessary, and can be retried after a failure.
Do not restore traffic after a failed or interrupted migration.

Restart every OAuth server on the new release after migration, then restore traffic.
Old binaries must not write to a migrated namespace. A rollback or snapshot restore
requires another stopped-traffic migration before the new release resumes serving.
Keep the same precautions for lost client retirement state and JWT signing keys.

Self-issued exchange JWTs without a client binding remain valid until expiry and
cannot be revoked through the client-owned revocation endpoint. Client-bound JWTs
require the matching authenticated client; anonymous or unrelated clients cannot
revoke them.

### Server configuration

```go
&oauth.ServerConfig{
    Issuer:                        "https://example.com",
    EnableClientManagementEndpoint: true,
}
```

When enabled, `RegisterOAuthRoutes` mounts `ServeClientManagement` at `/oauth/register/{client_id}`. Authorization-server metadata includes the local extension `registration_management_endpoint`, which is not a standard discovery field. Clients use their registration response's `registration_client_uri`.

## Registration access token

Each dynamically registered client receives a **registration access token (RAT)** at registration time:

```json
{
  "client_id": "abc123",
  "client_secret": "...",
  "registration_access_token": "rat-<high-entropy-random>",
  "registration_client_uri": "https://example.com/oauth/register/abc123"
}
```

The RAT is initially issued in the registration response and stored only as a hash (`RegistrationAccessTokenHash`). A successful GET echoes the authenticated request's RAT; it cannot recover a lost token. Treat it like a bearer token and store it securely on the client side.

## Current client credentials

Successful GET and PUT responses include the current `client_secret` and
`client_secret_expires_at: 0` for secret authentication methods, as required by
[RFC 7592 Appendix A.1](https://www.rfc-editor.org/rfc/rfc7592.html#appendix-A.1).
The secret does not rotate during metadata reads or updates. Public clients
have neither field. Responses carry `Cache-Control: no-store` and `Pragma: no-cache`.

The credential store keeps a bcrypt hash for authentication and an AES-GCM
encrypted copy for management responses. Its encryption key is derived with
HKDF-SHA256 from the high-entropy RAT, bound to the issuer and client ID. The
store never receives a plaintext secret or the encryption key. PUT reseals the
unchanged secret under the replacement RAT and saves both values atomically.

Hash-only registrations cannot supply a successful GET response until the
current secret is supplied in an authenticated PUT. GET returns `server_error`
(HTTP 500); PUT without that secret returns `invalid_client_metadata` (HTTP 400).
Neither failure changes credentials or metadata. A PUT with the matching
`client_secret` backfills encrypted recovery data without rotating that secret.
If the client lost its secret or RAT, deliberately register a replacement client.

Upgrade all replicas before using management writes. Older replicas can discard
encrypted fields or rotate RATs without resealing credentials. After a rollback,
perform the same explicit backfill when needed. Keep protected traffic closed
when relying on retirement or family-revocation state that older replicas do not enforce.

Custom stores must implement `storage.ClientRegistrationUpdater` for PUT. Its
atomic comparison checks the previous RAT and secret hashes; a concurrent update,
credential replacement or deletion must not be overwritten. A stale PUT returns
HTTP 401 with a Bearer challenge. A storage outage returns HTTP 503 with
`Retry-After`; a failure before the save leaves the old RAT
usable. If the save commits but the response is lost, the replacement RAT may
be unrecoverable: a GET with the old RAT can confirm it still works, but cannot
recover a lost replacement token. Deliberate replacement registration is then required.

## Endpoints

All management requests authenticate with `Authorization: Bearer <registration-access-token>`.

### GET /oauth/register/{client_id}

Returns the current client metadata:

```
GET /oauth/register/abc123
Authorization: Bearer rat-<token>
```

```json
{
  "client_id": "abc123",
  "client_name": "My App",
  "registration_access_token": "rat-<token>",
  "redirect_uris": ["https://app.example.com/callback"],
  "token_endpoint_auth_method": "client_secret_basic",
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "scope": "openid email"
}
```

### PUT /oauth/register/{client_id}

Replaces the client metadata and **rotates the registration access token**. The response includes a new `registration_access_token`; the old one is invalidated immediately.

Send the authenticated `client_id` and complete metadata, including `redirect_uris`. Missing optional metadata resets to its registration default. The same name, scope, key and redirect validation applies as at registration. A client changing to a secret authentication method without an existing secret must register a replacement client.

```
PUT /oauth/register/abc123
Authorization: Bearer rat-<old-token>
Content-Type: application/json

{
  "client_id": "abc123",
  "client_name": "My App v2",
  "redirect_uris": ["https://app.example.com/callback", "https://app.example.com/callback2"]
}
```

Response includes a new `registration_access_token` — store it immediately.

### DELETE /oauth/register/{client_id}

Permanently retires the client ID. Existing access tokens fail validation, and further client authentication and refresh requests are refused.

```
DELETE /oauth/register/abc123
Authorization: Bearer rat-<token>
```

Returns `204 No Content` on success.

## Token rotation

This server rotates the RAT on every successful PUT. Clients must:

1. Send the PUT request.
2. Extract `registration_access_token` from the response.
3. Replace their stored RAT with the new value before making any further management calls.

A race condition where the old RAT is used after a successful PUT will result in `401 Unauthorized`.

## Security considerations

- Management tokens authenticate with the same `Authorization: Bearer` scheme as access tokens, but they are validated separately against the per-client `RegistrationAccessTokenHash` — they are not OAuth access tokens and cannot be used to call protected resources.
- Rate limiting is applied on the management endpoint per client IP, using the same IP rate limiter as the rest of the OAuth endpoints.
- Keep management endpoints behind your ingress auth layer or restrict access by IP if clients should not be able to self-manage.
- The endpoint is opt-in (`EnableClientManagementEndpoint: false` by default) to avoid exposing it unintentionally.
