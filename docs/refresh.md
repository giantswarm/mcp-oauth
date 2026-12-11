# Refresh coordination

`internal/refresh` coordinates refresh requests for tokens held by an OAuth
client. The server uses it for provider tokens in both storage layouts.
The third-party grant package uses the same coordinator, with the sealed
record as its version. Memory and Valkey expose these records through their
existing backend instances.

## Protocol semantics

[RFC 6749 section 6](https://www.rfc-editor.org/rfc/rfc6749.html#section-6)
defines the refresh request. An authorization server may return a replacement
refresh token; the client must discard the old refresh token and use the new
one. When the response omits a refresh token, the provider adapter retains the
previous one. The coordinator does not construct token requests or implement
client authentication; those remain the provider's responsibility.

[RFC 9700 section 4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2)
describes refresh token rotation and replay detection. Under that mechanism,
reuse of an invalidated refresh token leads to revocation of the active refresh
token. Do not assume every authorization server implements replay detection.
Coordinate callers that share the same stored token entry; a client registration
can hold many independent entries, each with its own refresh token.

An MCP server can also act as the OAuth client of a third-party service.
[MCP URL mode elicitation](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation#url-mode-elicitation-for-oauth-flows)
requires it to manage the third-party tokens separately from the credentials
used by the MCP client. Refresh coordination does not implement elicitation,
MCP authorization, A2A task states, or token passthrough.

## Internal interfaces and names

These names describe implementation behavior.

| Name | Behavior |
| --- | --- |
| `Coordinator.Token(ctx, key, observed)` | Returns a stored value accepted by `Usable`, or refreshes and saves it |
| `Store.Load` | Reads the entry and its opaque version. An empty version denotes an absent entry |
| `Store.CompareAndSwap` / `Store.CompareAndDelete` | Conditionally writes or deletes the expected version. A write conflict returns the current entry and its version |
| `Locker.Acquire` / `Locker.Release` | Acquires an expiring lock and releases it only if the acquisition value still matches |
| `Coordinator.Update` | Computes a replacement under the refresh lock and recomputes it from the current entry after a version conflict |
| `Coordinator.Replace` | Obtains a replacement once under the refresh lock and retries only the conditional storage write |
| `Coordinator.Delete` | Runs an optional provider operation under the refresh lock and conditionally deletes the version it used |
| `Coordinator.AcquireLock` | Lets login writes on compatibility stores use the refresh lock |
| `Usable` | Decides whether the stored value is acceptable relative to the caller's observation |
| `IsRetryableWriteError` | Selects write errors eligible for another conditional write within the deadline |
| `WaitTimeout` | Bounds each caller's wait and, separately, the detached refresh-and-save work |
| `LockTTL` | Bounds the lifetime of an acquired lock |
| `PollInterval` | Sets how often waiting callers check the lock and stored value |

`Token` follows the meaning of
[`oauth2.TokenSource.Token`](https://pkg.go.dev/golang.org/x/oauth2#TokenSource):
return a token, refreshing when needed. This helper also takes a context and
entry key, so it does not itself implement `oauth2.TokenSource`. Keys must have
stable, unique `String` values. A key's `LogValue` must hide any personal data
or credentials exposed by `String`.

## Concurrency and failure limits

- Callers using a coordinator instance share in-flight work per key through
  `singleflight`.
  Replicas serialize through the same `Locker`, then re-read the store so
  they can adopt an already refreshed value. Without a `Locker`, coordination
  is limited to one coordinator instance.
- Cancellation observed before refresh prevents starting it. Refresh and save
  then use a detached, bounded context. A cancelled caller
  stops waiting; surviving callers can still receive the stored result.
- The refresh-and-save deadline is the earlier of `WaitTimeout` after starting
  the refresh and 90% of `LockTTL` after starting acquisition. Acquisition and
  load latency consume that lock budget. `New` requires `LockTTL` to exceed
  `WaitTimeout`. Release uses its own bounded, detached context.
- After a successful refresh response, temporary storage failures can retry
  the conditional write with bounded backoff. Each attempt uses the original
  version. A concurrent write wins, including a write whose acknowledgement
  was lost. Deletion observed by the conditional write leaves the entry absent.
- Context deadlines are cooperative. They cannot stop a stalled process or
  guarantee that an authorization server stops processing a sent request.
  A lost response or failed save can leave the client with an invalidated
  refresh token. There is no exactly-once or durable-persistence guarantee.
- Shared provider tokens in memory and Valkey use atomic conditional writes.
  Login merges and provider revocation use the same refresh lock. With a
  versioned backend, lock contention leaves the entry intact. A login that
  received a new refresh token returns a temporary storage error if it
  cannot persist it.
- The legacy and custom-store compatibility adapter uses a digest of the
  stored token and compares it before a separate backend write. A writer
  outside the lock or a holder that outlives it can interleave between those
  operations. Legacy token-pair associations are local to the server
  instance. Shared-entry stores can implement
  `storage.ProviderRefreshLockStore` and
  `storage.VersionedUserProviderTokenStore` for cross-replica coordination.

`thirdparty.Grants` takes the store's `ThirdPartyGrantStore()` accessor and
a purpose-specific `security.KeyRing`. Use `security.ThirdPartyGrantKey`
to derive its key from the server's encryption key. The browser handler
must verify the grant owner and OAuth state before calling `ExchangeCode`.
`Token` and `TokenSource` return only the access credentials. `Revoke`
requires provider grant revocation support and reports provider confirmation
and local cleanup failures separately.

Provider error classification, revocation, storage encryption, and audit events
remain with their respective adapters. This helper neither deletes tokens nor
retries a failed refresh request automatically.
