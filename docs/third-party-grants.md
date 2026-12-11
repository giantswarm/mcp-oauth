# Third-party OAuth grants

When an MCP server calls a third-party API on behalf of a user, it acts as an
OAuth client of the third-party authorization server. The MCP client supplies
credentials for the MCP server. The server obtains and stores separate
credentials for the third-party API, bound to the authenticated user.
[MCP URL mode elicitation for OAuth flows][mcp-elicitation] describes this flow.

`thirdparty.Grants` stores the credentials issued under an authorization grant.
It uses the verified owner's issuer and subject ([RFC 9493 §3.2.3][iss-sub]) and a
local OAuth client registration name as its storage key. Give each registration
a stable name shared by every replica. Use a new name if the authorization
server or its `client_id` changes. The name is also the `client_registration`
field in the grant audit events.

Register providers whose `ValidateToken` can identify the third-party account
at an endpoint intended to receive the access token. GitHub's authenticated
user endpoint supplies the account ID for GitHub App user access tokens.

Use the memory or Valkey backend's `ThirdPartyGrantStore()` accessor and a
purpose-specific key ring. `oauthconfig.NewThirdPartyGrantKeyRingFromEnv` derives
that ring from `OAUTH_ENCRYPTION_KEY` or `OAUTH_ENCRYPTION_KEY_FILE`. Use shared
Valkey storage and the same grant keys across replicas. The
environment loader accepts one root key. For an explicit multi-key ring, derive
each key with `security.ThirdPartyGrantKey` and keep prior keys available while
stored records still require them. New writes use the active key. Reads leave
the record as stored.

`Token` and `TokenSource` return the access token, its type and expiry for use
with the third-party API. A missing grant or the absence of usable credentials
that can be refreshed yields `*AuthorizationRequiredError` with the server's
`ConnectURL`. Temporary provider failures and unreadable encrypted records
return errors and preserve the stored credentials. A definitive OAuth
`invalid_grant` response to a refresh request, or its provider-specific
equivalent, permits deletion of only the record that supplied that refresh
token. The refresh path preserves the previous refresh token when the provider
omits a new one ([RFC 6749 §6][refresh]).

The application owns the connect and redirection endpoints. The connect URL
must verify the same authenticated issuer and subject that requested
authorization. The redirect handler must preserve that binding, verify OAuth
`state` and supply the `code_verifier` from the authorization request's S256 PKCE
challenge ([RFC 7636][pkce]) before calling `ExchangeCode`. Translate
`AuthorizationRequiredError` into the protocol response at the application
boundary. MCP uses URL mode elicitation. A2A uses a task in
`TASK_STATE_AUTH_REQUIRED`, a status message unless the details were negotiated,
and out-of-band credentials by default ([A2A §7.6][a2a-auth]).

Custom `GrantStore` implementations must handle `CompareAndSwap` with a nil
expected value as insert-if-absent. `ExchangeCode` calls the registered provider
once per invocation and retries the conditional persistence of the same
encrypted response. A storage outage can still require a new authorization
code. See [refresh coordination](refresh.md) for locking and write semantics.

[mcp-elicitation]: https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation#url-mode-elicitation-for-oauth-flows
[iss-sub]: https://www.rfc-editor.org/rfc/rfc9493.html#section-3.2.3
[refresh]: https://www.rfc-editor.org/rfc/rfc6749.html#section-6
[pkce]: https://www.rfc-editor.org/rfc/rfc7636.html
[a2a-auth]: https://a2a-protocol.org/latest/specification/#76-in-task-authorization
