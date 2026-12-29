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

A server built with `oauthconfig.Setup` passes `Runtime.ThirdPartyGrantStore()`
to `thirdparty.NewGrants`. Its grants then share the token storage's Valkey
client, ACL user and key prefix, so a server needs one Valkey user, limited to
its own key prefix. Without `oauthconfig`, use the memory or Valkey backend's
`ThirdPartyGrantStore()` accessor. Either way, pair it with a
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

## Connect flow

`thirdparty/connect` serves the browser side, so a server does not write its
own. Build the flow with the server's own issuer (`Config.Issuer`): it serves
each client registration below it, so every server lays the flow out the same
way:

| Path | What it is |
|---|---|
| `<issuer>/connect/<registration>` | the connect URL |
| `<issuer>/connect/<registration>/callback` | the registration's redirection endpoint ([RFC 6749 §3.1.2][redirection]) |

`oauthconfig.Runtime.RegisterThirdPartyGrants` does all of this in one call
on the runtime's issuer, identity and token storage, with the key rings from
`OAUTH_ENCRYPTION_KEY`. The connect flow signs the person in at the server's
own authorization server, so it refuses a runtime with the authorization
server off (`server.ErrAuthorizationServerDisabled`):

```go
githubClient, err := oauthconfig.NewGitHubAppClient(oauthconfig.GitHubAppClientSettings{
	Name: "github", ClientID: id, ClientSecretFile: secretFile, HTTPClient: githubHTTP,
})
if err != nil {
	return err
}
grants, err := runtime.RegisterThirdPartyGrants(mux, oauthconfig.ThirdPartyGrantsSettings{
	ResourceName: "toolchain-manager",
	Clients: []oauthconfig.ThirdPartyClient{githubClient},
})
```

`runtime.UserGrant(grants, "github")` is the authenticated user's grant. The
string is the local registration name. `Token(ctx)` returns the user's access
token and `TokenRejected(ctx, accessToken)` answers the third party refusing it.
Both refuse a request without a validated user (`thirdparty.ErrUnverifiedCaller`)
and an agent acting for one (`thirdparty.ErrDelegatedCaller`).
`runtime.UserGrantKey(ctx, "github")` resolves the key alone.
A GitLab instance, self-managed or gitlab.com, is a client of its own. Register
an application there with the `read_api` scope and the registration's redirection
endpoint as its callback URL:

```go
gitlabClient, err := oauthconfig.NewGitLabClient(oauthconfig.GitLabClientSettings{
	Name: "gitlab", DisplayName: "GitLab", URL: "https://gitlab.example.com",
	ClientID: id, ClientSecretFile: secretFile, HTTPClient: gitlabHTTP,
})
```

A server with several instances names each registration differently. For an
instance with a private certificate authority, pass an `HTTPClient` that trusts
it: `oidc.NewDefaultDialHTTPClient` with the pool of `oauthconfig.LoadRootCAs`.
GitLab's access tokens expire after two hours and its refresh tokens work once;
`Grants` refreshes and stores the new pair.

GitHub App permissions come from its registration. An OAuth App uses its own
provider configuration and scopes through `ThirdPartyClient.NewProvider`.

Register each client's redirection endpoint at the third party, such as a
GitHub App's callback URL. Wired by hand, create the flow first, build each
provider with `Flow.RedirectURL` of its registration, create `Grants` with
`ConnectURL: flow.URL`, then mount the flow with `Flow.Handle(mux, grants)`.
A path for a registration `Grants` does not have is `404`.

1. `connect.Flow.URL` is the `ConnectURL` builder of `GrantsConfig`. It
   returns the registration's connect URL with a link carrying the owner and
   client registration, sealed and valid for `Config.LinkTTL` (10 minutes by
   default).
2. The connect URL opens only links for its own registration. It starts this
   server's identity sign-in (`Server.StartIdentityFlow`, restricted to the
   owner's Dex connector) and, on return, refuses anyone but the link's owner
   (audited as `connect_owner_mismatch`).
3. The owner confirms on a `pagekit` confirmation page that names the third
   party and this server (`Config.ResourceName`, the `resource_name` of
   [RFC 9728 §2][resource-name]): "Connect GitHub to skill-manager?". The
   identity sign-in and the third party's own consent can both pass without
   a prompt, so this page is where the person shows they started the flow.
   Cancel connects nothing (`connect_cancelled`).
4. Continue sends the browser to the third-party authorization server with a
   new `state` and an S256 PKCE challenge ([RFC 7636][pkce]).
5. The redirection endpoint checks `state`, then refuses a response that
   arrives at another registration's endpoint: one redirection endpoint per
   authorization server is the mix-up defense of
   [RFC 9700 §4.4.2][mix-up]. It also refuses a response whose `iss` does
   not match the authorization server's metadata, which the provider reports
   through `providers.AuthorizationServerMetadataProvider`
   ([RFC 9207 §2.4][iss]): a present `iss` must be its `issuer`, and one whose
   metadata sets `authorization_response_iss_parameter_supported`, such as
   github.com's, must send it. The deprecated `ClientRegistration.Issuer`
   still stands in for that metadata, for a provider that does not report it.
   Both checks run before the response's `error` or `code`
   is read. It then calls `ExchangeCode` with the verifier.
6. Once the grant is saved, `Config.OnGrantSaved` is called with its key,
   so the server can resume what waits on it. Under MCP 2025-11-25 that is
   `notifications/elicitation/complete` for each URL mode elicitation it
   returned for the key ([completion notifications][elicitation-complete]);
   under MCP 2026-07-28, which dropped that notification, a retried request
   that blocks until the interaction completes ([URL mode flow][url-mode-flow]).
   An A2A server continues the tasks it moved to `TASK_STATE_AUTH_REQUIRED`
   ([A2A §7.6.1][a2a-auth-agent]). It runs on the replica that serves the
   redirection endpoint, which need not hold the client's session or request.
   A cancelled or failed flow calls nothing.

Each step keeps its state in a sealed, per-state `__Host-` cookie (HttpOnly,
SameSite=Lax, 10 minutes), so any replica can serve any step. The link and
both cookies are sealed with one key, each with its own additional data, so a
value sealed for one use does not open as another:
`oauthconfig.NewThirdPartyConnectKeyRingFromEnv` derives it from the server's
encryption key. The connect URLs are on the origin of the server's own
issuer, which the identity sign-in returns to.

`Config.URL`, `Flow.Handler` and `Flow.RedirectionHandler` are deprecated:
they serve one connect URL for every registration and leave each redirection
endpoint to the caller, without the per-registration check. `New` refuses a
`Config.URL` whose path does not start with `/`.

`Grants.Revoke` ends a grant: it asks the provider to revoke the whole grant
where it can (GitHub's `RevokeGrant`, after refreshing an expired access
token, which names the grant), otherwise the refresh token, whose revocation
also invalidates the grant's access tokens ([RFC 7009 §2.1][revocation]), or
the access token when there is none. It then deletes the stored credentials
(`grant_revoked`). When the provider refuses
or cannot be reached the credentials stay stored and the call can be retried.

`Grants.DeleteInvalid` answers the resource server rejecting a grant's
access token with `invalid_token` ([RFC 6750 §3.1][invalid-token], `401`), as
after the person revoked the authorization at the provider: it deletes the
stored grant while it still holds that access token (`grant_deleted`), so the
next `Token` returns `AuthorizationRequiredError`. A grant refreshed or saved
since the token was read is kept, so a late `invalid_token` never deletes the
grant that replaced it. It does not call the provider, which needs a valid
token to revoke a grant.

`Grants.TokenRejected` is `DeleteInvalid` followed by the answer the caller
gives: an `AuthorizationRequiredError` with a new connect URL, so the person
is asked to authorize this server again.

A server that serves its own connect flow sets `ConnectURL` itself. Its
connect URL must verify the same authenticated issuer and subject that
requested authorization, and its redirection endpoint must preserve that
binding, verify `state` and supply the S256 `code_verifier` before calling
`ExchangeCode`.

Translate `AuthorizationRequiredError` into the protocol response at the
application boundary: match it with `errors.As` and pass `ConnectURL` on. MCP
uses URL mode elicitation (mcp-toolkit `urlelicitation`, with
`URLParams.URL` set to `ConnectURL`). A2A uses a task in
`TASK_STATE_AUTH_REQUIRED`, a status message unless the details were
negotiated, and out-of-band credentials by default ([A2A §7.6][a2a-auth]).

Custom `GrantStore` implementations must handle `CompareAndSwap` with a nil
expected value as insert-if-absent. `ExchangeCode` calls the registered provider
once per invocation and retries the conditional persistence of the same
encrypted response. A storage outage can still require a new authorization
code. See [refresh coordination](refresh.md) for locking and write semantics.

[mcp-elicitation]: https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation#url-mode-elicitation-for-oauth-flows
[iss-sub]: https://www.rfc-editor.org/rfc/rfc9493.html#section-3.2.3
[invalid-token]: https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1
[refresh]: https://www.rfc-editor.org/rfc/rfc6749.html#section-6
[pkce]: https://www.rfc-editor.org/rfc/rfc7636.html
[redirection]: https://www.rfc-editor.org/rfc/rfc6749.html#section-3.1.2
[mix-up]: https://www.rfc-editor.org/rfc/rfc9700.html#section-4.4.2
[iss]: https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4
[revocation]: https://www.rfc-editor.org/rfc/rfc7009.html#section-2.1
[resource-name]: https://www.rfc-editor.org/rfc/rfc9728.html#section-2
[a2a-auth]: https://a2a-protocol.org/latest/specification/#76-in-task-authorization
[a2a-auth-agent]: https://a2a-protocol.org/latest/specification/#761-in-task-authorization-agent-responsibilities
[elicitation-complete]: https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation#completion-notifications-for-url-mode-elicitation
[url-mode-flow]: https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation#url-mode-flow
