# OAuth authorization

## Language

**Client authentication assertion**:
A JWT that authenticates a registered client to the authorization server. It is carried in `client_assertion`.
_Avoid_: Authorization grant, access token.

**ID-JAG**:
An Identity Assertion JWT Authorization Grant issued by a trusted IdP Authorization Server, which a client exchanges for an access token at a Resource Authorization Server in an Access Token Request (draft-ietf-oauth-identity-assertion-authz-grant section 4.4). It is carried in `assertion`.
_Avoid_: Client authentication assertion, access token.

**Code exchange**:
Presenting a single-use code with its PKCE code verifier to get what the code stands for: tokens at the token endpoint (RFC 6749 section 3, OAuth 2.1 section 1.3.1) or, for an identity code, the subject that signed in.
_Avoid_: Code redemption.

**Issue**:
What an authorization server or IdP does when it creates a token or an authorization code and gives it to a client (RFC 6749 sections 4.1.2 and 5.1, RFC 8693 section 2.2). A client, or this server acting as one, obtains tokens from another issuer (RFC 6749 section 1.5). Random values this server creates, such as nonces and keys, are generated.
_Avoid_: Mint.

**Refresh token rotation**:
Issuing a new refresh token with every refresh response; the previous refresh token is invalidated (RFC 9700 section 4.14.2).
_Avoid_: Burn.

**Identity code**:
This library's name, not a specification's, for the authorization code `Server.StartIdentityFlow` issues to a return URL on the issuer's origin. It grants nothing: the token endpoint refuses it, and `Server.ExchangeIdentityCode` exchanges it for the subject of the account that signed in.
_Avoid_: Authorization code, ID token.

**Connect URL**:
This library's name, not a specification's, for the link a server hands a person to authorize it at a third-party authorization server: the `url` of a URL mode elicitation, or of an A2A auth-required status. It opens the server's own page (`thirdparty/connect`), which checks who is in the browser before sending them on; it is not the authorization endpoint request.
_Avoid_: Authorization URL (RFC 6749 section 4.1.1, the request to the authorization endpoint), callback, sign-in link.

**Third-party grant**:
The authorization a resource owner gave this server as the OAuth client of a third-party authorization server, such as GitHub. The authorization server keeps the grant (Grant Management for OAuth 2.0, section 1.1); this server keeps the tokens issued under it, sealed and keyed by the resource owner's `iss_sub` (RFC 9493) and the client (`thirdparty.GrantKey`). "Third-party" is MCP's term from URL mode elicitation, where the server stores these tokens bound to the user's identity.
_Avoid_: Authorization grant (RFC 6749 section 1.3, the credential a client exchanges for an access token), connection, connector token, provider token (the token of the identity provider a person signs in with).

**Client ID Metadata Document**:
A document describing an OAuth client whose identifier is the document's URL. A preregistered document is supplied out of band instead of fetched.
_Avoid_: Fixed-ID client registration.

**Preregistered confidential client**:
A confidential client whose identifier, authentication credentials and permitted grants are registered out of band.
_Avoid_: Client ID Metadata Document.
