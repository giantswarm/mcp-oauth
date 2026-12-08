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

**Identity code**:
This library's name, not a specification's, for the authorization code `Server.StartIdentityFlow` issues to a return URL on the issuer's origin. It grants nothing: the token endpoint refuses it, and `Server.ExchangeIdentityCode` exchanges it for the subject of the account that signed in.
_Avoid_: Authorization code, ID token.

**Third-party grant**:
A resource owner's authorization of this server as the OAuth client of another authorization server, such as GitHub, with the tokens it issued. The server holds it, keyed by the resource owner's `iss_sub` (RFC 9493) and the client. The term follows OAuth Grant Management.
_Avoid_: Connection, connector token, authorization grant.

**Client ID Metadata Document**:
A document describing an OAuth client whose identifier is the document's URL. A preregistered document is supplied out of band instead of fetched.
_Avoid_: Fixed-ID client registration.

**Preregistered confidential client**:
A confidential client whose identifier, authentication credentials and permitted grants are registered out of band.
_Avoid_: Client ID Metadata Document.
