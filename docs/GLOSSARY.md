# OAuth authorization

## Language

**Client authentication assertion**:
A JWT that authenticates a registered client to the authorization server. It is carried in `client_assertion`.
_Avoid_: Authorization grant, access token.

**ID-JAG**:
An Identity Assertion JWT Authorization Grant issued by a trusted IdP Authorization Server, which a client exchanges for an access token at a Resource Authorization Server in an Access Token Request (draft-ietf-oauth-identity-assertion-authz-grant section 4.4). It is carried in `assertion`.
_Avoid_: Client authentication assertion, access token.

**Client ID Metadata Document**:
A document describing an OAuth client whose identifier is the document's URL. A preregistered document is supplied out of band instead of fetched.
_Avoid_: Fixed-ID client registration.

**Preregistered confidential client**:
A confidential client whose identifier, authentication credentials and permitted grants are registered out of band.
_Avoid_: Client ID Metadata Document.
