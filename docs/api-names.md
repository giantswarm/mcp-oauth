# Assertion and preregistration API names

Client authentication assertions and ID-JAG authorization grants are separate credentials. They share atomic replay storage, while retaining separate validation rules and record identities. [RFC 7523 §2](https://www.rfc-editor.org/rfc/rfc7523.html#section-2) defines the two uses of JWT assertions; the [glossary](GLOSSARY.md) defines the terminology used here.

| Deprecated name | Preferred name |
| --- | --- |
| `server.ClientAssertionReplayStore` | `server.AssertionReplayStore` |
| `server.NewMemoryClientAssertionReplayStore` | `server.NewMemoryAssertionReplayStore` |
| `server.WithClientAssertionReplayStore` | `server.WithAssertionReplayStore` |
| `valkey.NewClientAssertionReplayStore` | `valkey.NewAssertionReplayStore` |
| `(*valkey.Store).ClientAssertionReplayStore` | `(*valkey.Store).AssertionReplayStore` |
| `Config.PreRegisteredClientMetadata` | `Config.PreRegisteredClientIDMetadataDocuments` |
| `OAUTH_PRE_REGISTERED_CLIENT_METADATA` | `OAUTH_PRE_REGISTERED_CLIENT_ID_METADATA_DOCUMENTS` |
| `(*security.Encryptor).AccessTokenSigningKey` | `(*security.Encryptor).AccessTokenSigner` |

The deprecated replay type is an alias, and its constructors and option delegate to the preferred APIs. Custom stores exposing the old replay capability remain supported. An explicit replay-store option takes precedence; otherwise, the token store is checked before the client store, preferring the new capability within each store. Valkey keeps the same record namespace so replicas using either API share replay protection.

The old CIMD configuration field and environment variable remain accepted. Supplying both old and new names with nonempty values is an error. Loading the old environment variable still populates the old field. The selected documents follow the same validation, immutable snapshot and client lookup path. Changing configuration requires restarting each replica and does not revoke issued tokens.

`PreRegisteredClientIDMetadataDocuments` supplies pinned documents for URL client identifiers. `PreRegisteredClients` remains the configuration for fixed-ID confidential clients with public JWKS and permitted grants. Neither field name is a protocol parameter. Protocol-defined names such as `private_key_jwt`, `client_assertion`, `assertion` and `grant_types` retain their specified meanings.
