// Package thirdparty lets a server keep a person's third-party grant: the
// tokens the server holds as the OAuth 2.0 client (RFC 6749) of a
// third-party authorization server, such as GitHub. This is the URL mode
// elicitation pattern of MCP 2026-07-28: the server stores the third-party
// tokens bound to the user's identity, and never passes them to the MCP
// client.
//
// A grant belongs to one resource owner and one client: [GrantKey] names the
// owner by its RFC 9493 iss_sub pair, never by a mapped username, which can
// be reassigned. [GrantStore] keeps sealed grants for every replica of a
// server, and the lock that lets one replica at a time refresh a grant,
// since a provider such as GitHub accepts each refresh token once.
package thirdparty
