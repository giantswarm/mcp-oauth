// Package providers defines the interface for OAuth identity providers and implements
// provider-specific logic for Google, GitHub, Microsoft, and other OAuth/OIDC providers.
package providers

import (
	"context"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

// AuthorizationURLOptions contains optional OIDC parameters for the authorization request.
// These parameters enable advanced authentication flows like silent re-authentication
// and user hints per OpenID Connect Core 1.0 Section 3.1.2.1.
//
// See: https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest
type AuthorizationURLOptions struct {
	// ResolvedScopes is the upstream permission set already shown for consent.
	// Nil asks the provider to resolve its configured defaults.
	ResolvedScopes []string
	// Prompt controls the authentication UX behavior.
	// Common values:
	//   - "none": Silent authentication - no UI displayed. Returns error if login/consent required.
	//   - "login": Force re-authentication even if session exists.
	//   - "consent": Force consent even if previously granted.
	//   - "select_account": Force account selection even if only one account.
	// Multiple values can be space-separated: "login consent"
	Prompt string

	// LoginHint pre-fills the email/username field at the IdP.
	// Useful for re-authentication when the user's identity is already known.
	// Example: "user@example.com"
	LoginHint string

	// MaxAge specifies the maximum authentication age in seconds.
	// If the user's session is older than this, re-authentication is required.
	// A value of 0 is equivalent to prompt=login.
	MaxAge *int

	// ACRValues requests specific authentication context class references.
	// Space-separated string of acr_values.
	// Example: "urn:mace:incommon:iap:silver"
	ACRValues string

	// IDTokenHint is a previously issued ID token passed as a hint about the user's session.
	// Used with prompt=none to identify the user for silent re-authentication.
	IDTokenHint string

	// Nonce is forwarded to the IdP and must be echoed back in the resulting
	// id_token's `nonce` claim.
	Nonce string

	// Extra allows setting additional custom parameters not covered above.
	// These are added as query parameters to the authorization URL.
	Extra map[string]string

	// IdentityOnly asks for the scopes that identify the user and nothing
	// else: none of the provider's default scopes and no offline access, so
	// the provider issues no refresh token. Dex keeps one refresh token per
	// user and client and deletes the previous one when it issues another,
	// so a sign-in that only learns who the user is must not ask for one.
	IdentityOnly bool

	// ConnectorID names the Dex connector to sign in with instead of the
	// provider's configured one; it takes precedence over a connector_id in
	// Extra. Dex encodes the connector in the subject it issues, so a sign-in
	// that must yield a known subject has to use that subject's connector.
	// Providers without connectors ignore it. The caller validates it
	// (oidc.ValidateConnectorID), as Server.StartIdentityFlow does.
	ConnectorID string
}

// AuthorizationScopeResolver exposes the exact scope set a provider requests.
type AuthorizationScopeResolver interface {
	AuthorizationScopes(scopes []string, opts *AuthorizationURLOptions) []string
}

// Provider defines the interface for OAuth identity providers.
// This abstraction allows supporting Google, GitHub, Microsoft, and generic OIDC providers.
// Now uses golang.org/x/oauth2.Token directly instead of custom types.
type Provider interface {
	// Name returns the provider name (e.g., "google", "github", "microsoft")
	Name() string

	// DefaultScopes returns the provider's default scopes used when the client doesn't
	// request specific scopes. These are the scopes configured when the provider was created.
	DefaultScopes() []string

	// AuthorizationURL generates the URL to redirect users for authentication
	// codeChallenge and codeChallengeMethod are for PKCE (pass empty strings to disable)
	// scopes is the list of scopes to request (if empty, provider's default scopes are used)
	// opts contains optional OIDC parameters like prompt, login_hint, max_age (nil for defaults)
	//
	// OAuth 2.1 Security: PKCE is recommended for ALL client types (public and confidential)
	// to protect against Authorization Code Injection attacks. Providers should support PKCE
	// even when using client_secret authentication for defense-in-depth.
	AuthorizationURL(state string, codeChallenge string, codeChallengeMethod string, scopes []string, opts *AuthorizationURLOptions) string

	// ExchangeCode exchanges an authorization code for tokens
	// codeVerifier is for PKCE verification (pass empty string if not using PKCE)
	// Returns standard oauth2.Token
	//
	// OAuth 2.1 Security: PKCE verification provides cryptographic binding between the
	// authorization request and token exchange, preventing code injection even for
	// confidential clients with client_secret.
	ExchangeCode(ctx context.Context, code string, codeVerifier string) (*oauth2.Token, error)

	// ValidateToken validates an access token and returns user information
	ValidateToken(ctx context.Context, accessToken string) (*UserInfo, error)

	// RefreshToken refreshes an expired token using a refresh token
	// Returns standard oauth2.Token
	RefreshToken(ctx context.Context, refreshToken string) (*oauth2.Token, error)

	// RevokeToken revokes a token at the provider
	RevokeToken(ctx context.Context, token string) error

	// HealthCheck verifies that the provider is reachable and functioning correctly.
	// This is useful for readiness/liveness probes and startup validation.
	// Returns nil if the provider is healthy, or an error describing the issue.
	//
	// SECURITY WARNING: Do not expose error messages from this method to untrusted clients.
	// Error details may contain information about provider state (HTTP status codes, network errors)
	// that could be used for reconnaissance. Use this for internal monitoring only.
	HealthCheck(ctx context.Context) error
}

// JWKSProvider is an optional interface for providers that support JWKS-based
// JWT validation. This enables SSO token forwarding where ID tokens from
// upstream servers are validated via JWKS signature verification.
//
// Providers that don't support JWKS validation can omit this interface.
// The server will fall back to userinfo endpoint validation in that case.
type JWKSProvider interface {
	Provider

	// JWKSURI returns the JWKS (JSON Web Key Set) URI for this provider.
	// This is used to fetch public keys for JWT signature verification.
	// Returns empty string if JWKS is not available.
	JWKSURI(ctx context.Context) (string, error)

	// IssuerURL returns the issuer URL for this provider.
	// This is used for JWT issuer validation.
	IssuerURL() string
}

// TokenSource indicates how the user was authenticated.
type TokenSource string

const (
	// TokenSourceOAuth indicates the user was authenticated via normal OAuth flow.
	// The server issued the token and the provider's ID token is stored in the token store.
	TokenSourceOAuth TokenSource = "oauth"

	// TokenSourceSSO indicates the user was authenticated via SSO token forwarding.
	// The Bearer token IS the ID token forwarded from a trusted upstream service.
	// There is no entry in the token store because the server didn't issue the token.
	TokenSourceSSO TokenSource = "sso"

	// TokenSourceJWT indicates the user was authenticated via a self-issued
	// JWT access token (RFC 9068). The Bearer token IS a JWT signed by this
	// server's own access-token signing key, with claims (sub, email,
	// groups, etc.) carried in the bearer itself rather than looked up
	// from a token store.
	//
	// Unlike TokenSourceSSO, the JWT was issued by this server, not by an
	// upstream IdP — its signature verifies against this server's published
	// JWKS. Unlike TokenSourceOAuth, there is no entry in the TokenStore
	// keyed by the bearer (the bearer is not a database key).
	//
	// Downstream consumers must NOT pass a TokenSourceJWT bearer to a
	// resource server that expects an upstream-IdP-signed id_token (e.g.
	// the Kubernetes API authenticated against the upstream OIDC issuer).
	// For those flows, fetch the upstream id_token by another path (e.g.
	// the configured TokenRefreshHandler cache).
	TokenSourceJWT TokenSource = "jwt"

	// TokenSourceTrustedIssuer indicates a Bearer JWT validated against a
	// WithTrustedIssuers entry: a token issued by an external IdP (e.g. a
	// Kubernetes cluster's SA issuer, or a broker STS) whose JWKS is configured
	// explicitly. Its audience is the broker/STS, not the downstream resource
	// server, so it must be impersonated or exchanged rather than passed
	// through. Use UserInfo.Issuer to identify the originating issuer. When the
	// token carries an RFC 8693 §4.1 act claim it is a delegated identity
	// (on-behalf-of); IsOBO() reports that case.
	TokenSourceTrustedIssuer TokenSource = "trusted-issuer"
)

// UserInfo represents user information from a provider.
type UserInfo struct {
	// ID is the account's identifier at its issuer: the sub claim for an
	// OpenID Provider or a trusted issuer (OpenID Connect Core 5.7, RFC 7519),
	// the numeric user ID for GitHub. With Issuer it identifies one account
	// and is never reassigned; key stored state on that pair.
	ID string

	// Username is the name this server knows the user by: the value of the
	// claim a trusted issuer's SubjectClaim selects, such as a verified
	// email, and ID otherwise. Tokens this server issues by token exchange
	// carry it as sub (RFC 8693). An email can be reassigned, so it does not
	// replace Issuer and ID as the key of stored state.
	Username string

	// Email is the user's email address
	Email string

	// EmailVerified indicates if the email is verified
	EmailVerified bool

	// Name is the user's full name
	Name string

	// GivenName is the user's first name
	GivenName string

	// FamilyName is the user's last name
	FamilyName string

	// Picture is the URL of the user's profile picture
	Picture string

	// Locale is the user's preferred locale
	Locale string

	// Groups contains group memberships from the identity provider.
	// This is populated from the 'groups' claim in OIDC userinfo responses.
	// Providers that don't support groups will leave this empty.
	Groups []string

	// TokenSource indicates how this user was authenticated.
	// This is set to TokenSourceOAuth for normal OAuth flow tokens
	// (where the ID token is stored in the token store) or TokenSourceSSO
	// for SSO-forwarded tokens (where the Bearer token IS the ID token).
	//
	// Downstream servers can use this to determine whether to look up
	// a stored ID token or use the Bearer token directly for downstream
	// authentication (e.g., Kubernetes API authentication).
	//
	// SECURITY: This field is set server-side during token validation and
	// should NOT be trusted if received from external sources (e.g., if
	// UserInfo is deserialized from untrusted input). Always use the server's
	// ValidateToken() method to obtain a trusted UserInfo with correct TokenSource.
	TokenSource TokenSource

	// Issuer is the validated bearer issuer. Locally issued opaque tokens
	// use the authorization server's configured issuer.
	Issuer string

	// ClientID identifies the validated OAuth client. Forwarded ID tokens use
	// azp or their single audience; ambiguous client identity remains empty.
	ClientID string

	// ActorIssuer is the optional iss field of the current actor in the
	// RFC 8693 §4.1 act claim. It is not inferred from the token issuer.
	ActorIssuer string

	// ActorSubject is the sub field of the current actor in the RFC 8693 §4.1
	// act claim, empty when absent. ActorIssuer may be empty independently.
	ActorSubject string

	// ActorChain is the full RFC 8693 §4.1 delegation chain decoded from the
	// act claim, ordered outermost (most recent actor) first; ActorIssuer and
	// ActorSubject mirror its first element. Empty for tokens without
	// delegation. Only the first element, the current actor, may be used for
	// access control; the others are prior actors, informational only
	// (RFC 8693 §4.1).
	ActorChain []oidc.ActorClaim

	// Claims holds every claim of a validated JWT bearer, for claims this
	// type has no field for, such as an identity provider's own. Nil for
	// opaque tokens. Only the bearer's issuer vouches for them, so read them
	// together with Issuer. Set only by token validation; do not modify it.
	Claims map[string]any

	// Scopes is the scope claim of a JWT bearer (RFC 8693 §4.2, RFC 9068
	// §2.2.3): set for TokenSourceJWT, TokenSourceTrustedIssuer and
	// TokenSourceSSO, empty for opaque tokens and when the token carries no
	// scope claim.
	Scopes []string
}

// IsSSO returns true if this user was authenticated via SSO token forwarding.
// When true, the Bearer token IS the ID token and there is no entry in the
// token store (the server didn't issue the token).
//
// Returns false for nil receivers, OAuth tokens, empty TokenSource, and
// unknown/invalid TokenSource values.
//
// Downstream servers should use the Bearer token directly for downstream
// authentication when this returns true, rather than looking up a stored token.
func (u *UserInfo) IsSSO() bool {
	return u != nil && u.TokenSource == TokenSourceSSO
}

// IsOAuth returns true if this user was authenticated via normal OAuth flow.
// When true, the server issued the token and the provider's ID token is
// stored in the token store.
//
// Returns true for nil receivers (safe default) and empty TokenSource
// (backward compatibility with existing code). Returns false for SSO tokens
// and unknown/invalid TokenSource values.
//
// Downstream servers should look up the stored ID token from the token store
// when this returns true.
func (u *UserInfo) IsOAuth() bool {
	return u == nil || u.TokenSource == TokenSourceOAuth || u.TokenSource == ""
}

// IsJWT returns true if this user was authenticated via a self-issued JWT
// access token (RFC 9068). When true, the Bearer is a JWT signed by this
// server's own access-token signing key — not the upstream IdP's — and
// there is no entry in the TokenStore keyed by the bearer.
//
// Returns false for nil receivers, OAuth tokens, SSO tokens, empty
// TokenSource, and unknown/invalid TokenSource values.
//
// Downstream consumers MUST NOT pass a TokenSourceJWT bearer to resource
// servers expecting an upstream-IdP-signed id_token (e.g. Kubernetes
// authenticated against the upstream OIDC issuer). The JWT is signed by
// this OAuth server, not the upstream.
func (u *UserInfo) IsJWT() bool {
	return u != nil && u.TokenSource == TokenSourceJWT
}

// IsExternalIssuer returns true if this user was authenticated via a Bearer
// JWT validated against a WithTrustedIssuers entry — i.e. the token was
// issued by an external IdP, not by this server's own Dex/OAuth flow.
//
// Returns false for nil receivers, OAuth tokens, SSO tokens, JWT tokens,
// empty TokenSource, and unknown/invalid TokenSource values.
//
// Downstream servers that receive an external-issuer token MUST NOT pass
// it directly as a Bearer to a resource server (e.g. kube-apiserver) whose
// audience differs from the token's aud claim. Use an impersonation or
// token-exchange path instead. Check UserInfo.Issuer to identify the
// originating cluster/IdP.
func (u *UserInfo) IsExternalIssuer() bool {
	return u != nil && u.TokenSource == TokenSourceTrustedIssuer
}

// IsOBO reports whether the validated identity carries an RFC 8693 actor.
// UserInfo.ID is the subject; ActorChain and the actor fields describe the
// acting party independently of the token's authentication source.
func (u *UserInfo) IsOBO() bool {
	return u != nil && (len(u.ActorChain) != 0 || u.ActorIssuer != "" || u.ActorSubject != "")
}
