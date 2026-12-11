// Package storage defines interfaces for persisting OAuth tokens, clients, and authorization flows.
// It supports various backend implementations including in-memory, Redis, and databases.
package storage

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/security"
)

// Client type constants used for ClientType field comparisons.
// Use these instead of bare string literals to avoid silent drift across backends.
const (
	ClientTypePublic       = "public"
	ClientTypeConfidential = "confidential"
)

// DummyBcryptHash is a pre-computed bcrypt hash used for timing attack mitigation.
// This hash (bcrypt hash of "test") ensures we always perform a bcrypt comparison
// even if a client doesn't exist, preventing timing-based client enumeration attacks.
// Note: Using a constant dummy hash is intentional - the timing attack mitigation
// comes from always performing the bcrypt comparison, not from the hash value.
const DummyBcryptHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

// Backend identifiers for the in-tree storage implementations. These are the
// canonical strings emitted as the `storage.backend` OTEL span attribute and
// are exported so consumers can dispatch on a configured backend name without
// re-declaring the same literals (e.g. cmd-line flag parsing, factory funcs).
const (
	BackendMemory = "memory"
	BackendValkey = "valkey"
)

// Common error message strings used across storage implementations.
// These ensure consistent error messages and reduce code duplication.
const (
	// ErrMsgProviderStateRequired is the error message when provider state is missing.
	ErrMsgProviderStateRequired = "provider state is required"

	// ErrMsgInvalidAuthorizationState is the error message for invalid authorization state.
	ErrMsgInvalidAuthorizationState = "invalid authorization state"

	// ErrMsgRefreshTokenNotFoundOrUsed is the error message for refresh token not found or already used.
	ErrMsgRefreshTokenNotFoundOrUsed = "refresh token not found or already used"
)

// Storage error types for distinguishing between different failure modes.
// These allow callers to differentiate between "not found" errors (which may indicate
// reuse in refresh token scenarios) and transient errors (which should not trigger
// security responses).
var (
	// ErrTokenNotFound indicates the token does not exist in storage.
	// In refresh token scenarios, this may indicate the token was already rotated,
	// potentially signaling a reuse attempt if family metadata exists.
	ErrTokenNotFound = errors.New("token not found")

	// ErrTokenExpired indicates the token exists but has expired.
	// Expired tokens should be rejected without triggering reuse detection.
	ErrTokenExpired = errors.New("token expired")

	// ErrClientNotFound indicates the client does not exist in storage.
	ErrClientNotFound = errors.New("client not found")

	// ErrAuthorizationCodeNotFound indicates the authorization code does not exist.
	ErrAuthorizationCodeNotFound = errors.New("authorization code not found")

	// ErrAuthorizationCodeUsed indicates the authorization code has already been used.
	// This is a security event that should trigger token revocation per OAuth 2.1.
	ErrAuthorizationCodeUsed = errors.New("authorization code already used")

	// ErrAuthorizationStateNotFound indicates the authorization state does not exist.
	ErrAuthorizationStateNotFound = errors.New("authorization state not found")

	// ErrUserInfoNotFound indicates the user info does not exist in storage.
	ErrUserInfoNotFound = errors.New("user info not found")

	// ErrRefreshTokenFamilyNotFound indicates the refresh token family does not exist.
	// This is normal for tokens created before family tracking was enabled.
	ErrRefreshTokenFamilyNotFound = errors.New("refresh token family not found")

	// ErrRefreshTokenFamilyRevoked indicates the family exists but every
	// member is revoked. Distinct from ErrRefreshTokenFamilyNotFound so
	// callers can produce a better error message — "session was revoked"
	// vs "no such session". The two states converge to NotFound after the
	// revoked-family retention period elapses and the entries are wiped.
	ErrRefreshTokenFamilyRevoked = errors.New("refresh token family is revoked")

	// ErrClientIPLimitExceeded is returned by CheckIPLimit when the IP has reached
	// the maximum number of registered clients.
	//
	// The wording is deliberately generic ("rate limit exceeded") so the error
	// value never reveals that the client IP is tracked or exposes the per-IP
	// registration counts wherever it is rendered — structured log sinks today,
	// and any future consumer that surfaces it directly. (The registration
	// handler already returns its own fixed client-facing message, not this value.)
	// Callers must match it by identity via errors.Is, never by comparing the
	// message text; diagnostic detail (IP, current/max counts) is preserved only
	// in structured logs at the check site.
	ErrClientIPLimitExceeded = errors.New("rate limit exceeded")

	// ErrInvalidClientCredentials is returned by ClientStore.ValidateClientSecret
	// when the client is unknown or the secret does not match. One message covers
	// both cases so a caller cannot enumerate clients. A failure to reach the
	// store is never reported as this error; see IsTransientError.
	ErrInvalidClientCredentials = errors.New("invalid client credentials")

	// ErrTokenUndecryptable indicates the token record exists but the store's
	// encryption key cannot decrypt it, typically because the key was rotated
	// after the record was written. A retry cannot succeed, so the grant the
	// record backs needs a new sign-in. It is not a transient error; see
	// IsTransientError.
	ErrTokenUndecryptable = errors.New("token cannot be decrypted")
)

// DefaultOperationTimeout is the per-operation deadline a network-backed store
// applies to every call when its configuration does not set one. It is layered
// on the caller's context, so a request that arrives with a shorter deadline
// keeps it, and a backend that is unreachable or unresponsive fails the
// operation within this budget instead of blocking the request for as long as
// the outage lasts. The in-memory store performs no I/O and never blocks, so
// the contract holds there without a timer.
const DefaultOperationTimeout = 3 * time.Second

// AuthorizationCodeRetention is how long a store keeps an authorization code
// it marked used past the code's expiry and clock-skew grace. Until then a second presentation of a
// used code is detected as a reuse and revokes the tokens the code produced
// (OAuth 2.1 §4.1.2), and an exchange that marked its code used in the code's
// last moment still finds it when it reads it back after storing its tokens.
// It must exceed the longest a token exchange can run.
const AuthorizationCodeRetention = 10 * time.Minute

// IsNotFoundError checks if an error indicates a "not found" condition.
// This is useful for distinguishing between missing resources (which may indicate
// security issues like token reuse) and transient errors (which should not).
func IsNotFoundError(err error) bool {
	return errors.Is(err, ErrTokenNotFound) ||
		errors.Is(err, ErrPendingConsentNotFound) ||
		errors.Is(err, ErrClientNotFound) ||
		errors.Is(err, ErrAuthorizationCodeNotFound) ||
		errors.Is(err, ErrAuthorizationStateNotFound) ||
		errors.Is(err, ErrUserInfoNotFound) ||
		errors.Is(err, ErrRefreshTokenFamilyNotFound)
}

// IsExpiredError checks if an error indicates an expired token or code.
func IsExpiredError(err error) bool {
	return errors.Is(err, ErrTokenExpired)
}

// IsCodeReuseError checks if an error indicates authorization code reuse.
func IsCodeReuseError(err error) bool {
	return errors.Is(err, ErrAuthorizationCodeUsed)
}

// IsTransientError reports whether err is a storage failure rather than one of
// the outcomes a store reports through its sentinels: a record that is absent
// (IsNotFoundError), expired (IsExpiredError) or already used
// (IsCodeReuseError), a revoked refresh-token family, a registration limit,
// rejected client credentials, or a record the encryption key cannot decrypt
// (ErrTokenUndecryptable). Everything else — a connection refused, a
// deadline exceeded, a reply that could not be read — means the record's state
// is unknown. Request paths treat such an error as "the store is temporarily
// unavailable": the caller retries, and a token or code is never answered as
// an invalid grant on its account.
func IsTransientError(err error) bool {
	if err == nil {
		return false
	}
	return !IsNotFoundError(err) &&
		!IsExpiredError(err) &&
		!IsCodeReuseError(err) &&
		!errors.Is(err, ErrRefreshTokenFamilyRevoked) &&
		!errors.Is(err, ErrClientIPLimitExceeded) &&
		!errors.Is(err, ErrInvalidClientCredentials) &&
		!errors.Is(err, ErrTokenUndecryptable)
}

// UserInfo holds identity claims for a user as stored by this server.
// Providers map their own types to this struct before calling SaveUserInfo.
type UserInfo struct {
	ID            string
	Email         string
	EmailVerified bool
	Name          string
	GivenName     string
	FamilyName    string
	Picture       string
	Locale        string
	Groups        []string
}

// TokenStore defines the interface for storing and retrieving tokens.
// This allows using in-memory, Redis, database, or other storage backends.
// Now uses golang.org/x/oauth2.Token directly.
// All methods accept context.Context for tracing and cancellation.
type TokenStore interface {
	// SaveToken saves a token for a user
	SaveToken(ctx context.Context, userID string, token *oauth2.Token) error

	// GetToken retrieves a token for a user
	GetToken(ctx context.Context, userID string) (*oauth2.Token, error)

	// DeleteToken removes a token for a user
	DeleteToken(ctx context.Context, userID string) error

	// SaveUserInfo saves user information
	SaveUserInfo(ctx context.Context, userID string, info *UserInfo) error

	// GetUserInfo retrieves user information
	GetUserInfo(ctx context.Context, userID string) (*UserInfo, error)

	// SaveRefreshToken saves a refresh token mapping to user ID with expiry
	SaveRefreshToken(ctx context.Context, refreshToken, userID string, expiresAt time.Time) error

	// GetRefreshTokenInfo retrieves the user ID for a refresh token
	GetRefreshTokenInfo(ctx context.Context, refreshToken string) (string, error)

	// DeleteRefreshToken removes a refresh token
	DeleteRefreshToken(ctx context.Context, refreshToken string) error

	// AtomicGetAndDeleteRefreshToken atomically retrieves and deletes a refresh token.
	// This prevents race conditions in refresh token rotation and reuse detection.
	// Returns the userID, clientID, and provider token if successful, or an error if:
	// - Token not found (may indicate already used/rotated)
	// - Token expired
	// SECURITY: This operation MUST be atomic to prevent concurrent token refresh attacks.
	// SECURITY: Returns clientID for client binding validation per OAuth 2.1 Section 6.
	AtomicGetAndDeleteRefreshToken(ctx context.Context, refreshToken string) (userID string, clientID string, providerToken *oauth2.Token, err error)
}

// TokenMetadataStore stores write-side token metadata used for audit
// (which user / client a token was issued to), audience binding
// (RFC 8707), scope validation (MCP 2025-11-25), and refresh-token-family
// bookkeeping (OAuth 2.1 reuse detection). The whole metadata payload
// travels in a single TokenMetadata struct so adding a new field is a
// single-place change rather than a new interface.
// Stored bearer validation requires both TokenMetadataStore and
// TokenMetadataGetter to distinguish access tokens from refresh tokens.
//
// Revocation does not flow through this interface — opaque tokens are
// revoked via TokenStore.DeleteToken and self-issued JWTs via
// RevokedTokenStore.RevokeJTI. TokenMetadata is the read-side payload
// for bearer-role checks, audience and scope validation, and audit.
type TokenMetadataStore interface {
	// SaveTokenMetadata persists metadata for the given tokenID.
	// Callers are responsible for setting IssuedAt and ExpiresAt;
	// backends persist them without modification.
	SaveTokenMetadata(ctx context.Context, tokenID string, metadata TokenMetadata) error
}

// TokenMetadataGetter provides read access to token metadata.
// Stored bearer validation requires TokenType "access" in addition to the
// provider-token mapping. This interface also supports scopes and introspection.
type TokenMetadataGetter interface {
	GetTokenMetadata(tokenID string) (*TokenMetadata, error)
}

// RefreshTokenFamilyStore tracks a family of refresh tokens for reuse detection (OAuth 2.1).
// This is optional - only implemented by stores that support reuse detection.
// All methods accept context.Context for tracing and cancellation.
type RefreshTokenFamilyStore interface {
	// SaveRefreshTokenWithFamily saves a refresh token with family tracking
	SaveRefreshTokenWithFamily(ctx context.Context, refreshToken, userID, clientID, familyID string, generation int, expiresAt time.Time) error

	// GetRefreshTokenFamily retrieves family metadata for a refresh token
	GetRefreshTokenFamily(ctx context.Context, refreshToken string) (*RefreshTokenFamilyMetadata, error)

	// RevokeRefreshTokenFamily revokes all tokens in a family
	RevokeRefreshTokenFamily(ctx context.Context, familyID string) error
}

// RefreshTokenFamilyByIDStore is an optional extension to
// RefreshTokenFamilyStore that exposes a lookup by family ID. JWT-mode
// access tokens carry family_id in their claims, but they do NOT carry
// the refresh token, so the existing GetRefreshTokenFamily(refreshToken)
// API cannot be reached from a JWT validation hot path. This lookup
// closes that gap.
//
// Implementations must be safe to call concurrently with the rest of the
// storage interface. Memory and Valkey both implement it.
//
// All methods accept context.Context for tracing and cancellation.
type RefreshTokenFamilyByIDStore interface {
	// GetRefreshTokenFamilyByID returns the family metadata for the given
	// family ID. Returns ErrRefreshTokenFamilyNotFound when the family is
	// unknown (also for revoked families that have aged out of retention).
	GetRefreshTokenFamilyByID(ctx context.Context, familyID string) (*RefreshTokenFamilyMetadata, error)
}

// RefreshTokenFamilyRevocationChecker checks family revocation without enumerating tokens.
type RefreshTokenFamilyRevocationChecker interface {
	IsRefreshTokenFamilyRevoked(ctx context.Context, familyID string) (bool, error)
}

// ActiveRefreshTokenByFamilyStore is an optional extension that exposes
// the most recent (highest-generation) non-revoked refresh token for a
// family, looked up by family ID. Required by Server.RefreshSession,
// which otherwise has no way to refresh a session given only the family
// ID — the public refresh-token-grant path needs the refresh token
// itself, which the caller does not have on the in-process refresh path.
//
// The method returns both the refresh token and the owning client ID in
// one call so RefreshSession does not need a second lookup to get the
// client ID for OAuth 2.1 refresh-token client binding validation.
//
// Memory and Valkey both implement this interface. Backends that don't
// will cause Server.RefreshSession to return an error at call time.
type ActiveRefreshTokenByFamilyStore interface {
	// GetActiveRefreshTokenByFamily returns the most recent (highest
	// generation) non-revoked refresh token for the family along with
	// the owning client ID.
	//
	// Returns ErrRefreshTokenFamilyNotFound when no entry for the family
	// exists in storage at all (never created, or aged out of revoked-
	// family retention). Returns ErrRefreshTokenFamilyRevoked when the
	// family exists but every member is revoked — a distinct state so
	// callers can surface "session was revoked" vs "no such session".
	GetActiveRefreshTokenByFamily(ctx context.Context, familyID string) (refreshToken, clientID string, err error)
}

// UserProviderTokenStore is an optional extension implemented by stores that
// keep the upstream provider (IdP) token as a single shared entry per user —
// the one source of truth for that user's provider credential — instead of
// private copies under every access/refresh-token key.
//
// Motivation: providers such as dex rotate refresh tokens on first use.
// Storing a copy of the provider token per issued access/refresh token means
// a user's concurrent sessions each hold a divergent copy of a single-use
// credential — a refresh race by construction, escalated to a full token
// revocation by OAuth 2.1 reuse detection (giantswarm/giantswarm#37164).
// With this extension there is exactly one rotating provider credential per
// user: sessions resolve their token key to the user (SaveProviderTokenRef /
// GetProviderTokenRef) and read the shared entry; a refresh writes the
// rotated token back to that one entry so every sibling session immediately
// sees it.
//
// The shared entry MUST carry the provider's real expiry (callers must not
// inflate it for storage-TTL purposes): later refresh coordination judges
// freshness on it. Backends are responsible for keeping the entry alive
// beyond that expiry while the provider refresh token can still renew it.
//
// This interface is optional and consumed via type assertion (mirroring
// RefreshTokenFamilyStore); stores that do not implement it keep the
// copy-per-token behavior. Memory and Valkey both implement it.
//
// All methods accept context.Context for tracing and cancellation.
type UserProviderTokenStore interface {
	// SaveUserProviderToken writes the user's shared provider-token entry,
	// replacing any previous value. The token's Expiry is the provider's
	// real expiry and is persisted as-is.
	SaveUserProviderToken(ctx context.Context, userID string, token *oauth2.Token) error

	// GetUserProviderToken returns the user's shared provider-token entry.
	// Returns ErrTokenNotFound when no entry exists and ErrTokenExpired when
	// the entry is expired with no refresh token to renew it (an expired
	// entry that still carries a refresh token is returned normally).
	GetUserProviderToken(ctx context.Context, userID string) (*oauth2.Token, error)

	// DeleteUserProviderToken removes the user's shared provider-token entry.
	DeleteUserProviderToken(ctx context.Context, userID string) error

	// SaveProviderTokenRef records that tokenID (an issued access or refresh
	// token) belongs to userID, so readers can resolve token → user → shared
	// provider entry. The reference expires at expiresAt.
	SaveProviderTokenRef(ctx context.Context, tokenID, userID string, expiresAt time.Time) error

	// GetProviderTokenRef resolves tokenID to the owning userID.
	// Returns ErrTokenNotFound when no reference exists (or it expired).
	GetProviderTokenRef(ctx context.Context, tokenID string) (string, error)

	// DeleteProviderTokenRef removes the reference for tokenID. Deleting a
	// missing reference is not an error.
	DeleteProviderTokenRef(ctx context.Context, tokenID string) error

	// AtomicConsumeRefreshToken atomically retrieves and deletes a refresh
	// token, returning its (userID, clientID) binding. It is the unified-
	// layout counterpart of TokenStore.AtomicGetAndDeleteRefreshToken: it
	// does not require (nor return) a provider-token copy stored under the
	// refresh-token key — callers obtain the provider token from the shared
	// entry via GetUserProviderToken. Any reference for the refresh token is
	// deleted as part of the same operation.
	//
	// SECURITY: MUST be atomic — only ONE concurrent request can succeed;
	// the rest receive ErrTokenNotFound. ErrTokenExpired is returned for an
	// expired token. clientID is returned for OAuth 2.1 Section 6 client
	// binding validation.
	AtomicConsumeRefreshToken(ctx context.Context, refreshToken string) (userID string, clientID string, err error)
}

// ProviderRefreshLockStore is an optional extension implemented by stores
// that can coordinate refreshes of the shared per-user provider token (see
// UserProviderTokenStore) with a per-user single-flight lock. When the store
// is shared between processes (Valkey), the lock is cross-pod: at most one
// pod refreshes a user's provider credential per rotation window, so
// concurrent sessions never race a single-use rotating refresh token
// (giantswarm/giantswarm#37164).
//
// The lock is advisory and self-healing: it auto-expires after the ttl given
// at acquisition, so a holder that crashes mid-refresh cannot wedge the
// user's refreshes. Release is owner-only — it takes effect only when the
// caller presents the lockValue returned by its own successful acquire, so a
// slow holder whose lock already expired cannot release a successor's lock.
//
// This interface is optional and consumed via type assertion (mirroring
// RefreshTokenFamilyStore). Memory and Valkey both implement it: Valkey with
// SET NX + a Lua compare-and-delete (the DPoP replay-cache precedent), memory
// with an in-process per-user try-lock (single-process, sufficient there).
//
// All methods accept context.Context for tracing and cancellation.
type ProviderRefreshLockStore interface {
	// AcquireProviderRefreshLock attempts to acquire the per-user provider-
	// refresh lock. On success it returns a random, single-use lockValue and
	// acquired=true; when the lock is currently held by another owner it
	// returns acquired=false with no error. The lock auto-expires after ttl.
	AcquireProviderRefreshLock(ctx context.Context, userID string, ttl time.Duration) (lockValue string, acquired bool, err error)

	// ReleaseProviderRefreshLock releases the lock iff lockValue matches the
	// current holder's value (owner-only release, compare-and-delete).
	// Releasing a missing, expired, or mismatched lock is a silent no-op —
	// the successor's lock must not be disturbed.
	ReleaseProviderRefreshLock(ctx context.Context, userID, lockValue string) error
}

// VersionedUserProviderTokenStore atomically replaces or deletes shared
// provider-token entries. Versions are opaque credentials for the
// comparison and must not be logged. An empty version denotes an absent
// entry and allows compare-and-swap to create it.
type VersionedUserProviderTokenStore interface {
	LoadUserProviderToken(ctx context.Context, userID string) (token *oauth2.Token, version string, err error)
	CompareAndSwapUserProviderToken(ctx context.Context, userID, version string, next *oauth2.Token) (current *oauth2.Token, currentVersion string, swapped bool, err error)
	CompareAndDeleteUserProviderToken(ctx context.Context, userID, version string) (deleted bool, err error)
}

// RefreshTokenFamilyMetadata contains metadata about a token family
type RefreshTokenFamilyMetadata struct {
	FamilyID   string
	UserID     string
	ClientID   string
	Generation int
	IssuedAt   time.Time
	Revoked    bool
	RevokedAt  time.Time // When this family was revoked (for forensics and cleanup)
}

// RevokedTokenStore tracks revoked self-issued JWT access tokens by jti.
//
// Self-issued JWTs (server.AccessTokenFormatJWT mode) are stateless: the
// bearer carries every claim a resource server needs to validate it
// locally. RFC 7009 token revocation must still take effect, however, so
// the issuing server keeps a denylist of revoked jti values with their
// original exp timestamps. Validation consults the denylist and rejects
// matches; entries auto-expire at exp so the list stays bounded.
//
// The interface is optional: implementations are expected to mirror the
// shape of TokenStore (memory + Valkey). Servers operating in opaque mode
// do not require it — opaque revocation continues to use TokenStore
// deletion. Servers operating in JWT mode without a RevokedTokenStore log
// a warning at startup and accept revocation calls but do not enforce
// them on subsequent validations.
//
// All methods accept context.Context for tracing and cancellation.
type RevokedTokenStore interface {
	// RevokeJTI marks the given JTI as revoked until the supplied
	// expiration. Implementations MUST auto-expire the entry at expiresAt
	// so the denylist stays bounded; an entry persisting past exp would
	// only consume storage with no security value.
	RevokeJTI(ctx context.Context, jti string, expiresAt time.Time) error

	// IsJTIRevoked returns true if the JTI was previously revoked and the
	// entry has not yet expired. Implementations MUST be safe to call from
	// the validation hot path (no per-call allocation outside the lookup).
	IsJTIRevoked(ctx context.Context, jti string) (bool, error)
}

// TokenRevocationStore supports bulk token revocation operations (OAuth 2.1 security).
// This is optional - only implemented by stores that support token revocation.
// Used for critical security scenarios like authorization code reuse detection.
// All methods accept context.Context for tracing and cancellation.
type TokenRevocationStore interface {
	// RevokeAllTokensForUserClient revokes all tokens (access + refresh) for a specific user+client combination.
	// This is called when authorization code reuse is detected (OAuth 2.1 requirement).
	// Returns the number of tokens revoked and any error encountered.
	RevokeAllTokensForUserClient(ctx context.Context, userID, clientID string) (int, error)

	// GetTokensByUserClient retrieves all token IDs for a user+client combination (for testing/debugging).
	GetTokensByUserClient(ctx context.Context, userID, clientID string) ([]string, error)
}

// TokenFamilyRevocationStore revokes one refresh-token family together with
// every token issued under it, leaving the user's other families intact.
// Refresh-token reuse detection uses it so that one client's refresh race
// signs out that session only, not every session of the user.
//
// This is optional: a store without it gets the family's refresh tokens
// revoked through RefreshTokenFamilyStore, while its opaque access tokens live
// until they expire. Memory and Valkey both implement it.
type TokenFamilyRevocationStore interface {
	// RevokeTokensForFamily revokes the family (as RevokeRefreshTokenFamily)
	// and deletes every access, refresh and id_token issued to userID+clientID
	// under familyID, with its metadata and user+client index entry. Returns
	// the number of tokens deleted.
	RevokeTokensForFamily(ctx context.Context, userID, clientID, familyID string) (int, error)
}

// ClientStore defines the interface for managing OAuth client registrations.
// All methods accept context.Context for tracing and cancellation.
type ClientStore interface {
	// SaveClient saves a registered client
	SaveClient(ctx context.Context, client *Client) error

	// GetClient retrieves a client by ID
	GetClient(ctx context.Context, clientID string) (*Client, error)

	// ValidateClientSecret validates a client's secret
	ValidateClientSecret(ctx context.Context, clientID, clientSecret string) error

	// ListClients lists all registered clients (for admin purposes)
	ListClients(ctx context.Context) ([]*Client, error)

	// DeleteClient removes a registered client by ID. Returns ErrClientNotFound
	// when no client with that ID exists.
	DeleteClient(ctx context.Context, clientID string) error

	// CheckIPLimit checks if an IP has reached the client registration limit
	CheckIPLimit(ctx context.Context, ip string, maxClientsPerIP int) error
}

// ClientRevocationStore records permanently retired client IDs independently
// of issued tokens. Retired IDs cannot be registered again.
// DeleteClient must atomically retire the ID, and SaveClient must reject it.
type ClientRevocationStore interface {
	IsClientRevoked(ctx context.Context, clientID string) (bool, error)
}

// ClientRegistrationUpdater atomically replaces a registration only if its
// registration access token and secret hashes still match the authenticated version.
// A stale or deleted registration returns ErrInvalidClientCredentials.
type ClientRegistrationUpdater interface {
	UpdateClientRegistration(ctx context.Context, client *Client, registrationTokenHash, clientSecretHash string) error
}

// ClientIPTracker is an optional capability implemented by ClientStore
// implementations that can record the most recent client IP per client_id.
type ClientIPTracker interface {
	TrackClientIP(ctx context.Context, clientID, ip string) error
}

// FlowStore defines the interface for managing OAuth authorization flows.
//
// # Understanding StateID vs ProviderState
//
// OAuth authorization flows use TWO distinct state parameters for different purposes:
//
// 1. StateID:
//   - Generated by THIS OAuth server for every authorization flow
//   - Keys the stored state; the client's own state is kept in
//     OriginalClientState, returned to the client in the redirect URI, and
//     never used as a key, because it is optional and chosen by the client
//
// 2. ProviderState (Server State):
//   - Generated by THIS OAuth server
//   - Sent to the OAuth provider (Google, GitHub, etc.) during the redirect
//   - Used for CSRF protection on the server side
//   - Returned by the provider in their callback
//   - Use GetAuthorizationStateByProviderState(providerState) when validating provider callbacks
//
// Example Flow:
//  1. Client calls /authorize with state="client_csrf_token_123"
//  2. Server stores StateID="server_id_abc", OriginalClientState="client_csrf_token_123",
//     ProviderState="server_csrf_token_xyz"
//  3. Server redirects to Google with state="server_csrf_token_xyz"
//  4. Google redirects back with state="server_csrf_token_xyz"
//  5. Server validates using GetAuthorizationStateByProviderState("server_csrf_token_xyz")
//  6. Server redirects to client with state="client_csrf_token_123"
//  7. Client validates using their original state="client_csrf_token_123"
//
// This two-state system provides defense-in-depth against CSRF attacks at both layers.
// All methods accept context.Context for tracing and cancellation.
type FlowStore interface {
	// SaveAuthorizationState saves the state of an ongoing authorization flow
	SaveAuthorizationState(ctx context.Context, state *AuthorizationState) error

	// GetAuthorizationState retrieves an authorization state by its StateID.
	GetAuthorizationState(ctx context.Context, stateID string) (*AuthorizationState, error)

	// GetAuthorizationStateByProviderState retrieves an authorization state by provider state.
	// Use this method during provider callback validation when the OAuth provider
	// (Google, GitHub, etc.) returns with the server-generated state parameter.
	GetAuthorizationStateByProviderState(ctx context.Context, providerState string) (*AuthorizationState, error)

	// DeleteAuthorizationState removes an authorization state
	DeleteAuthorizationState(ctx context.Context, stateID string) error

	// SaveAuthorizationCode saves an issued authorization code
	SaveAuthorizationCode(ctx context.Context, code *AuthorizationCode) error

	// GetAuthorizationCode retrieves a code without consuming it. Used codes
	// remain readable during AuthorizationCodeRetention, including after expiry,
	// so callers can detect reuse before preparing another token pair.
	GetAuthorizationCode(ctx context.Context, code string) (*AuthorizationCode, error)

	// AtomicCheckAndMarkAuthCodeUsed atomically checks if a code is unused and marks it as used.
	// This prevents race conditions in authorization code reuse detection.
	// Returns the auth code if successful, or an error if:
	// - Code not found
	// - Code already used (reuse detected): ErrAuthorizationCodeUsed with the
	//   stored code, whether or not the code has expired since
	// - Code expired (and not used)
	//
	// A store keeps a code it marked used for [AuthorizationCodeRetention]
	// past its expiry, counting the clock-skew grace of
	// AuthorizationCode.HasExpired, and removes it earlier only on
	// DeleteAuthorizationCode. The exchange reads the code back after storing
	// its tokens and refuses them if the code is gone, so a used code that
	// vanished on its own would refuse a valid exchange.
	// SECURITY: This operation MUST be atomic to prevent concurrent code exchange attacks.
	AtomicCheckAndMarkAuthCodeUsed(ctx context.Context, code string) (*AuthorizationCode, error)

	// DeleteAuthorizationCode removes an authorization code
	DeleteAuthorizationCode(ctx context.Context, code string) error
}

// Combined is the convenience union of the three storage interfaces that a
// single backend typically implements together: TokenStore, ClientStore, and
// FlowStore. Both the in-tree memory and valkey backends satisfy it.
//
// It exists so consumers no longer have to pass the same *Store three times to
// [server.NewWithCombined] (the old [server.New] signature took TokenStore,
// ClientStore, and FlowStore as separate arguments for backends that split
// persistence across backing stores). Consumers that still split per-interface
// can keep using the split constructor.
//
// The optional interfaces (RefreshTokenFamilyStore, TokenRevocationStore, the
// TokenMetadata* interfaces) are intentionally NOT embedded here — Combined is
// the minimum every server needs, and backends opt into the extras by
// implementing them. The server uses runtime type assertions (via the Set*
// hooks and gated SessionCreationHandler wiring) to detect the optional ones.
type Combined interface {
	TokenStore
	ClientStore
	FlowStore
}

// Client represents a registered OAuth client
type Client struct {
	JWKS                        json.RawMessage
	TokenEndpointAuthSigningAlg string
	ClientID                    string
	ClientSecretHash            string // bcrypt hash
	ClientSecretEncrypted       string // AES-GCM envelope keyed by the registration access token
	ClientType                  string // ClientTypePublic or ClientTypeConfidential
	RedirectURIs                []string
	TokenEndpointAuthMethod     string
	GrantTypes                  []string
	ResponseTypes               []string
	ClientName                  string
	Scopes                      []string
	CreatedAt                   time.Time
	UpdatedAt                   time.Time
	RegistrationAccessTokenHash string // bcrypt hash of the per-client registration access token (RFC 7592)
}

// IsPublic reports whether the client is a public client (no secret).
func (c *Client) IsPublic() bool { return c.ClientType == ClientTypePublic }

// IsConfidential reports whether the client is a confidential client with registered credentials.
func (c *Client) IsConfidential() bool { return c.ClientType == ClientTypeConfidential }

// AuthorizationState represents the state of an ongoing authorization flow
type AuthorizationState struct {
	// StateID is the server-generated key of this authorization flow
	StateID string
	// OriginalClientState is the state parameter the client provided (empty if client didn't provide one)
	// This is returned to the client in the callback redirect
	OriginalClientState string
	ClientID            string
	RedirectURI         string
	Scope               string
	// Resource is the target resource server identifier (RFC 8707)
	// This binds the authorization to a specific resource server
	Resource string
	// Client-to-Server PKCE challenge from MCP client
	CodeChallenge string
	// Client-to-Server PKCE method from MCP client
	CodeChallengeMethod string
	// State parameter sent to provider (different from StateID)
	ProviderState string
	// Server-to-Provider PKCE verifier (OAuth 2.1)
	ProviderCodeVerifier string
	BrowserBinding       string
	ConsentApproved      bool
	UpstreamScopes       []string
	Prompt               string
	// Nonce is the OIDC nonce forwarded to the upstream IdP. Empty for non-OIDC flows.
	Nonce string
	// IdentityOnly marks a flow started by Server.StartIdentityFlow: its
	// callback stores no provider token and issues a code only
	// Server.ExchangeIdentityCode accepts.
	IdentityOnly bool
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// HasExpired reports whether the authorization state has expired (with default clock-skew grace).
func (s *AuthorizationState) HasExpired() bool { return security.IsTokenExpired(s.ExpiresAt) }

// AuthorizationCode represents an issued authorization code
type AuthorizationCode struct {
	Code        string
	ClientID    string
	RedirectURI string
	Scope       string
	// Resource is the target resource server identifier (RFC 8707)
	// This is carried from the authorization request to bind the token to a specific audience
	Resource string
	// Audience is the intended token audience (resource server identifier)
	// This is used for token validation to prevent token theft across resource servers
	Audience            string
	CodeChallenge       string
	CodeChallengeMethod string
	UserID              string
	ProviderToken       *oauth2.Token // Now uses oauth2.Token directly
	// IdentityOnly marks a code of an identity flow: it carries no provider
	// token and is never exchanged for tokens.
	IdentityOnly bool
	CreatedAt    time.Time
	ExpiresAt    time.Time
	Used         bool
}

// HasExpired reports whether the authorization code has expired (with default clock-skew grace).
func (c *AuthorizationCode) HasExpired() bool { return security.IsTokenExpired(c.ExpiresAt) }

// TokenMetadata tracks ownership, audience (RFC 8707), and scope
// (MCP 2025-11-25) information for an issued token. The same struct
// is used for input to TokenMetadataStore.SaveTokenMetadata and for
// output from TokenMetadataGetter.GetTokenMetadata.
//
// Both IssuedAt and ExpiresAt are issuer-set: the caller is responsible
// for populating them from the issuance context before calling
// SaveTokenMetadata. Backends persist the values as-is.
type TokenMetadata struct {
	UserID      string         // User who owns this token
	ClientID    string         // Client who owns this token
	IssuedAt    time.Time      // Issuer-set: the instant the token was issued
	ExpiresAt   time.Time      // Issuer-set: the instant the token expires; zero means unknown
	RetainUntil time.Time      // Minimum family revocation-state horizon, including acceptance clock skew
	TokenType   string         // "access", "refresh", or "id"
	Audience    string         // RFC 8707: Intended resource server identifier (for audience validation)
	Scopes      []string       // MCP 2025-11-25: Scopes granted to this token (for scope validation)
	FamilyID    string         // Refresh token family ID for session tracking
	JKT         string         // JWK thumbprint for DPoP-bound tokens (RFC 9449 §6.1); empty = bearer
	ExtraClaims map[string]any // Application-defined claims forwarded verbatim in introspection responses.
}
