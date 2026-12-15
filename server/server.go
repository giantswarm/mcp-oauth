package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/internal/privateaddr"
	"github.com/giantswarm/mcp-oauth/internal/refresh"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

// SessionCreationHandler is called synchronously when a new token family is
// created during authorization code exchange. Consumers can use this to
// initialize per-session state (e.g., establish SSO connections).
//
// The provided context is the HTTP request context of the token exchange and
// may be canceled when the request completes. If the handler performs slow
// initialization, it should derive a new context with its own deadline.
//
// The handler is only invoked when the token store supports refresh token
// family tracking (implements [storage.RefreshTokenFamilyStore]). If the store
// does not support families, the handler is silently skipped.
//
// Parameters:
//   - ctx: the HTTP request context of the token exchange
//   - userID: the authenticated user's identifier
//   - familyID: the newly created token family ID (used as session ID)
//   - token: the token response issued to the client; it carries the upstream
//     id_token in Extra for OIDC flows, unless OmitIDTokenInTokenResponse is set
type SessionCreationHandler func(ctx context.Context, userID, familyID string, token *oauth2.Token)

// SessionRevocationHandler is called when a token family is revoked (e.g., on logout).
// Consumers can use this to clean up per-session state associated with the family ID.
//
// The provided context is the HTTP request context that triggered the revocation and
// may be canceled when the request completes. If the handler performs slow cleanup
// operations, it should derive a new context with its own deadline.
type SessionRevocationHandler func(ctx context.Context, userID, familyID string)

// TokenRefreshHandler is called after a provider token is refreshed, either
// proactively (near-expiry, in the background of the validation that saw it)
// or reactively (expired token during validation, before the validation
// returns, or after it when the validation stopped waiting at its deadline). Consumers can use this to update downstream caches (e.g., ID token
// caches for SSO forwarding) without a separate polling layer.
//
// The provided context carries the values of the request that triggered the
// refresh but neither its cancellation nor its deadline. If the handler
// performs slow operations, it should derive a new context with its own
// deadline.
//
// Parameters:
//   - ctx: the triggering request's values, without cancellation or deadline
//   - userID: the authenticated user's identifier
//   - familyID: the token family ID (session ID); empty if the store does not support families
//   - newToken: the freshly obtained provider token (contains id_token in Extra for OIDC flows)
type TokenRefreshHandler func(ctx context.Context, userID, familyID string, newToken *oauth2.Token)

// Server implements the OAuth 2.1 server logic (provider-agnostic).
// It coordinates the OAuth flow using a Provider and storage backends.
type Server struct {
	assertionReplayStore          AssertionReplayStore
	provider                      providers.Provider
	tokenStore                    storage.TokenStore
	clientStore                   storage.ClientStore
	flowStore                     storage.FlowStore
	sessionCreationHandler        SessionCreationHandler
	sessionRevocationHandler      SessionRevocationHandler
	tokenRefreshHandler           TokenRefreshHandler
	Auditor                       *security.Auditor
	RateLimiter                   *security.RateLimiter                   // IP-based rate limiter
	UserRateLimiter               *security.RateLimiter                   // User-based rate limiter (authenticated requests)
	SecurityEventRateLimiter      *security.RateLimiter                   // Rate limiter for security event logging (DoS prevention)
	clientSecretCache             *clientSecretCache                      // Checked client secrets (WithClientSecretCache)
	clientSecretFailures          *clientSecretFailures                   // Failed client secret checks per source (WithClientSecretFailureLimit)
	ClientRegistrationRateLimiter *security.ClientRegistrationRateLimiter // Time-windowed rate limiter for client registrations
	Instrumentation               *instrumentation.Instrumentation        // OpenTelemetry instrumentation
	tracer                        trace.Tracer                            // OpenTelemetry tracer for server operations
	preRegisteredClients          map[string]*storage.Client              // Immutable operator-pinned clients
	clientMetadataHosts           privateaddr.HostSet                     // Hosts RestrictClientMetadata lets the server fetch
	metadataCache                 *clientMetadataCache                    // Cache for URL-based client metadata (MCP 2025-11-25)
	metadataFetchGroup            singleflight.Group                      // Deduplicates concurrent metadata fetches (DoS protection)
	metadataFetchRateLimiter      *security.RateLimiter                   // Per-domain rate limiter for metadata fetches
	metadataCacheCleanupCtx       context.Context                         // Context for metadata cache cleanup goroutine
	metadataCacheCleanupCancel    context.CancelFunc                      // Cancel function for cleanup goroutine
	jwksClient                    *oidc.JWKSClient                        // JWKS client for SSO token forwarding validation
	jwksClientOnce                sync.Once                               // Ensures JWKS client is initialized only once
	accessTokenIssuer             AccessTokenIssuer                       // Issues access tokens (opaque random or signed JWT depending on Config.AccessTokenFormat)
	revokedTokenStore             storage.RevokedTokenStore               // Tracks revoked self-issued JWT access tokens by jti (nil in opaque mode or when storage backend does not support it)
	tokenPairs                    sync.Map                                // Maps client access token -> client refresh token for paired updates
	tokenPairsByRefresh           sync.Map                                // Maps client refresh token -> client access token for pair cleanup
	refreshGroup                  singleflight.Group                      // Deduplicates concurrent provider token refreshes per access token (legacy copy-per-token layout)
	proactiveRefreshPause         proactiveRefreshPause                   // Pauses the proactive refresh of a provider token after it failed
	providerRefreshOnce           sync.Once
	providerRefreshCoordinator    *refresh.Coordinator[providerTokenKey, *oauth2.Token]
	providerRefreshInitErr        error
	refreshSessionGroup           singleflight.Group // Deduplicates concurrent RefreshSession calls per family ID
	// subjectValidators is the registry for RFC 8693 token-exchange validators,
	// keyed by subject_token_type URN.
	subjectValidators map[string]SubjectTokenValidator
	// exchanger maps requested audiences to downstream tokens for the
	// brokered RFC 8693 flow. Nil disables brokered exchange (audience
	// requests are rejected with invalid_target).
	exchanger Exchanger
	// trustedIssuerValidator is the OIDCValidator built from WithTrustedIssuers.
	// Non-nil enables the trusted-issuer Bearer branch in ValidateToken;
	// token-exchange uses the same instance via subjectValidators.
	trustedIssuerValidator *OIDCValidator
	// idPAuthorizationServerValidator is the OIDCValidator built from
	// WithIdPAuthorizationServers. It verifies ID-JAGs only.
	idPAuthorizationServerValidator *OIDCValidator
	initializationError             error
	// dpopReplayCache is used to detect replayed DPoP proof JTIs.
	dpopReplayCache DPoPReplayCache
	// dpopNonceProvider enforces RFC 9449 §8 nonces when non-nil.
	dpopNonceProvider DPoPNonceProvider
	// trustedProxyCIDRs lists networks whose X-Forwarded-Proto/Host headers
	// are trusted for DPoP htu reconstruction.
	trustedProxyCIDRs []*net.IPNet
	Logger            *slog.Logger
	Config            *Config
	shutdownOnce      sync.Once // Ensures Shutdown is called only once
}

// NewWithCombined is an additive constructor for backends that implement the
// [storage.Combined] interface (both memory and valkey do). It avoids the
// awkward call site where the same *Store value is passed three times to [New]
// because TokenStore/ClientStore/FlowStore are separate parameters:
//
//	srv, err := server.NewWithCombined(provider, store, cfg, logger,
//	    server.WithEncryptor(enc),
//	    server.WithAuditor(aud),
//	)
//
// [New] is unchanged so callers that split persistence across different
// backing stores (e.g. Postgres tokens + memory flows) keep working.
func NewWithCombined(
	provider providers.Provider,
	store storage.Combined,
	config *Config,
	logger *slog.Logger,
	opts ...Option,
) (*Server, error) {
	return New(provider, store, store, store, config, logger, opts...)
}

// New creates a new OAuth server. Functional options configure optional
// dependencies (encryptor, auditor, rate limiters, lifecycle handlers,
// instrumentation) and are applied after the server has been wired with
// its stores and the access-token issuer; option callbacks that propagate
// state to the storage backend can rely on the store being attached.
func New(
	provider providers.Provider,
	tokenStore storage.TokenStore,
	clientStore storage.ClientStore,
	flowStore storage.FlowStore,
	config *Config,
	logger *slog.Logger,
	opts ...Option,
) (*Server, error) {
	config, logger = applyDefaults(config, logger)
	if err := validateServerDependencies(provider, tokenStore, clientStore, flowStore, config.DisableAuthorizationServer); err != nil {
		return nil, err
	}

	// Create cleanup context for background goroutines
	cleanupCtx, cleanupCancel := context.WithCancel(context.Background())
	// An option may replace the metadata fetch rate limiter; only the one New
	// creates is stopped when construction fails.
	var ownRateLimiter *security.RateLimiter
	constructed := false
	defer func() {
		if !constructed {
			stopBackgroundWork(cleanupCancel, ownRateLimiter)
		}
	}()

	srv := &Server{
		provider:                   provider,
		tokenStore:                 tokenStore,
		clientStore:                clientStore,
		flowStore:                  flowStore,
		Config:                     config,
		Logger:                     logger,
		metadataCache:              newClientMetadataCache(1000),
		metadataCacheCleanupCtx:    cleanupCtx,
		metadataCacheCleanupCancel: cleanupCancel,
	}

	if err := srv.validateHTTPSEnforcement(); err != nil {
		return nil, err
	}

	if err := srv.validateConfig(); err != nil {
		return nil, fmt.Errorf("invalid server config: %w", err)
	}

	srv.preRegisteredClients = buildPreRegisteredClients(slices.Concat(config.preRegisteredClientIDMetadataDocuments(), config.PreRegisteredClients))
	if err := srv.validateConfiguredClientIDs(cleanupCtx); err != nil {
		return nil, fmt.Errorf("invalid server config: %w", err)
	}

	if err := srv.initializeAccessTokenIssuer(); err != nil {
		return nil, err
	}

	srv.clientMetadataHosts = privateaddr.NewHostSet(config.ClientMetadataHosts)
	srv.attachRevokedTokenStore(tokenStore)

	srv.initializeMetadataSupport()
	ownRateLimiter = srv.metadataFetchRateLimiter
	srv.validateProviderDefaultScopes(logger)
	srv.logForwardedSessionIDKeyFingerprint()

	for _, opt := range opts {
		opt(srv)
	}
	if err := srv.validateOptions(); err != nil {
		return nil, err
	}
	srv.logIDTokenBearerDeprecations()
	if err := srv.initializeConsentCookieKey(cleanupCtx); err != nil {
		return nil, err
	}

	srv.registerSelfIssuedSubjectValidator()

	srv.attachAssertionReplayStore(tokenStore, clientStore)
	if srv.assertionReplayStore == nil {
		srv.assertionReplayStore = NewMemoryAssertionReplayStore()
	}
	if srv.dpopReplayCache == nil {
		srv.dpopReplayCache = NewMemoryDPoPReplayCache()
	}

	// Guarantee a non-nil Instrumentation so call sites can record metrics
	// unconditionally. instrumentation.New with the zero-value Config falls
	// back to no-op meter/tracer providers — zero overhead, no exporters.
	if srv.Instrumentation == nil {
		inst, err := instrumentation.New(instrumentation.Config{})
		if err != nil {
			return nil, fmt.Errorf("failed to create no-op instrumentation: %w", err)
		}
		srv.Instrumentation = inst
	}

	if srv.Auditor == nil {
		srv.Auditor = security.NewAuditor(nil, false)
	}

	constructed = true
	return srv, nil
}

// stopBackgroundWork ends the goroutines New started for a server it does not
// return.
func stopBackgroundWork(cancel context.CancelFunc, rateLimiter *security.RateLimiter) {
	cancel()
	if rateLimiter != nil {
		rateLimiter.Stop()
	}
}

// initializeAccessTokenIssuer wires the AccessTokenIssuer implementation
// matching Config.AccessTokenFormat. Config.Validate has already accepted
// the configuration by the time this runs, so any error here indicates a
// programming error, not a misconfiguration.
func (s *Server) initializeAccessTokenIssuer() error {
	if s.Config.IsJWTAccessTokenFormat() {
		issuer, err := newJWTIssuer(s.Config)
		if err != nil {
			return fmt.Errorf("initialize JWT access token issuer: %w", err)
		}
		issuer.logger = s.Logger
		s.accessTokenIssuer = issuer
		s.Logger.Debug("Access token format: JWT (RFC 9068)",
			"alg", s.Config.AccessTokenSigningAlgorithm,
			"kid", s.Config.AccessTokenSigningKeyID,
			"jwks_uri", s.Config.JWKSEndpoint())
		return nil
	}
	s.accessTokenIssuer = opaqueIssuer{}
	return nil
}

// attachRevokedTokenStore wires the RevokedTokenStore from the token store
// when both AccessTokenFormat is JWT and the backend implements the
// interface. In opaque mode revocation continues to use TokenStore deletion;
// the JWT denylist is unused.
func (s *Server) attachRevokedTokenStore(tokenStore storage.TokenStore) {
	if !s.Config.IsJWTAccessTokenFormat() {
		return
	}
	rts, ok := tokenStore.(storage.RevokedTokenStore)
	if !ok {
		s.Logger.Warn("Access token format is JWT but storage backend does not implement storage.RevokedTokenStore — token revocation will be unenforceable for self-issued JWTs",
			"recommendation", "use storage/memory or storage/valkey, both of which implement RevokedTokenStore")
		return
	}
	s.revokedTokenStore = rts
}

// validateConfiguredClientIDs checks the client IDs the configuration names
// against the client store.
func (s *Server) validateConfiguredClientIDs(ctx context.Context) error {
	if err := s.validateIntrospectionAllowlistRegistered(ctx); err != nil {
		return err
	}
	return s.validatePreRegisteredClientIDsUnique(ctx)
}

// validateServerDependencies checks that all required dependencies are provided.
// A nil provider is accepted only with the authorization server off.
func validateServerDependencies(provider providers.Provider, tokenStore storage.TokenStore, clientStore storage.ClientStore, flowStore storage.FlowStore, authorizationServerDisabled bool) error {
	if provider == nil && !authorizationServerDisabled {
		return fmt.Errorf("provider is required")
	}
	if tokenStore == nil {
		return fmt.Errorf("token store is required")
	}
	if _, ok := tokenStore.(storage.TokenMetadataStore); !ok {
		return errors.New("token store must implement storage.TokenMetadataStore")
	}
	if _, ok := tokenStore.(storage.TokenMetadataGetter); !ok {
		return errors.New("token store must implement storage.TokenMetadataGetter")
	}
	if _, unified := tokenStore.(storage.UserProviderTokenStore); !unified {
		if _, coordinated := tokenStore.(storage.ProviderRefreshLockStore); !coordinated {
			return errors.New("legacy token stores must implement storage.ProviderRefreshLockStore")
		}
	}
	if clientStore == nil {
		return fmt.Errorf("client store is required")
	}
	if flowStore == nil {
		return fmt.Errorf("flow store is required")
	}
	return nil
}

// applyDefaults applies default values for config and logger, then applies secure defaults.
func applyDefaults(config *Config, logger *slog.Logger) (*Config, *slog.Logger) {
	if config == nil {
		config = &Config{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return applySecureDefaults(config, logger), logger
}

// initializeMetadataSupport initializes client ID metadata document support if enabled.
func (s *Server) initializeMetadataSupport() {
	if !s.Config.EnableClientIDMetadataDocuments {
		return
	}

	s.metadataFetchRateLimiter = security.NewRateLimiter(10, 20, s.Logger)
	s.Logger.Debug("Initialized metadata fetch rate limiter",
		"rate", "10 requests/second per domain",
		"burst", 20,
		"purpose", "DoS protection")

	go s.metadataCacheCleanupLoop()
	s.Logger.Debug("Started metadata cache cleanup goroutine")
}

// validateProviderDefaultScopes checks if provider default scopes are supported by server configuration.
// This is a startup-time sanity check to catch configuration mismatches early.
// Logs warnings for any provider defaults that aren't in the server's supported scopes list.
// Also logs informational messages about mandatory audience scopes that will be auto-merged.
func (s *Server) validateProviderDefaultScopes(logger *slog.Logger) {
	if s.provider == nil {
		return
	}
	providerDefaults := s.provider.DefaultScopes()

	// Log mandatory audience scopes (these will be auto-merged into all requests)
	// This helps administrators understand which audiences will always be included in tokens
	s.logMandatoryAudienceScopes(logger, providerDefaults)

	// Skip validation if no supported scopes configured (allow-all mode)
	if len(s.Config.SupportedScopes) == 0 {
		return
	}

	if len(providerDefaults) == 0 {
		return
	}

	// Build a set of supported scopes for efficient lookup
	supportedSet := make(map[string]bool, len(s.Config.SupportedScopes))
	for _, scope := range s.Config.SupportedScopes {
		supportedSet[scope] = true
	}

	// Check each provider default scope
	for _, scope := range providerDefaults {
		if !supportedSet[scope] {
			logger.Warn("Provider default scope not in server supported scopes - clients relying on defaults may encounter errors",
				paramScope, scope,
				logKeyProvider, s.provider.Name(),
				"supported_scopes", s.Config.SupportedScopes)
		}
	}
}

// logMandatoryAudienceScopes logs information about cross-client audience scopes
// configured in provider defaults. These scopes are automatically merged into ALL
// authorization requests to support SSO token forwarding scenarios.
func (s *Server) logMandatoryAudienceScopes(logger *slog.Logger, providerDefaults []string) {
	var audienceScopes []string
	for _, scope := range providerDefaults {
		if isAudienceScope(scope) {
			audienceScopes = append(audienceScopes, scope)
		}
	}

	if len(audienceScopes) > 0 {
		logger.Debug("Mandatory cross-client audience scopes configured - these will be merged into ALL authorization requests",
			"audience_scopes", audienceScopes,
			logKeyProvider, s.provider.Name(),
			"count", len(audienceScopes))
	}
}

// isAudienceScope checks if a scope is a Dex cross-client audience scope.
func isAudienceScope(scope string) bool {
	return len(scope) > len(providers.CrossClientAudienceScopePrefix) &&
		scope[:len(providers.CrossClientAudienceScopePrefix)] == providers.CrossClientAudienceScopePrefix
}

// TokenStore returns the token store used by the server.
// This allows the handler to access token metadata for scope validation.
func (s *Server) TokenStore() storage.TokenStore {
	return s.tokenStore
}

// userProviderTokenStore returns the unified shared provider-token store when
// the configured backend implements storage.UserProviderTokenStore. When it
// does, the server stores the upstream provider token as one shared entry per
// user (token keys hold references, not copies); otherwise it falls back to
// the legacy copy-per-token layout.
func (s *Server) userProviderTokenStore() (storage.UserProviderTokenStore, bool) {
	upts, ok := s.tokenStore.(storage.UserProviderTokenStore)
	return upts, ok
}

// SubjectValidatorFor returns the SubjectTokenValidator registered for the
// given subject_token_type URN, or nil if none is registered.
func (s *Server) SubjectValidatorFor(tokenType string) SubjectTokenValidator {
	return s.subjectValidators[tokenType]
}

// DPoPReplayCache returns the configured DPoP replay cache, or nil if none was set.
func (s *Server) DPoPReplayCache() DPoPReplayCache {
	return s.dpopReplayCache
}

// TrustedProxyCIDRs returns the list of CIDRs trusted for DPoP htu reconstruction.
func (s *Server) TrustedProxyCIDRs() []*net.IPNet {
	return s.trustedProxyCIDRs
}

// DPoPNonceProvider returns the configured nonce provider, or nil when
// RFC 9449 §8 nonce enforcement is not enabled.
func (s *Server) DPoPNonceProvider() DPoPNonceProvider {
	return s.dpopNonceProvider
}

// saveTokenMetadata writes the token's role, audience, scopes and session
// attributes. Stored bearer validation requires readable access-token metadata.
// Callers are responsible for setting metadata.IssuedAt and metadata.ExpiresAt.
func (s *Server) saveTokenMetadata(ctx context.Context, tokenID string, metadata storage.TokenMetadata) error {
	store, ok := s.tokenStore.(storage.TokenMetadataStore)
	if !ok {
		return errors.New("token store does not support token metadata writes")
	}
	if !metadata.ExpiresAt.IsZero() {
		horizon := metadata.ExpiresAt.Add(time.Duration(s.Config.ClockSkewGracePeriod) * time.Second)
		if horizon.After(metadata.RetainUntil) {
			metadata.RetainUntil = horizon
		}
	}
	if err := store.SaveTokenMetadata(ctx, tokenID, metadata); err != nil {
		if errors.Is(err, storage.ErrRefreshTokenFamilyRevoked) {
			return errInvalidGrant
		}
		return s.storageUnavailable(ctx, "save token metadata", metadata.ClientID, metadata.UserID, err)
	}
	return nil
}

// saveTokenPairMetadata saves metadata for an AT/RT pair. base.ExpiresAt is the access-token expiry;
// refreshExpiresAt is used for the refresh token.
// saveTokenPairMetadata stores the pair's metadata. The refresh token keeps
// base.Scopes, the grant's scope; the access token carries accessScopes.
func (s *Server) saveTokenPairMetadata(ctx context.Context, accessToken, refreshToken string, base storage.TokenMetadata, accessScopes []string, refreshExpiresAt time.Time) error {
	if base.Audience == "" {
		base.Audience = s.Config.GetResourceIdentifier()
	}
	at := base
	at.Scopes = accessScopes
	at.TokenType = "access"
	if err := s.saveTokenMetadata(ctx, accessToken, at); err != nil {
		return err
	}

	rt := base
	rt.TokenType = "refresh"
	rt.ExpiresAt = refreshExpiresAt
	return s.saveTokenMetadata(ctx, refreshToken, rt)
}

// saveIDTokenMetadata records session attributes for the upstream id_token
// returned alongside an issued access/refresh pair.
// Expiry follows the id_token's own exp claim when that is in the future;
// otherwise base.ExpiresAt (the access-token expiry) is kept for retention.
// This metadata does not authorize the token. JKT is empty because the
// upstream ID token can be shared across pairs with different DPoP keys.
func (s *Server) saveIDTokenMetadata(ctx context.Context, idToken string, base storage.TokenMetadata) {
	metadata := base
	metadata.TokenType = "id"
	metadata.JKT = ""
	// A non-future expiry produces an unbounded Valkey key. Metadata retention
	// uses the access-token expiry when the ID token has no future exp claim.
	if exp := unverifiedJWTExpiry(idToken); exp.After(time.Now()) {
		metadata.ExpiresAt = exp
	}
	if err := s.saveTokenMetadata(ctx, idToken, metadata); err != nil {
		s.Logger.Warn("Failed to save ID token metadata", logKeyError, err)
	}
}

// unverifiedJWTExpiry reads a JWT's exp claim without verifying the signature.
// Returns the zero time when the token is not a parseable JWT or carries no
// numeric exp.
func unverifiedJWTExpiry(tokenString string) time.Time {
	claims, err := oidc.ParseUnverifiedClaims(tokenString)
	if err != nil {
		return time.Time{}
	}
	exp, ok := claims["exp"].(float64)
	if !ok {
		return time.Time{}
	}
	return time.Unix(int64(exp), 0)
}

const (
	// MinTokenBytes is the minimum number of random bytes required for secure tokens.
	// 32 bytes = 256 bits of entropy, which exceeds NIST recommendations for
	// cryptographic keys and is sufficient to prevent brute-force attacks.
	// Base64url encoding without padding produces 43 characters from 32 bytes.
	MinTokenBytes = 32
)

// generateRandomToken generates a cryptographically secure random token.
// It uses crypto/rand to generate 32 bytes (256 bits) of entropy and
// encodes them as a 43-character base64url string without padding.
//
// This function is used for all security-critical tokens:
//   - Authorization codes, access tokens, refresh tokens
//   - Token family IDs (for refresh token rotation)
//   - Provider state values (CSRF protection)
//   - Client IDs and secrets
//
// The function panics if the system's random number generator fails,
// which indicates a critical system-level security failure.
func generateRandomToken() string {
	b := make([]byte, MinTokenBytes)
	if _, err := rand.Read(b); err != nil {
		// CRITICAL: System RNG failure - cannot generate secure tokens
		panic(fmt.Sprintf("crypto/rand.Read failed: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// generatePKCEPair generates a PKCE challenge and verifier pair per RFC 7636.
// Returns S256 challenge and the corresponding verifier (43 chars each).
// Used for server-to-provider code binding. See SECURITY_ARCHITECTURE.md.
func generatePKCEPair() (challenge, verifier string) {
	verifier = generateRandomToken()
	hash := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hash[:])
	return challenge, verifier
}

// ExtractIDToken extracts the id_token string from an oauth2.Token's Extra field.
// Returns empty string if the token is nil, id_token is not present, or not a valid string.
// Per OpenID Connect Core 1.0 Section 3.1.3.3, the id_token is REQUIRED in token
// responses for OIDC flows, enabling silent re-authentication with id_token_hint.
func ExtractIDToken(token *oauth2.Token) string {
	if token == nil {
		return ""
	}
	if idToken := token.Extra("id_token"); idToken != nil {
		if idTokenStr, ok := idToken.(string); ok {
			return idTokenStr
		}
	}
	return ""
}

// metadataCacheCleanupLoop runs in a background goroutine to periodically clean
// expired entries from the metadata cache. This prevents memory leaks from
// expired cache entries that haven't been naturally evicted by LRU.
func (s *Server) metadataCacheCleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			removed := s.metadataCache.CleanupExpired()
			if removed > 0 {
				s.Logger.Debug("Cleaned expired metadata cache entries",
					"count", removed,
					"cache_size", s.metadataCache.Size())
			}
		case <-s.metadataCacheCleanupCtx.Done():
			s.Logger.Debug("Metadata cache cleanup goroutine stopped")
			return
		}
	}
}

// Shutdown gracefully shuts down the server and all its components.
// It stops rate limiters, closes storage connections, and cleans up resources.
// Safe to call multiple times - only the first call will execute shutdown.
//
// The context parameter controls the shutdown timeout. If the context is cancelled
// or times out before shutdown completes, Shutdown returns the context error.
//
// IMPORTANT: This method only stops background goroutines (rate limiters, cleanup tasks).
// It does NOT handle in-flight HTTP requests. For production deployments, you should:
//
//  1. Stop accepting new connections (e.g., http.Server.Shutdown())
//  2. Wait for in-flight requests to complete
//  3. Call this method to clean up background processes
//
// Recommended production shutdown sequence:
//
//	// Step 1: Stop accepting new requests (with timeout)
//	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
//	defer cancel()
//	if err := httpServer.Shutdown(shutdownCtx); err != nil {
//	    log.Printf("HTTP server shutdown error: %v", err)
//	}
//
//	// Step 2: Clean up OAuth server background processes
//	if err := oauthServer.Shutdown(shutdownCtx); err != nil {
//	    log.Printf("OAuth server shutdown error: %v", err)
//	}
//
// Simple example for non-production use:
//
//	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
//	defer cancel()
//	if err := server.Shutdown(ctx); err != nil {
//	    log.Printf("Shutdown error: %v", err)
//	}
func (s *Server) Shutdown(ctx context.Context) error {
	var shutdownErr error

	s.shutdownOnce.Do(func() {
		s.Logger.Debug("Starting graceful shutdown...")
		done := make(chan struct{})

		go func() {
			defer close(done)
			s.performShutdown(ctx)
		}()

		select {
		case <-done:
			// Shutdown completed successfully
		case <-ctx.Done():
			shutdownErr = fmt.Errorf("shutdown cancelled: %w", ctx.Err())
			s.Logger.Warn("Shutdown timed out or was cancelled", logKeyError, shutdownErr)
		}
	})

	return shutdownErr
}

// performShutdown performs the actual shutdown of all server components.
func (s *Server) performShutdown(ctx context.Context) {
	s.stopRateLimiters()
	s.stopMetadataCacheCleanup()
	s.shutdownInstrumentation(ctx)
	s.stopStorage()
	s.Logger.Debug("Graceful shutdown completed")
}

// stopRateLimiters stops all rate limiters.
func (s *Server) stopRateLimiters() {
	if s.RateLimiter != nil {
		s.Logger.Debug("Stopping IP rate limiter...")
		s.RateLimiter.Stop()
	}
	if s.UserRateLimiter != nil {
		s.Logger.Debug("Stopping user rate limiter...")
		s.UserRateLimiter.Stop()
	}
	if s.SecurityEventRateLimiter != nil {
		s.Logger.Debug("Stopping security event rate limiter...")
		s.SecurityEventRateLimiter.Stop()
	}
	if s.ClientRegistrationRateLimiter != nil {
		s.Logger.Debug("Stopping client registration rate limiter...")
		s.ClientRegistrationRateLimiter.Stop()
	}
	if s.metadataFetchRateLimiter != nil {
		s.Logger.Debug("Stopping metadata fetch rate limiter...")
		s.metadataFetchRateLimiter.Stop()
	}
}

// stopMetadataCacheCleanup stops the metadata cache cleanup goroutine.
func (s *Server) stopMetadataCacheCleanup() {
	if s.metadataCacheCleanupCancel != nil {
		s.Logger.Debug("Stopping metadata cache cleanup goroutine...")
		s.metadataCacheCleanupCancel()
	}
}

// shutdownInstrumentation shuts down the instrumentation subsystem.
// A no-op instrumentation (the default when no exporter is wired) has
// nothing to flush and returns immediately.
func (s *Server) shutdownInstrumentation(ctx context.Context) {
	s.Logger.Debug("Shutting down instrumentation...")
	if err := s.Instrumentation.Shutdown(ctx); err != nil {
		s.Logger.Warn("Failed to shutdown instrumentation", logKeyError, err)
	}
}

// stopStorage stops storage cleanup goroutines if supported.
func (s *Server) stopStorage() {
	type stoppableStore interface {
		Stop()
	}
	if store, ok := s.tokenStore.(stoppableStore); ok {
		s.Logger.Debug("Stopping storage cleanup...")
		store.Stop()
	}
}

// ShutdownWithTimeout is a convenience wrapper around Shutdown that creates
// a context with the specified timeout.
//
// Example usage:
//
//	if err := server.ShutdownWithTimeout(30 * time.Second); err != nil {
//	    log.Printf("Shutdown error: %v", err)
//	}
func (s *Server) ShutdownWithTimeout(timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return s.Shutdown(ctx)
}
