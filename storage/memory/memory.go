// Package memory provides an in-memory implementation of all storage interfaces.
// It is suitable for development, testing, and single-instance deployments.
package memory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

const (
	// tokenIDLogLength is the number of characters to include when logging token IDs
	// This provides enough uniqueness for debugging while keeping logs secure
	tokenIDLogLength = 8

	// maxFamilyMetadataEntries is the threshold for warning about excessive family metadata
	// This helps detect potential memory exhaustion attacks
	maxFamilyMetadataEntries = 10000

	// hardMaxFamilyMetadataEntries is the hard limit for family metadata entries
	// Exceeding this limit will cause SaveRefreshTokenWithFamily to fail
	// This prevents memory exhaustion attacks via repeated token rotation
	// Set to 5x the warning threshold for safety margin
	hardMaxFamilyMetadataEntries = 50000
	refreshTokenType             = "refresh"
)

// RefreshTokenFamily tracks a family of refresh tokens for reuse detection (OAuth 2.1)
type RefreshTokenFamily struct {
	FamilyID   string    // Unique identifier for this token family
	UserID     string    // User who owns this family
	ClientID   string    // Client who owns this family
	Generation int       // Increments with each rotation
	IssuedAt   time.Time // When this generation was issued
	Revoked    bool      // True if family has been revoked due to reuse detection
	RevokedAt  time.Time // When this family was revoked (for cleanup purposes)
}

// Store is an in-memory implementation of all storage interfaces.
// It implements TokenStore, ClientStore, FlowStore, RefreshTokenFamilyStore, and TokenRevocationStore.
type Store struct {
	mu sync.RWMutex

	// Token storage (encrypted at rest if encryptor is set)
	// Now uses oauth2.Token directly
	tokens   map[string]*oauth2.Token
	userInfo map[string]*storage.UserInfo

	// Shared per-user provider token + token → user references
	// (storage.UserProviderTokenStore). See provider_token.go.
	userProviderTokens       map[string]providerTokenEntry
	providerTokenVersion     uint64
	providerTokenRefs        map[string]string    // access/refresh token -> user ID
	providerTokenRefExpiries map[string]time.Time // access/refresh token -> ref expiry

	// Per-user provider-refresh single-flight lock
	// (storage.ProviderRefreshLockStore). See refresh_lock.go.
	providerRefreshLocks refreshLocks[string] // user ID -> held lock

	// Third-party grants (thirdparty.GrantStore). See thirdparty_grant.go.
	thirdPartyGrants *thirdPartyGrantStore

	// Refresh token tracking (for rotation and security)
	refreshTokens        map[string]string              // refresh token -> user ID
	refreshTokenExpiries map[string]time.Time           // refresh token -> expiry time
	refreshTokenFamilies map[string]*RefreshTokenFamily // refresh token -> family metadata
	familyRetainUntil    map[string]time.Time           // family ID -> latest token acceptance horizon
	revokedFamilies      map[string]time.Time

	// Token metadata tracking (for revocation by user+client)
	tokenMetadata map[string]*storage.TokenMetadata // token ID (access or refresh) -> metadata

	// Client storage
	clients        map[string]*storage.Client
	revokedClients map[string]bool
	clientsPerIP   map[string]int // IP address -> client count (for DoS protection)

	// Flow storage
	authStates        map[string]*storage.AuthorizationState
	authCodes         map[string]*storage.AuthorizationCode
	pendingConsents   map[string]pendingConsent
	consentCookieKeys map[string][]byte

	// Security
	encryptor *security.Encryptor // Token encryption at rest (optional)

	// Instrumentation
	instrumentation *instrumentation.Instrumentation
	tracer          trace.Tracer
	meter           metric.Meter

	// Atomic counters for metrics (lock-free access during metric collection)
	tokensCountAtomic        atomic.Int64
	clientsCountAtomic       atomic.Int64
	authStatesCountAtomic    atomic.Int64
	familiesCountAtomic      atomic.Int64
	refreshTokensCountAtomic atomic.Int64

	// Cleanup
	cleanupInterval            time.Duration
	revokedFamilyRetentionDays int64 // configurable retention period for revoked families
	stopCleanup                chan struct{}
	logger                     *slog.Logger

	// Self-issued JWT access-token denylist (storage.RevokedTokenStore).
	// Lazily initialized on first revocation/lookup so opaque-mode
	// deployments don't pay for the allocation. atomic.Pointer publishes
	// the initialized value race-free to readers (e.g. cleanup()) without
	// requiring them to hold s.mu. See revoked.go.
	revokedJTIs atomic.Pointer[revokedJTIs]
}

// Compile-time interface checks to ensure Store implements all storage interfaces
var (
	_ storage.TokenStore                      = (*Store)(nil)
	_ storage.ClientStore                     = (*Store)(nil)
	_ storage.FlowStore                       = (*Store)(nil)
	_ storage.Combined                        = (*Store)(nil)
	_ storage.RefreshTokenFamilyStore         = (*Store)(nil)
	_ storage.TokenRevocationStore            = (*Store)(nil)
	_ storage.TokenFamilyRevocationStore      = (*Store)(nil)
	_ storage.TokenMetadataStore              = (*Store)(nil)
	_ storage.RevokedTokenStore               = (*Store)(nil)
	_ storage.RefreshTokenFamilyByIDStore     = (*Store)(nil)
	_ storage.ActiveRefreshTokenByFamilyStore = (*Store)(nil)
	_ storage.ClientIPTracker                 = (*Store)(nil)
	_ storage.UserProviderTokenStore          = (*Store)(nil)
	_ storage.ProviderRefreshLockStore        = (*Store)(nil)
)

// Option configures a Store at construction time.
type Option func(*Store)

// WithEncryptor enables AES-256-GCM encryption at rest for all stored tokens.
// Encryption is optional; omit to store tokens in plaintext.
func WithEncryptor(enc *security.Encryptor) Option {
	return func(s *Store) { s.encryptor = enc }
}

// WithInstrumentation wires OpenTelemetry tracing and metrics into the store.
func WithInstrumentation(inst *instrumentation.Instrumentation) Option {
	return func(s *Store) { s.instrumentation = inst }
}

// WithLogger replaces the default slog.Default() logger.
func WithLogger(logger *slog.Logger) Option {
	return func(s *Store) { s.logger = logger }
}

// WithCleanupInterval sets the background cleanup tick interval.
// Values ≤ 0 are clamped to 1 minute.
func WithCleanupInterval(d time.Duration) Option {
	return func(s *Store) {
		if d <= 0 {
			d = time.Minute
		}
		s.cleanupInterval = d
	}
}

// WithRevokedFamilyRetentionDays sets how long revoked token family metadata
// is kept for security forensics. Default is 90 days.
func WithRevokedFamilyRetentionDays(days int64) Option {
	return func(s *Store) { s.revokedFamilyRetentionDays = days }
}

// New creates a new in-memory store. All dependencies (encryptor,
// instrumentation, logger) are supplied at construction via options and are
// immutable afterward.
func New(opts ...Option) *Store {
	s := &Store{
		tokens:                     make(map[string]*oauth2.Token),
		userInfo:                   make(map[string]*storage.UserInfo),
		userProviderTokens:         make(map[string]providerTokenEntry),
		providerTokenRefs:          make(map[string]string),
		providerTokenRefExpiries:   make(map[string]time.Time),
		providerRefreshLocks:       make(refreshLocks[string]),
		thirdPartyGrants:           newThirdPartyGrantStore(),
		refreshTokens:              make(map[string]string),
		refreshTokenExpiries:       make(map[string]time.Time),
		refreshTokenFamilies:       make(map[string]*RefreshTokenFamily),
		familyRetainUntil:          make(map[string]time.Time),
		revokedFamilies:            make(map[string]time.Time),
		tokenMetadata:              make(map[string]*storage.TokenMetadata),
		clients:                    make(map[string]*storage.Client),
		revokedClients:             make(map[string]bool),
		clientsPerIP:               make(map[string]int),
		authStates:                 make(map[string]*storage.AuthorizationState),
		authCodes:                  make(map[string]*storage.AuthorizationCode),
		cleanupInterval:            time.Minute,
		revokedFamilyRetentionDays: 90,
		stopCleanup:                make(chan struct{}),
		logger:                     slog.Default(),
	}

	for _, opt := range opts {
		opt(s)
	}

	if s.instrumentation != nil {
		s.tracer = s.instrumentation.Tracer("storage")
		s.meter = s.instrumentation.Meter("storage")
		if err := s.instrumentation.RegisterStorageSizeCallbacks(
			func() int64 { return s.tokensCountAtomic.Load() },
			func() int64 { return s.clientsCountAtomic.Load() },
			func() int64 { return s.authStatesCountAtomic.Load() },
			func() int64 { return s.familiesCountAtomic.Load() },
			func() int64 { return s.refreshTokensCountAtomic.Load() },
		); err != nil {
			s.logger.Warn("Failed to register storage size callbacks", "error", err)
		}
		s.logger.Debug("storage instrumentation enabled", "store", s)
	}
	if s.encryptor != nil && s.encryptor.IsEnabled() {
		s.logger.Debug("token encryption at rest enabled", "store", s)
	}

	go s.cleanupLoop()
	return s
}

// Stop gracefully stops the cleanup goroutine
func (s *Store) Stop() {
	close(s.stopCleanup)
}

// ============================================================
// TokenStore Implementation
// ============================================================

// SaveToken saves an oauth2.Token for a user with optional encryption
func (s *Store) SaveToken(ctx context.Context, userID string, token *oauth2.Token) error {
	// Start span for tracing
	ctx, span := s.startStorageSpan(ctx, "save_token")
	defer span.End()

	startTime := time.Now()
	var err error

	defer func() {
		s.recordStorageOperation(ctx, span, "save_token", err, startTime)
	}()

	if userID == "" {
		err = fmt.Errorf("userID cannot be empty")
		return err
	}
	if token == nil {
		err = fmt.Errorf("token cannot be nil")
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Track if this is a new token (for atomic counter)
	_, existed := s.tokens[userID]

	// Encrypt token if encryptor is configured
	storedToken := new(*token)
	if s.encryptor != nil && s.encryptor.IsEnabled() {
		encrypted, err := s.encryptToken(token)
		if err != nil {
			return err
		}
		storedToken = encrypted
		s.logger.Debug("Saved encrypted token", "user_id", userID)
	} else {
		s.logger.Debug("Saved token", "user_id", userID)
	}

	s.tokens[userID] = storedToken

	// Update atomic counter if this is a new token
	if !existed {
		s.tokensCountAtomic.Add(1)
	}

	return nil
}

// encryptToken encrypts sensitive fields in an oauth2.Token
// Returns a new token with encrypted fields, leaving the original unchanged.
// IMPORTANT: Preserves the Extra field (id_token, scope) which is critical for OIDC flows.
// SECURITY: Encrypts access_token, refresh_token, and id_token (contains PII).
func (s *Store) encryptToken(token *oauth2.Token) (*oauth2.Token, error) {
	// Extract extra fields before creating new token (they're in a private field)
	extra := storage.ExtractTokenExtra(token)

	// Create a copy to avoid modifying the original
	encrypted := &oauth2.Token{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		Expiry:       token.Expiry,
		TokenType:    token.TokenType,
	}

	// Encrypt access token
	if encrypted.AccessToken != "" {
		enc, err := s.encryptor.Encrypt(encrypted.AccessToken)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt access token: %w", err)
		}
		encrypted.AccessToken = enc
	}

	// Encrypt refresh token
	if encrypted.RefreshToken != "" {
		enc, err := s.encryptor.Encrypt(encrypted.RefreshToken)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt refresh token: %w", err)
		}
		encrypted.RefreshToken = enc
	}

	// Encrypt sensitive extra fields (id_token contains PII)
	if extra != nil {
		encryptedExtra, err := storage.EncryptExtraFields(extra, s.encryptor)
		if err != nil {
			return nil, err
		}
		encrypted = encrypted.WithExtra(encryptedExtra)
	}

	return encrypted, nil
}

// decryptToken decrypts sensitive fields in an oauth2.Token
// Returns a new token with decrypted fields, leaving the original unchanged.
// IMPORTANT: Preserves the Extra field (id_token, scope) which is critical for OIDC flows.
// SECURITY: Decrypts access_token, refresh_token, and id_token (contains PII).
func (s *Store) decryptToken(token *oauth2.Token, encryptor *security.Encryptor) (*oauth2.Token, error) {
	// Extract extra fields before creating new token (they're in a private field)
	extra := storage.ExtractTokenExtra(token)

	// Create a copy to avoid modifying the stored version
	decrypted := &oauth2.Token{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		Expiry:       token.Expiry,
		TokenType:    token.TokenType,
	}

	// Decrypt access token
	if decrypted.AccessToken != "" {
		dec, err := encryptor.Decrypt(decrypted.AccessToken)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt access token: %w", err)
		}
		decrypted.AccessToken = dec
	}

	// Decrypt refresh token
	if decrypted.RefreshToken != "" {
		dec, err := encryptor.Decrypt(decrypted.RefreshToken)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt refresh token: %w", err)
		}
		decrypted.RefreshToken = dec
	}

	// Decrypt sensitive extra fields (id_token contains PII)
	if extra != nil {
		decryptedExtra, err := storage.DecryptExtraFields(extra, encryptor)
		if err != nil {
			return nil, err
		}
		decrypted = decrypted.WithExtra(decryptedExtra)
	}

	return decrypted, nil
}

// GetToken retrieves an oauth2.Token for a user and decrypts if necessary
func (s *Store) GetToken(ctx context.Context, userID string) (*oauth2.Token, error) {
	// Start span and track metrics
	ctx, span := s.startStorageSpan(ctx, "get_token")
	defer span.End()

	startTime := time.Now()
	var err error

	defer func() {
		s.recordStorageOperation(ctx, span, "get_token", err, startTime)
	}()

	s.mu.RLock()
	encryptor := s.encryptor
	token, ok := s.tokens[userID]
	s.mu.RUnlock()

	if !ok {
		// Unified provider-token layout: the provider token is not stored
		// under this key directly. Resolve key → userID → shared provider
		// entry (storage.UserProviderTokenStore). A key that is not a
		// provider-token reference falls through to ErrTokenNotFound.
		if uid, refErr := s.GetProviderTokenRef(ctx, userID); refErr == nil {
			var provTok *oauth2.Token
			provTok, err = s.GetUserProviderToken(ctx, uid)
			return provTok, err
		}
		err = fmt.Errorf("%w: %s", storage.ErrTokenNotFound, userID)
		return nil, err
	}

	// Check if expired with clock skew grace period (and no refresh token)
	// This prevents false expiration errors due to time synchronization issues
	if security.IsTokenExpired(token.Expiry) && token.RefreshToken == "" {
		err = fmt.Errorf("%w: %s", storage.ErrTokenExpired, userID)
		return nil, err
	}

	// Decrypt if encryptor is configured
	if encryptor != nil && encryptor.IsEnabled() {
		decrypted, decryptErr := s.decryptToken(token, encryptor)
		if decryptErr != nil {
			err = decryptErr
			return nil, err
		}
		return decrypted, nil
	}

	return new(*token), nil
}

// DeleteToken removes a token for a user
func (s *Store) DeleteToken(ctx context.Context, userID string) error {
	// Start span and track metrics
	ctx, span := s.startStorageSpan(ctx, "delete_token")
	defer span.End()

	startTime := time.Now()
	var err error

	defer func() {
		s.recordStorageOperation(ctx, span, "delete_token", err, startTime)
	}()

	s.mu.Lock()
	defer s.mu.Unlock()

	// Track if the token existed (for atomic counter)
	_, existed := s.tokens[userID]

	delete(s.tokens, userID)

	// Update atomic counter if token was deleted
	if existed {
		s.tokensCountAtomic.Add(-1)
	}

	s.logger.Debug("Deleted token", "user_id", userID)
	return nil
}

// SaveUserInfo saves user information
func (s *Store) SaveUserInfo(ctx context.Context, userID string, info *storage.UserInfo) error {
	ctx, span := s.startStorageSpan(ctx, "save_user_info")
	defer span.End()

	startTime := time.Now()
	var err error

	defer func() {
		s.recordStorageOperation(ctx, span, "save_user_info", err, startTime)
	}()

	if userID == "" {
		err = fmt.Errorf("userID cannot be empty")
		return err
	}
	if info == nil {
		err = fmt.Errorf("userInfo cannot be nil")
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.userInfo[userID] = info
	return nil
}

// GetUserInfo retrieves user information
func (s *Store) GetUserInfo(ctx context.Context, userID string) (*storage.UserInfo, error) {
	return lookupWithTracing(ctx, s, "get_user_info", s.userInfo, userID, storage.ErrUserInfoNotFound)
}

// ============================================================
// ClientStore Implementation
// ============================================================

// SaveClient saves a registered client and tracks IP for DoS protection
func (s *Store) SaveClient(ctx context.Context, client *storage.Client) error {
	// Start span and track metrics
	ctx, span := s.startStorageSpan(ctx, "save_client")
	defer span.End()

	startTime := time.Now()
	var err error

	defer func() {
		s.recordStorageOperation(ctx, span, "save_client", err, startTime)
	}()

	if client == nil || client.ClientID == "" {
		err = fmt.Errorf("invalid client")
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Track if this is a new client (for atomic counter)
	if s.revokedClients[client.ClientID] {
		err = storage.ErrClientNotFound
		return err
	}
	_, existed := s.clients[client.ClientID]

	s.clients[client.ClientID] = client

	// Update atomic counter if this is a new client
	if !existed {
		s.clientsCountAtomic.Add(1)
	}

	s.logger.Debug("Saved client", "client_id", client.ClientID)
	return nil
}

// DeleteClient removes a registered client by ID.
func (s *Store) DeleteClient(_ context.Context, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.clients[clientID]; !ok {
		return storage.ErrClientNotFound
	}
	delete(s.clients, clientID)
	s.revokedClients[clientID] = true
	s.clientsCountAtomic.Add(-1)
	return nil
}

func (s *Store) IsClientRevoked(_ context.Context, clientID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revokedClients[clientID], nil
}

// CheckIPLimit checks if an IP has reached the client registration limit
func (s *Store) CheckIPLimit(_ context.Context, ip string, maxClientsPerIP int) error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if maxClientsPerIP <= 0 {
		return nil // No limit
	}

	count := s.clientsPerIP[ip]
	if count >= maxClientsPerIP {
		// SECURITY: return the bare generic sentinel so the error value never
		// leaks the client IP or per-IP counts to clients/log sinks. Diagnostic
		// detail is preserved here in the structured log (parity with valkey).
		s.logger.Warn("Client registration limit reached",
			"ip", ip,
			"current_count", count,
			"max_allowed", maxClientsPerIP)
		return storage.ErrClientIPLimitExceeded
	}

	return nil
}

// TrackClientIP increments the registration count for the given IP address.
// The clientID parameter is accepted for interface compatibility but is not
// persisted by the in-memory store.
func (s *Store) TrackClientIP(_ context.Context, _ /* clientID */ string, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientsPerIP[ip]++
	return nil
}

// ============================================================
// Refresh Token Management (OAuth 2.1 Security)
// ============================================================

// SaveRefreshToken saves a refresh token mapping to user ID with expiry
// For OAuth 2.1 compliance, also tracks token family for reuse detection
func (s *Store) SaveRefreshToken(_ context.Context, refreshToken, userID string, expiresAt time.Time) error {
	if refreshToken == "" {
		return fmt.Errorf("refresh token cannot be empty")
	}
	if userID == "" {
		return fmt.Errorf("userID cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.refreshTokens[refreshToken] = userID
	s.refreshTokenExpiries[refreshToken] = expiresAt
	s.logger.Debug("Saved refresh token", "user_id", userID, "expires_at", expiresAt)
	return nil
}

// SaveRefreshTokenWithFamily saves a refresh token with family tracking for reuse detection
// This is the OAuth 2.1 compliant version that enables token theft detection
func (s *Store) SaveRefreshTokenWithFamily(_ context.Context, refreshToken, userID, clientID, familyID string, generation int, expiresAt time.Time) error {
	if refreshToken == "" {
		return fmt.Errorf("refresh token cannot be empty")
	}
	if userID == "" {
		return fmt.Errorf("userID cannot be empty")
	}
	if familyID == "" {
		return fmt.Errorf("family ID cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.revokedFamilies[familyID].After(time.Now()) {
		return storage.ErrRefreshTokenFamilyRevoked
	}

	// SECURITY: Enforce hard limit on family metadata to prevent memory exhaustion attacks
	// Check if we're adding a NEW family entry (not updating existing)
	if _, exists := s.refreshTokenFamilies[refreshToken]; !exists {
		currentCount := len(s.refreshTokenFamilies)
		if currentCount >= hardMaxFamilyMetadataEntries {
			s.logger.Error("CRITICAL: Refresh token family metadata limit exceeded - blocking save to prevent memory exhaustion",
				"current_count", currentCount,
				"hard_limit", hardMaxFamilyMetadataEntries,
				"user_id", userID,
				"client_id", clientID)
			return fmt.Errorf("refresh token family metadata limit exceeded (%d entries) - possible memory exhaustion attack", currentCount)
		}
	}
	if err := s.retainFamilyUntilLocked(familyID, expiresAt); err != nil {
		return err
	}

	// Save basic refresh token info
	s.refreshTokens[refreshToken] = userID
	s.refreshTokenExpiries[refreshToken] = expiresAt

	// Save family metadata for reuse detection
	s.refreshTokenFamilies[refreshToken] = &RefreshTokenFamily{
		FamilyID:   familyID,
		UserID:     userID,
		ClientID:   clientID,
		Generation: generation,
		IssuedAt:   time.Now(),
		Revoked:    false,
	}

	// Save token metadata for revocation tracking (OAuth 2.1 code reuse detection).
	// Preserve any existing metadata fields (e.g., Audience, Scopes) that may
	// have been set by saveTokenMetadata earlier in the flow.
	if existing, ok := s.tokenMetadata[refreshToken]; ok {
		existing.UserID = userID
		existing.ClientID = clientID
		existing.IssuedAt = time.Now()
		existing.TokenType = refreshTokenType
		if existing.FamilyID == "" {
			existing.FamilyID = familyID
		}
	} else {
		s.tokenMetadata[refreshToken] = &storage.TokenMetadata{
			UserID:    userID,
			ClientID:  clientID,
			IssuedAt:  time.Now(),
			TokenType: refreshTokenType,
			FamilyID:  familyID,
		}
	}

	s.logger.Debug("Saved refresh token with family tracking",
		"user_id", userID,
		"family_id", helpers.SafeTruncate(familyID, tokenIDLogLength),
		"generation", generation,
		"expires_at", expiresAt)
	return nil
}

// GetRefreshTokenFamily retrieves family metadata for a refresh token
func (s *Store) GetRefreshTokenFamily(_ context.Context, refreshToken string) (*storage.RefreshTokenFamilyMetadata, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	family, ok := s.refreshTokenFamilies[refreshToken]
	if !ok {
		return nil, storage.ErrRefreshTokenFamilyNotFound
	}

	// Convert internal type to interface type
	return &storage.RefreshTokenFamilyMetadata{
		FamilyID:   family.FamilyID,
		UserID:     family.UserID,
		ClientID:   family.ClientID,
		Generation: family.Generation,
		IssuedAt:   family.IssuedAt,
		Revoked:    family.Revoked,
		RevokedAt:  family.RevokedAt,
	}, nil
}

// GetActiveRefreshTokenByFamily returns the most recent (highest
// generation) non-revoked refresh token for the family along with the
// owning client ID (storage.ActiveRefreshTokenByFamilyStore). Linear
// scan, same shape as GetRefreshTokenFamilyByID.
//
// Returns ErrRefreshTokenFamilyRevoked when any member is revoked, which is
// the whole family, and ErrRefreshTokenFamilyNotFound when no entry matches at
// all. A revoked member wins over an active one, matching the Valkey store: a
// member added by a rotation that raced RevokeRefreshTokenFamily would
// otherwise be handed back as the family's active token.
func (s *Store) GetActiveRefreshTokenByFamily(_ context.Context, familyID string) (refreshToken, clientID string, err error) {
	if familyID == "" {
		return "", "", storage.ErrRefreshTokenFamilyNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var (
		bestToken    string
		bestClientID string
		bestGen      int
		bestFound    bool
		anyRevoked   bool
	)
	for token, family := range s.refreshTokenFamilies {
		if family.FamilyID != familyID {
			continue
		}
		if family.Revoked {
			anyRevoked = true
			continue
		}
		if !bestFound || family.Generation > bestGen {
			bestToken = token
			bestClientID = family.ClientID
			bestGen = family.Generation
			bestFound = true
		}
	}
	switch {
	case anyRevoked:
		return "", "", storage.ErrRefreshTokenFamilyRevoked
	case bestFound:
		return bestToken, bestClientID, nil
	default:
		return "", "", storage.ErrRefreshTokenFamilyNotFound
	}
}

// GetRefreshTokenFamilyByID returns family metadata indexed by family ID
// (storage.RefreshTokenFamilyByIDStore). The internal map is keyed by
// refresh token, so this is a linear scan over an entry count bounded by
// hardMaxFamilyMetadataEntries (50000). Cheap in practice; if it ever
// shows up in a profile, add a parallel familyID -> refreshToken index.
//
// A revoked member wins, matching the Valkey store: the Revoked flag is per
// member, and a member added by a rotation that raced RevokeRefreshTokenFamily
// would otherwise report the family as live and re-admit its tokens.
func (s *Store) GetRefreshTokenFamilyByID(_ context.Context, familyID string) (*storage.RefreshTokenFamilyMetadata, error) {
	if familyID == "" {
		return nil, storage.ErrRefreshTokenFamilyNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var live *storage.RefreshTokenFamilyMetadata
	for _, family := range s.refreshTokenFamilies {
		if family.FamilyID != familyID {
			continue
		}
		meta := &storage.RefreshTokenFamilyMetadata{
			FamilyID:   family.FamilyID,
			UserID:     family.UserID,
			ClientID:   family.ClientID,
			Generation: family.Generation,
			IssuedAt:   family.IssuedAt,
			Revoked:    family.Revoked,
			RevokedAt:  family.RevokedAt,
		}
		if meta.Revoked {
			return meta, nil
		}
		if live == nil {
			live = meta
		}
	}
	if live != nil {
		return live, nil
	}
	return nil, storage.ErrRefreshTokenFamilyNotFound
}

// RevokeRefreshTokenFamily revokes all tokens in a family (for reuse detection)
// This is called when token reuse is detected (OAuth 2.1 security requirement)
func (s *Store) RevokeRefreshTokenFamily(_ context.Context, familyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	revokedCount := 0
	now := time.Now()
	if familyID == "" {
		return fmt.Errorf("family ID cannot be empty")
	}
	if err := s.markFamilyRevokedLocked(familyID, now); err != nil {
		return err
	}

	// Find and revoke all tokens in this family
	for token, family := range s.refreshTokenFamilies {
		if family.FamilyID == familyID {
			family.Revoked = true
			family.RevokedAt = now // Track when revoked for cleanup purposes
			// Also delete the token to prevent any further use
			delete(s.refreshTokens, token)
			delete(s.refreshTokenExpiries, token)
			delete(s.tokens, token) // Also delete provider token mapping
			s.deleteProviderTokenRefLocked(token)
			revokedCount++
		}
	}

	if revokedCount > 0 {
		s.logger.Warn("Revoked refresh token family due to reuse detection",
			"family_id", helpers.SafeTruncate(familyID, tokenIDLogLength),
			"tokens_revoked", revokedCount)
	}

	return nil
}

// GetRefreshTokenInfo retrieves the user ID for a refresh token
// Returns error if token is not found or expired (with clock skew grace)
func (s *Store) GetRefreshTokenInfo(_ context.Context, refreshToken string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	userID, ok := s.refreshTokens[refreshToken]
	if !ok {
		return "", storage.ErrTokenNotFound
	}

	// Check if expired with clock skew grace period
	if expiresAt, hasExpiry := s.refreshTokenExpiries[refreshToken]; hasExpiry {
		if security.IsTokenExpired(expiresAt) {
			return "", storage.ErrTokenExpired
		}
	}

	return userID, nil
}

// DeleteRefreshToken removes a refresh token (used for rotation)
func (s *Store) DeleteRefreshToken(_ context.Context, refreshToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.refreshTokens, refreshToken)
	delete(s.refreshTokenExpiries, refreshToken)
	s.logger.Debug("Deleted refresh token (rotation)")
	return nil
}

// AtomicGetAndDeleteRefreshToken atomically retrieves and deletes a refresh token.
// This prevents race conditions in refresh token rotation and reuse detection.
// Returns the userID, clientID, and provider token if successful.
//
// SECURITY: This operation is atomic - only ONE concurrent request can succeed.
// All other concurrent requests will receive a "token not found" error.
// SECURITY: Returns clientID for client binding validation per OAuth 2.1 Section 6.
func (s *Store) AtomicGetAndDeleteRefreshToken(_ context.Context, refreshToken string) (string, string, *oauth2.Token, error) {
	s.mu.Lock() // MUST use write lock for atomic get-and-delete
	defer s.mu.Unlock()

	// Get user ID
	userID, ok := s.refreshTokens[refreshToken]
	if !ok {
		// Use typed error to allow callers to distinguish "not found" from transient errors
		return "", "", nil, fmt.Errorf("%w: "+storage.ErrMsgRefreshTokenNotFoundOrUsed, storage.ErrTokenNotFound)
	}

	// Check if expired with clock skew grace period
	if expiresAt, hasExpiry := s.refreshTokenExpiries[refreshToken]; hasExpiry {
		if security.IsTokenExpired(expiresAt) {
			// Use typed error to distinguish expiry from not-found
			return "", "", nil, fmt.Errorf("%w: refresh token expired", storage.ErrTokenExpired)
		}
	}

	// Get provider token
	providerToken, ok := s.tokens[refreshToken]
	if !ok {
		// Provider token missing is a not-found condition (token data incomplete)
		return "", "", nil, fmt.Errorf("%w: provider token not found", storage.ErrTokenNotFound)
	}

	// Get clientID from token metadata for client binding validation (OAuth 2.1 Section 6)
	var clientID string
	if metadata, hasMetadata := s.tokenMetadata[refreshToken]; hasMetadata {
		clientID = metadata.ClientID
	}

	// ATOMIC DELETE - ensures only one request succeeds
	delete(s.refreshTokens, refreshToken)
	delete(s.refreshTokenExpiries, refreshToken)
	delete(s.tokenMetadata, refreshToken) // Prevent metadata orphaning
	delete(s.tokens, refreshToken)        // CRITICAL: Also delete provider token to prevent memory leak
	// NOTE: We deliberately DON'T delete refreshTokenFamilies here!
	// Family metadata must persist to enable reuse detection (OAuth 2.1 requirement).
	// It will be cleaned up by the background cleanup goroutine after retention period.

	s.logger.Debug("Atomically retrieved and deleted refresh token",
		"user_id", userID,
		"client_id", clientID)

	return userID, clientID, providerToken, nil
}

// GetClient retrieves a client by ID
func (s *Store) GetClient(ctx context.Context, clientID string) (*storage.Client, error) {
	return lookupWithTracing(ctx, s, "get_client", s.clients, clientID, storage.ErrClientNotFound)
}

// ValidateClientSecret validates a client's secret using bcrypt
// Uses constant-time operations to prevent timing attacks
func (s *Store) ValidateClientSecret(ctx context.Context, clientID, clientSecret string) error {
	// SECURITY: Always perform the same operations to prevent timing attacks
	// that could reveal whether a client exists or not

	client, err := s.GetClient(ctx, clientID)

	// Determine which hash to use (real or dummy)
	// Use shared dummy hash constant for timing attack mitigation
	hashToCompare := storage.DummyBcryptHash
	isPublicClient := false

	if err == nil {
		if client.IsPublic() {
			isPublicClient = true
		} else if client.ClientSecretHash != "" {
			hashToCompare = client.ClientSecretHash
		}
	}

	// ALWAYS perform bcrypt comparison (constant-time by design)
	// This prevents timing attacks based on whether we skip the comparison
	bcryptErr := bcrypt.CompareHashAndPassword([]byte(hashToCompare), []byte(clientSecret))

	// For public clients, authentication always succeeds
	if isPublicClient && err == nil {
		return nil
	}

	// If client lookup failed, return error (but only after bcrypt comparison)
	if err != nil {
		return storage.ErrInvalidClientCredentials
	}

	// If bcrypt comparison failed, return error
	if bcryptErr != nil {
		return storage.ErrInvalidClientCredentials
	}

	return nil
}

// ListClients lists all registered clients
func (s *Store) ListClients(_ context.Context) ([]*storage.Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	clients := make([]*storage.Client, 0, len(s.clients))
	for _, client := range s.clients {
		clients = append(clients, client)
	}

	return clients, nil
}

// ============================================================
// FlowStore Implementation
// ============================================================

// SaveAuthorizationState saves the state of an ongoing authorization flow
// Stores by both StateID and ProviderState for dual lookup
func (s *Store) SaveAuthorizationState(_ context.Context, state *storage.AuthorizationState) error {
	if state == nil || state.StateID == "" {
		return fmt.Errorf(storage.ErrMsgInvalidAuthorizationState)
	}
	if state.ProviderState == "" {
		return fmt.Errorf(storage.ErrMsgProviderStateRequired)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Store by both StateID and ProviderState for dual lookup
	// ProviderState is used when validating provider callbacks
	s.authStates[state.StateID] = state
	s.authStates[state.ProviderState] = state
	s.logger.Debug("Saved authorization state", "state_id", state.StateID, "provider_state_prefix", helpers.SafeTruncate(state.ProviderState, tokenIDLogLength))
	return nil
}

// GetAuthorizationState retrieves an authorization state by StateID
func (s *Store) GetAuthorizationState(_ context.Context, stateID string) (*storage.AuthorizationState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	state, ok := s.authStates[stateID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", storage.ErrAuthorizationStateNotFound, stateID)
	}

	// Check if expired with clock skew grace period
	if state.HasExpired() {
		return nil, fmt.Errorf("%w: authorization state expired", storage.ErrTokenExpired)
	}

	return state, nil
}

// GetAuthorizationStateByProviderState retrieves an authorization state by provider state
// This is used during provider callback validation (separate from client state)
func (s *Store) GetAuthorizationStateByProviderState(_ context.Context, providerState string) (*storage.AuthorizationState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	state, ok := s.authStates[providerState]
	if !ok {
		return nil, fmt.Errorf("%w: provider state", storage.ErrAuthorizationStateNotFound)
	}

	// Check if expired with clock skew grace period
	if state.HasExpired() {
		return nil, fmt.Errorf("%w: authorization state expired", storage.ErrTokenExpired)
	}

	return state, nil
}

// DeleteAuthorizationState removes an authorization state
// Removes both the StateID and the ProviderState entries
func (s *Store) DeleteAuthorizationState(_ context.Context, stateID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Get the state first to find both keys
	state, ok := s.authStates[stateID]
	if ok {
		// Delete both the StateID and the ProviderState entries
		delete(s.authStates, state.StateID)
		delete(s.authStates, state.ProviderState)
		s.logger.Debug("Deleted authorization state (both entries)", "state_id", state.StateID)
	} else {
		// stateID might be the provider state, try direct delete
		delete(s.authStates, stateID)
		s.logger.Debug("Deleted authorization state", "state_id", stateID)
	}
	return nil
}

// SaveAuthorizationCode saves an issued authorization code
func (s *Store) SaveAuthorizationCode(ctx context.Context, code *storage.AuthorizationCode) error {
	// Start span and track metrics
	ctx, span := s.startStorageSpan(ctx, "save_authorization_code")
	defer span.End()

	startTime := time.Now()
	var err error

	defer func() {
		s.recordStorageOperation(ctx, span, "save_authorization_code", err, startTime)
	}()

	if code == nil || code.Code == "" {
		err = fmt.Errorf("invalid authorization code")
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.authCodes[code.Code] = code
	s.logger.Debug("Saved authorization code", "code_prefix", helpers.SafeTruncate(code.Code, tokenIDLogLength))
	return nil
}

// GetAuthorizationCode retrieves an authorization code without modifying it.
// The code is kept marked as "Used" to detect reuse attempts (OAuth 2.1 requirement).
// Expired/used codes are cleaned up by the background cleanup goroutine.
//
// NOTE: For actual code exchange, use AtomicCheckAndMarkAuthCodeUsed instead
// to prevent race conditions.
func (s *Store) GetAuthorizationCode(_ context.Context, code string) (*storage.AuthorizationCode, error) {
	s.mu.Lock() // Use write lock to ensure consistent read
	defer s.mu.Unlock()

	authCode, ok := s.authCodes[code]
	if !ok {
		return nil, storage.ErrAuthorizationCodeNotFound
	}

	// Check if expired with clock skew grace period
	if authCode.HasExpired() && !authCode.Used {
		return nil, fmt.Errorf("%w: authorization code expired", storage.ErrTokenExpired)
	}

	// Return a COPY to prevent caller from modifying our stored version
	codeCopy := *authCode
	return &codeCopy, nil
}

// AtomicCheckAndMarkAuthCodeUsed atomically checks if a code is unused and marks it as used.
// This prevents race conditions in authorization code reuse detection.
// Returns the auth code if successful, or an error if code is already used.
//
// SECURITY: This operation is atomic - only ONE concurrent request can succeed.
// All other concurrent requests will receive an "already used" error.
//
// IMPORTANT: The authCode is ONLY returned on reuse errors (Used=true) to enable
// detection and revocation. For other errors (not found, expired), nil is returned
// to prevent information leakage.
func (s *Store) AtomicCheckAndMarkAuthCodeUsed(_ context.Context, code string) (*storage.AuthorizationCode, error) {
	s.mu.Lock() // MUST use write lock for atomic check-and-set
	defer s.mu.Unlock()

	authCode, ok := s.authCodes[code]
	if !ok {
		// Not found - return nil to prevent information leakage
		return nil, storage.ErrAuthorizationCodeNotFound
	}

	// ATOMIC check-and-set: Only one thread can pass this check.
	// SECURITY: a used code is a reuse whatever its expiry (OAuth 2.1
	// §4.1.2); the caller needs userID/clientID to revoke its tokens.
	if authCode.Used {
		return authCode, storage.ErrAuthorizationCodeUsed
	}

	// Check if expired with clock skew grace period
	if authCode.HasExpired() {
		// Expired - return nil to prevent information leakage
		return nil, fmt.Errorf("%w: authorization code expired", storage.ErrTokenExpired)
	}

	// Mark as used atomically
	authCode.Used = true
	s.logger.Debug("Marked authorization code as used",
		"code_prefix", helpers.SafeTruncate(code, tokenIDLogLength))

	// Return the code for token issuance
	return authCode, nil
}

// DeleteAuthorizationCode removes an authorization code
func (s *Store) DeleteAuthorizationCode(_ context.Context, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.authCodes, code)
	s.logger.Debug("Deleted authorization code")
	return nil
}

// ============================================================
// Cleanup
// ============================================================

func (s *Store) cleanupLoop() {
	ticker := time.NewTicker(s.cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCleanup:
			return
		case <-ticker.C:
			s.cleanup()
		}
	}
}

// cleanupExpiredTokens removes expired provider tokens.
//
// For tokens without a provider RefreshToken, the access token expiry is
// authoritative and the entry is removed once it passes.
//
// For tokens with a provider RefreshToken, the entry is kept as long as
// the key is still tracked in refreshTokens (the MCP refresh token is
// still active). Once the MCP refresh token is consumed or expires (and
// is removed from refreshTokens by cleanupExpiredRefreshTokens or
// AtomicGetAndDeleteRefreshToken), the provider token becomes orphaned
// and is cleaned up here once the access token expiry has also passed.
func (s *Store) cleanupExpiredTokens() int {
	cleaned := 0
	for key, token := range s.tokens {
		if !security.IsTokenExpired(token.Expiry) {
			continue
		}
		if token.RefreshToken != "" {
			if _, active := s.refreshTokens[key]; active {
				continue
			}
		}
		delete(s.tokens, key)
		delete(s.userInfo, key)
		cleaned++
	}
	return cleaned
}

// cleanupExpiredAuthStates removes expired authorization states
func (s *Store) cleanupExpiredAuthStates() int {
	cleaned := 0
	for stateID, state := range s.authStates {
		if state.HasExpired() {
			delete(s.authStates, stateID)
			cleaned++
		}
	}
	return cleaned
}

// cleanupExpiredAuthCodes removes expired authorization codes, keeping a used
// one for storage.AuthorizationCodeRetention past its expiry.
func (s *Store) cleanupExpiredAuthCodes() int {
	cleaned := 0
	for code, authCode := range s.authCodes {
		grace := security.DefaultClockSkewGracePeriod
		if authCode.Used {
			grace += storage.AuthorizationCodeRetention
		}
		if security.IsTokenExpiredWithGracePeriod(authCode.ExpiresAt, grace) {
			delete(s.authCodes, code)
			cleaned++
		}
	}
	return cleaned
}

// cleanupExpiredRefreshTokens removes expired refresh tokens and their metadata
func (s *Store) cleanupExpiredRefreshTokens() int {
	cleaned := 0
	for refreshToken, expiresAt := range s.refreshTokenExpiries {
		if security.IsTokenExpired(expiresAt) {
			delete(s.refreshTokens, refreshToken)
			delete(s.refreshTokenExpiries, refreshToken)
			delete(s.refreshTokenFamilies, refreshToken)
			cleaned++
		}
	}
	return cleaned
}

// cleanupRevokedFamilies removes old revoked token family metadata
func (s *Store) cleanupRevokedFamilies() int {
	cleaned := 0
	retentionDays := s.revokedFamilyRetentionDays
	if retentionDays == 0 {
		retentionDays = 90
	}
	now := time.Now()
	threshold := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	for refreshToken, family := range s.refreshTokenFamilies {
		if family.Revoked {
			revokedTime := family.RevokedAt
			if revokedTime.IsZero() {
				revokedTime = family.IssuedAt
			}
			if revokedTime.Before(threshold) && !s.familyRetainUntil[family.FamilyID].After(now) {
				delete(s.refreshTokenFamilies, refreshToken)
				cleaned++
			}
		}
	}
	return cleaned
}

func (s *Store) cleanupExpiredFamilyRetention() int {
	now := time.Now()
	cleaned := 0
	for familyID, retainUntil := range s.familyRetainUntil {
		if !retainUntil.After(now) {
			delete(s.familyRetainUntil, familyID)
			cleaned++
		}
	}
	for familyID, retainUntil := range s.revokedFamilies {
		if !retainUntil.After(now) {
			delete(s.revokedFamilies, familyID)
			cleaned++
		}
	}
	return cleaned
}

// cleanupOrphanedMetadata removes token metadata for tokens that no longer exist
func (s *Store) cleanupOrphanedMetadata() int {
	now := time.Now()
	cleaned := 0
	for tokenID, metadata := range s.tokenMetadata {
		// The id_token metadata key is deliberately never registered via
		// SaveToken (it carries no provider-token mapping), so it is absent
		// from every token map and must not be treated as orphaned. Expire it
		// by its own ExpiresAt instead — the only mechanism that reclaims it in
		// this backend, since metadata otherwise dies with its token.
		if metadata.TokenType == "id" {
			if !metadata.ExpiresAt.IsZero() && now.After(metadata.ExpiresAt) {
				delete(s.tokenMetadata, tokenID)
				cleaned++
			}
			continue
		}
		_, existsAsToken := s.tokens[tokenID]
		_, existsAsRefresh := s.refreshTokens[tokenID]
		_, existsAsRef := s.providerTokenRefs[tokenID]
		if !existsAsToken && !existsAsRefresh && !existsAsRef {
			delete(s.tokenMetadata, tokenID)
			cleaned++
		}
	}
	return cleaned
}

func (s *Store) cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()

	cleaned := s.cleanupExpiredTokens()
	cleaned += s.cleanupExpiredAuthStates()
	cleaned += s.cleanupExpiredConsents()
	cleaned += s.cleanupExpiredAuthCodes()
	cleaned += s.cleanupExpiredRefreshTokens()
	cleaned += s.cleanupRevokedFamilies()
	cleaned += s.cleanupExpiredFamilyRetention()
	cleaned += s.cleanupExpiredProviderTokenRefs()
	cleaned += s.cleanupExpiredUserProviderTokens()
	cleaned += s.cleanupExpiredProviderRefreshLocks()
	cleaned += s.thirdPartyGrants.cleanup()
	cleaned += s.cleanupOrphanedMetadata()
	if r := s.revokedJTIs.Load(); r != nil {
		// revokedJTIs has its own lock; safe to call while holding s.mu
		// because the two locks never nest the other direction.
		cleaned += r.cleanupExpired()
	}

	familyCount := len(s.refreshTokenFamilies)
	if familyCount > maxFamilyMetadataEntries {
		s.logger.Warn("Refresh token family metadata approaching limit",
			"current_count", familyCount, "max_threshold", maxFamilyMetadataEntries)
	}

	if cleaned > 0 {
		s.logger.Debug("Cleaned up expired entries", "count", cleaned, "family_metadata_count", familyCount)
	}
}

// ============================================================
// TokenRevocationStore Implementation (OAuth 2.1 Security)
// ============================================================

// SaveTokenMetadata saves metadata for a token. Implements
// storage.TokenMetadataStore. IssuedAt and ExpiresAt are set by the caller
// and persisted as-is.
func (s *Store) SaveTokenMetadata(_ context.Context, tokenID string, metadata storage.TokenMetadata) error {
	if tokenID == "" || metadata.UserID == "" || metadata.ClientID == "" {
		return fmt.Errorf("tokenID, userID, and clientID cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if metadata.FamilyID != "" && (metadata.TokenType == "access" || metadata.TokenType == refreshTokenType) {
		retainUntil := metadata.ExpiresAt
		if metadata.RetainUntil.After(retainUntil) {
			retainUntil = metadata.RetainUntil
		}
		if err := s.retainFamilyUntilLocked(metadata.FamilyID, retainUntil); err != nil {
			return err
		}
	}
	s.tokenMetadata[tokenID] = &metadata

	s.logger.Debug("Saved token metadata",
		"token_type", metadata.TokenType,
		"user_id", metadata.UserID,
		"client_id", metadata.ClientID,
		"audience", metadata.Audience,
		"scopes", metadata.Scopes,
		"family_id", metadata.FamilyID)

	return nil
}

// retainFamilyUntilLocked preserves revocation state beyond deleted token metadata.
func (s *Store) retainFamilyUntilLocked(familyID string, retainUntil time.Time) error {
	if s.revokedFamilies[familyID].After(time.Now()) {
		return storage.ErrRefreshTokenFamilyRevoked
	}
	if retainUntil.IsZero() {
		return nil
	}
	current, exists := s.familyRetainUntil[familyID]
	if !retainUntil.After(current) {
		return nil
	}
	if !exists && len(s.familyRetainUntil) >= hardMaxFamilyMetadataEntries {
		return fmt.Errorf("token family retention limit exceeded (%d entries)", len(s.familyRetainUntil))
	}
	s.familyRetainUntil[familyID] = retainUntil
	return nil
}

// GetTokenMetadata retrieves metadata for a token (including RFC 8707 audience).
// Absence is signaled with storage.ErrTokenNotFound so callers can distinguish
// "no such token" from transient storage failures without string-matching.
func (s *Store) GetTokenMetadata(tokenID string) (*storage.TokenMetadata, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	metadata, exists := s.tokenMetadata[tokenID]
	if !exists {
		return nil, fmt.Errorf("token metadata: %w", storage.ErrTokenNotFound)
	}

	return metadata, nil
}

// RevokeAllTokensForUserClient revokes all tokens (access + refresh) for a specific user+client combination.
// This implements the OAuth 2.1 requirement for authorization code reuse detection.
// Returns the number of tokens revoked and any error encountered.
func (s *Store) RevokeAllTokensForUserClient(_ context.Context, userID, clientID string) (int, error) {
	if userID == "" || clientID == "" {
		return 0, fmt.Errorf("userID and clientID cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Step 1: Identify all tokens and families to revoke
	familiesToRevoke, tokensToRevoke := s.identifyTokensToRevoke(userID, clientID)

	// Step 2: Revoke entire token families
	revokedCount, revocationError := s.revokeFamilies(familiesToRevoke, userID, clientID)

	// Step 3: Revoke remaining tokens (access tokens, tokens without families)
	revokedCount += s.revokeRemainingTokens(tokensToRevoke, userID, clientID)

	if revokedCount > 0 {
		s.logger.Warn("Revoked all tokens for user+client",
			"user_id", userID,
			"client_id", clientID,
			"tokens_revoked", revokedCount,
			"reason", "authorization_code_reuse_detected")
	}

	return revokedCount, revocationError
}

// RevokeTokensForFamily revokes one refresh-token family and deletes every
// token issued to userID+clientID under it, leaving the user's other families
// intact. Implements storage.TokenFamilyRevocationStore.
func (s *Store) RevokeTokensForFamily(_ context.Context, userID, clientID, familyID string) (int, error) {
	if userID == "" || clientID == "" || familyID == "" {
		return 0, fmt.Errorf("userID, clientID and familyID cannot be empty")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	revokedCount, err := s.revokeFamily(familyID, time.Now(), userID, clientID)
	if err != nil {
		return revokedCount, err
	}
	for tokenID, metadata := range s.tokenMetadata {
		if metadata.UserID != userID || metadata.ClientID != clientID || metadata.FamilyID != familyID {
			continue
		}
		delete(s.tokens, tokenID)
		delete(s.tokenMetadata, tokenID)
		s.deleteProviderTokenRefLocked(tokenID)
		revokedCount++
	}

	if revokedCount > 0 {
		s.logger.Warn("Revoked refresh token family and its tokens",
			"user_id", userID,
			"client_id", clientID,
			"family_id", helpers.SafeTruncate(familyID, tokenIDLogLength),
			"tokens_revoked", revokedCount)
	}

	return revokedCount, nil
}

// identifyTokensToRevoke finds all tokens and families for a user+client. Must be called with lock held.
func (s *Store) identifyTokensToRevoke(userID, clientID string) (map[string]bool, []string) {
	familiesToRevoke := make(map[string]bool)
	tokensToRevoke := make([]string, 0)

	for tokenID, metadata := range s.tokenMetadata {
		if metadata.UserID != userID || metadata.ClientID != clientID {
			continue
		}
		tokensToRevoke = append(tokensToRevoke, tokenID)
		if family, hasFam := s.refreshTokenFamilies[tokenID]; hasFam {
			familiesToRevoke[family.FamilyID] = true
		}
	}

	return familiesToRevoke, tokensToRevoke
}

// revokeFamilies revokes all tokens in the given families. Must be called with lock held.
func (s *Store) revokeFamilies(familiesToRevoke map[string]bool, userID, clientID string) (int, error) {
	now := time.Now()
	revokedCount := 0
	var revocationError error

	for familyID := range familiesToRevoke {
		familyRevokedCount, err := s.revokeFamily(familyID, now, userID, clientID)
		revocationError = errors.Join(revocationError, err)
		revokedCount += familyRevokedCount

		if familyRevokedCount > 0 {
			s.logger.Info("Revoked entire refresh token family",
				"user_id", userID,
				"client_id", clientID,
				"family_id", helpers.SafeTruncate(familyID, tokenIDLogLength),
				"tokens_revoked", familyRevokedCount,
				"reason", "authorization_code_reuse_detected")
		}
	}

	return revokedCount, revocationError
}

// revokeFamily revokes all tokens in a single family. Must be called with lock held.
func (s *Store) revokeFamily(familyID string, now time.Time, userID, clientID string) (int, error) {
	if err := s.markFamilyRevokedLocked(familyID, now); err != nil {
		return 0, err
	}
	familyRevokedCount := 0

	for tokenID, family := range s.refreshTokenFamilies {
		if family.FamilyID != familyID {
			continue
		}
		// Mark family as revoked (keeps metadata for forensics/detection)
		// CRITICAL: Must update the map entry directly, not the loop copy
		s.refreshTokenFamilies[tokenID].Revoked = true
		s.refreshTokenFamilies[tokenID].RevokedAt = now

		// Delete the actual tokens
		delete(s.refreshTokens, tokenID)
		delete(s.refreshTokenExpiries, tokenID)
		delete(s.tokens, tokenID)
		delete(s.tokenMetadata, tokenID)
		s.deleteProviderTokenRefLocked(tokenID)

		familyRevokedCount++

		s.logger.Debug("Revoked token from family",
			"user_id", userID,
			"client_id", clientID,
			"token_id", helpers.SafeTruncate(tokenID, tokenIDLogLength),
			"family_id", helpers.SafeTruncate(familyID, tokenIDLogLength),
			"generation", family.Generation)
	}

	return familyRevokedCount, nil
}

// revokeRemainingTokens revokes tokens not already revoked via family revocation. Must be called with lock held.
func (s *Store) revokeRemainingTokens(tokensToRevoke []string, userID, clientID string) int {
	revokedCount := 0

	for _, tokenID := range tokensToRevoke {
		// Skip if already deleted as part of family revocation
		_, existsAsCopy := s.tokens[tokenID]
		_, existsAsRef := s.providerTokenRefs[tokenID]
		if !existsAsCopy && !existsAsRef {
			// The id_token metadata key has no backing token entry (it never
			// goes through SaveToken), so it is never reached by the token/ref
			// deletes above and would otherwise survive bulk revocation. It
			// still belongs to this user+client — delete it so reuse detection
			// tears the id_token session down with its siblings.
			if meta, hasMeta := s.tokenMetadata[tokenID]; hasMeta && meta.TokenType == "id" {
				delete(s.tokenMetadata, tokenID)
				revokedCount++
			}
			continue
		}

		delete(s.tokens, tokenID)
		delete(s.tokenMetadata, tokenID)
		s.deleteProviderTokenRefLocked(tokenID)
		revokedCount++

		s.logger.Debug("Revoked access token",
			"user_id", userID,
			"client_id", clientID,
			"token_id", helpers.SafeTruncate(tokenID, tokenIDLogLength))
	}

	return revokedCount
}

// GetTokensByUserClient retrieves all token IDs for a user+client combination.
// This is primarily for testing and debugging purposes.
func (s *Store) GetTokensByUserClient(_ context.Context, userID, clientID string) ([]string, error) {
	if userID == "" || clientID == "" {
		return nil, fmt.Errorf("userID and clientID cannot be empty")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	tokens := make([]string, 0)
	for tokenID, metadata := range s.tokenMetadata {
		if metadata.UserID == userID && metadata.ClientID == clientID {
			tokens = append(tokens, tokenID)
		}
	}

	return tokens, nil
}

// ============================================================
// Instrumentation Helpers
// ============================================================

// startStorageSpan starts a new span for a storage operation
// Returns a context with the span attached and the span itself
func (s *Store) startStorageSpan(ctx context.Context, operation string) (context.Context, trace.Span) {
	if s.tracer == nil {
		// Return a noop span so callers can unconditionally defer span.End() without
		// accidentally ending the parent span extracted from ctx.
		return ctx, trace.SpanFromContext(context.Background())
	}

	ctx, span := s.tracer.Start(ctx, fmt.Sprintf("storage.%s", operation),
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("operation", operation),
			attribute.String("storage.backend", storage.BackendMemory),
		))

	return ctx, span
}

// recordStorageOperation records metrics for a storage operation and sets span status
func (s *Store) recordStorageOperation(ctx context.Context, span trace.Span, operation string, err error, startTime time.Time) {
	if s.instrumentation == nil {
		return
	}

	durationMs := float64(time.Since(startTime).Milliseconds())
	result := "success"
	if err != nil {
		result = "error"
		// Set span error status
		if span != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
	} else if span != nil {
		// Set span success status
		span.SetStatus(codes.Ok, "")
	}

	// Record operation with count and duration
	s.instrumentation.Metrics().RecordStorageOperation(ctx, operation, result, durationMs)
}

// lookupWithTracing is a generic helper for read-only map lookups with tracing and metrics.
// It encapsulates the common pattern of starting a span, deferring metrics recording,
// acquiring a read lock, and performing a map lookup.
func lookupWithTracing[K comparable, V any](
	ctx context.Context,
	s *Store,
	operation string,
	m map[K]V,
	key K,
	notFoundErr error,
) (V, error) {
	ctx, span := s.startStorageSpan(ctx, operation)
	defer span.End()

	startTime := time.Now()
	var err error
	var zero V

	defer func() {
		s.recordStorageOperation(ctx, span, operation, err, startTime)
	}()

	s.mu.RLock()
	defer s.mu.RUnlock()

	value, ok := m[key]
	if !ok {
		err = fmt.Errorf("%w: %s", notFoundErr, fmt.Sprint(key))
		return zero, err
	}

	return value, nil
}
