package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

// Client type constants (also defined in root package constants.go)
// These are duplicated to avoid import cycles since root package imports server package
const (
	// ClientTypeConfidential represents a confidential OAuth client
	ClientTypeConfidential = "confidential"

	// ClientTypePublic represents a public OAuth client
	ClientTypePublic = "public"
)

// Token endpoint authentication method constants (RFC 7591)
// These are duplicated to avoid import cycles since root package imports server package
const (
	// TokenEndpointAuthMethodNone represents no authentication (public clients)
	TokenEndpointAuthMethodNone = "none"

	// TokenEndpointAuthMethodBasic represents HTTP Basic authentication
	TokenEndpointAuthMethodBasic = "client_secret_basic"

	// TokenEndpointAuthMethodPost represents POST form parameters
	TokenEndpointAuthMethodPost = "client_secret_post"

	// TokenEndpointAuthMethodClientSecretJWT represents an HMAC client
	// assertion keyed by the client secret (OIDC Core section 9).
	TokenEndpointAuthMethodClientSecretJWT = "client_secret_jwt"
)

// RegisterClient registers a new OAuth client with IP-based DoS protection
// tokenEndpointAuthMethod determines how the client authenticates at the token endpoint:
// - "none": Public client (no secret, PKCE-only auth) - used by native/CLI apps
// - "client_secret_basic": Confidential client (Basic Auth with secret) - default
// - "client_secret_post": Confidential client (POST form with secret)
//
// Security: This function validates redirect URIs against the security configuration
// (ProductionMode, AllowPrivateIPRedirectURIs, etc.) to prevent SSRF and open redirect attacks.
func (s *Server) RegisterClient(ctx context.Context, clientName, clientType, tokenEndpointAuthMethod string, redirectURIs []string, scopes []string, clientIP string, maxClientsPerIP int) (*storage.Client, string, error) {
	result, err := s.RegisterClientV2(ctx, clientName, clientType, tokenEndpointAuthMethod, redirectURIs, scopes, clientIP, maxClientsPerIP)
	if err != nil {
		return nil, "", err
	}
	return result.Client, result.ClientSecret, nil
}

// RegisterClientResult carries both the client secret and the per-client
// registration access token issued at registration time (RFC 7591 §3.2.1 /
// RFC 7592 §2). The registration access token is returned in plaintext exactly once
// and must be included in the DCR response by the handler.
type RegisterClientResult struct {
	Client            *storage.Client
	ClientSecret      string // empty for public clients
	RegistrationToken string // plaintext registration access token (RFC 7592)
}

// RegisterClientV2 is the registration path that carries the registration
// access token back to the handler. It replaces RegisterClient once all call
// sites are migrated.
func (s *Server) RegisterClientV2(ctx context.Context, clientName, clientType, tokenEndpointAuthMethod string, redirectURIs []string, scopes []string, clientIP string, maxClientsPerIP int) (*RegisterClientResult, error) {
	return s.RegisterClientWithKeys(ctx, clientName, clientType, tokenEndpointAuthMethod, redirectURIs, scopes, clientIP, maxClientsPerIP, nil, "")
}

// RegisterClientWithKeys registers a client with validated inline signing credentials.
func (s *Server) RegisterClientWithKeys(ctx context.Context, clientName, clientType, tokenEndpointAuthMethod string, redirectURIs []string, scopes []string, clientIP string, maxClientsPerIP int, jwks json.RawMessage, algorithm string) (*RegisterClientResult, error) {
	if clientType != "" && clientType != ClientTypePublic && clientType != ClientTypeConfidential {
		return nil, fmt.Errorf("unsupported client type")
	}
	if clientType == ClientTypePublic && tokenEndpointAuthMethod != "" && tokenEndpointAuthMethod != TokenEndpointAuthMethodNone {
		return nil, fmt.Errorf("public clients must use token_endpoint_auth_method none")
	}
	if err := ValidateClientKeyMetadata(tokenEndpointAuthMethod, jwks, algorithm, ""); err != nil {
		return nil, err
	}
	if err := s.clientStore.CheckIPLimit(ctx, clientIP, maxClientsPerIP); err != nil {
		return nil, err
	}

	if err := s.validateRedirectURIsWithAudit(ctx, redirectURIs, clientIP); err != nil {
		return nil, err
	}

	clientID := generateRandomToken()
	clientType, tokenEndpointAuthMethod = resolveClientTypeAndAuthMethod(clientType, tokenEndpointAuthMethod)
	secretType := clientType
	if tokenEndpointAuthMethod == TokenEndpointAuthMethodPrivateKeyJWT {
		secretType = ClientTypePublic
	}
	clientSecret, clientSecretHash, err := generateClientSecret(secretType)
	if err != nil {
		return nil, err
	}

	registrationToken, registrationTokenHash, err := GenerateRegistrationAccessToken()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	client := &storage.Client{
		JWKS:                        append(json.RawMessage(nil), jwks...),
		TokenEndpointAuthSigningAlg: algorithm,
		ClientID:                    clientID,
		ClientSecretHash:            clientSecretHash,
		ClientType:                  clientType,
		RedirectURIs:                redirectURIs,
		TokenEndpointAuthMethod:     tokenEndpointAuthMethod,
		GrantTypes:                  []string{grantTypeAuthorizationCode, "refresh_token"},
		ResponseTypes:               []string{responseTypeCode},
		ClientName:                  clientName,
		Scopes:                      scopes,
		CreatedAt:                   now,
		RegistrationAccessTokenHash: registrationTokenHash,
	}
	if err := s.EncryptClientSecret(client, clientSecret, registrationToken); err != nil {
		return nil, fmt.Errorf("protect client credential: %w", err)
	}

	if err := s.clientStore.SaveClient(ctx, client); err != nil {
		return nil, fmt.Errorf("failed to save client: %w", err)
	}

	s.trackClientIPAndLog(ctx, client, clientSecret, clientIP)
	return &RegisterClientResult{
		Client:            client,
		ClientSecret:      clientSecret,
		RegistrationToken: registrationToken,
	}, nil
}

// EnsureConfidentialClient idempotently seeds a confidential OAuth client with
// a caller-supplied id and secret. Unlike RegisterClientV2 (which generates a
// random id and secret), this is used to declaratively provision a known
// confidential client -- e.g. a token-exchange broker -- from a secret mounted
// at startup, so that a wiped client store self-heals.
//
// It is idempotent: if a client with the given id already exists and its stored
// secret hash matches the supplied secret, it is left untouched. Otherwise the
// client record is (re)written with a fresh bcrypt hash of the supplied secret.
// Returns whether the store was written (true) or already up to date (false).
// A pre-registered client_id is refused.
func (s *Server) EnsureConfidentialClient(ctx context.Context, clientID, clientSecret string, scopes []string) (seeded bool, err error) {
	if clientID == "" || clientSecret == "" {
		return false, fmt.Errorf("client id and secret are required")
	}
	if err := s.refusePreRegisteredClientID(clientID); err != nil {
		return false, err
	}

	existing, err := s.clientStore.GetClient(ctx, clientID)
	if err != nil && !errors.Is(err, storage.ErrClientNotFound) {
		return false, fmt.Errorf("failed to look up client %q: %w", clientID, err)
	}

	// Already present with a matching secret: nothing to do.
	if existing != nil && existing.IsConfidential() && existing.ClientSecretHash != "" {
		if bcrypt.CompareHashAndPassword([]byte(existing.ClientSecretHash), []byte(clientSecret)) == nil {
			return false, nil
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(clientSecret), bcrypt.DefaultCost)
	if err != nil {
		return false, fmt.Errorf("failed to hash client secret: %w", err)
	}

	now := time.Now()
	client := &storage.Client{
		ClientID:                clientID,
		ClientSecretHash:        string(hash),
		ClientType:              ClientTypeConfidential,
		TokenEndpointAuthMethod: TokenEndpointAuthMethodBasic,
		GrantTypes:              []string{"client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"},
		ClientName:              clientID,
		Scopes:                  scopes,
		UpdatedAt:               now,
	}
	if existing != nil {
		client.CreatedAt = existing.CreatedAt
		client.RedirectURIs = existing.RedirectURIs
		client.RegistrationAccessTokenHash = existing.RegistrationAccessTokenHash
	} else {
		client.CreatedAt = now
	}

	if err := s.clientStore.SaveClient(ctx, client); err != nil {
		return false, fmt.Errorf("failed to save client %q: %w", clientID, err)
	}

	s.Logger.Info("Seeded confidential OAuth client", paramClientID, clientID)
	return true, nil
}

// validateRedirectURIsWithAudit validates redirect URIs and logs failures for auditing.
func (s *Server) validateRedirectURIsWithAudit(ctx context.Context, redirectURIs []string, clientIP string) error {
	if err := s.ValidateRedirectURIsForRegistration(ctx, redirectURIs); err != nil {
		category := GetRedirectURIErrorCategory(err)
		s.Auditor.LogEvent(ctx, security.Event{
			Type: security.EventClientRegistrationRejected,
			Details: map[string]any{
				logKeyReason: "redirect_uri_validation_failed",
				"category":   category,
				"client_ip":  clientIP,
			},
		})
		s.Logger.Warn("Client registration rejected: redirect URI validation failed",
			logKeyError, err.Error(),
			"client_ip", clientIP)
		return fmt.Errorf("%w: %w", ErrRedirectURIRejected, err)
	}
	return nil
}

// resolveClientTypeAndAuthMethod determines the client type and auth method.
// Per RFC 7591 Section 2: token_endpoint_auth_method determines client type.
func resolveClientTypeAndAuthMethod(clientType, tokenEndpointAuthMethod string) (string, string) {
	if tokenEndpointAuthMethod == TokenEndpointAuthMethodPrivateKeyJWT {
		clientType = ClientTypeConfidential
	} else if tokenEndpointAuthMethod == TokenEndpointAuthMethodNone {
		clientType = ClientTypePublic
	} else if clientType == "" {
		clientType = ClientTypeConfidential
	}

	if tokenEndpointAuthMethod == "" {
		if clientType == ClientTypePublic {
			tokenEndpointAuthMethod = TokenEndpointAuthMethodNone
		} else {
			tokenEndpointAuthMethod = TokenEndpointAuthMethodBasic
		}
	}

	return clientType, tokenEndpointAuthMethod
}

// generateClientSecret generates a secret for confidential clients.
func generateClientSecret(clientType string) (string, string, error) {
	if clientType != ClientTypeConfidential {
		return "", "", nil
	}

	clientSecret := generateRandomToken()
	hash, err := bcrypt.GenerateFromPassword([]byte(clientSecret), bcrypt.DefaultCost)
	if err != nil {
		return "", "", fmt.Errorf("failed to hash client secret: %w", err)
	}
	return clientSecret, string(hash), nil
}

// GenerateRegistrationAccessToken generates a high-entropy per-client registration
// access token (RFC 7592) and returns the plaintext and its bcrypt hash.
func GenerateRegistrationAccessToken() (plaintext, hash string, err error) {
	token := generateRandomToken()
	h, err := bcrypt.GenerateFromPassword([]byte(token), bcrypt.DefaultCost)
	if err != nil {
		return "", "", fmt.Errorf("failed to hash registration access token: %w", err)
	}
	return token, string(h), nil
}

// trackClientIPAndLog tracks the IP for DoS protection and logs the registration.
func (s *Server) trackClientIPAndLog(ctx context.Context, client *storage.Client, _ /* clientSecret - not logged for security */, clientIP string) {
	if tracker, ok := s.clientStore.(storage.ClientIPTracker); ok {
		if err := tracker.TrackClientIP(context.WithoutCancel(ctx), client.ClientID, clientIP); err != nil {
			s.Logger.Warn("failed to track client IP", paramClientID, client.ClientID, "ip", clientIP, logKeyError, err)
		}
	}

	s.Auditor.LogClientRegistered(ctx, client.ClientID, client.ClientType, clientIP)

	s.Logger.Debug("Registered new OAuth client",
		paramClientID, client.ClientID,
		"client_name", client.ClientName,
		"client_type", client.ClientType,
		"token_endpoint_auth_method", client.TokenEndpointAuthMethod,
		"client_ip", clientIP)
}

// ValidateClientCredentials checks a confidential client's secret. Rejected
// credentials are storage.ErrInvalidClientCredentials; a store that did not
// answer is ErrStorageUnavailable, never a rejection.
//
// With WithClientSecretCache, a secret that passed is accepted again without
// bcrypt while the client's stored hash is the one it matched.
func (s *Server) ValidateClientCredentials(ctx context.Context, clientID, clientSecret string) error {
	if cached, err := s.ValidateCachedClientCredentials(ctx, clientID, clientSecret); err != nil || cached {
		return err
	}
	// The hash read before and after the check is the one the store checked
	// against when both are the same: bcrypt salts every hash, so a rotation
	// in between changes it. Only then is the secret cached.
	var before string
	if s.clientSecretCache != nil {
		before = s.storedClientSecretHash(ctx, clientID)
	}
	err := s.clientStore.ValidateClientSecret(ctx, clientID, clientSecret)
	if storage.IsTransientError(err) {
		return s.storageUnavailable(ctx, "validate client credentials", clientID, "", err)
	}
	if err == nil && before != "" && s.storedClientSecretHash(ctx, clientID) == before {
		s.clientSecretCache.remember(clientID, clientSecret, before)
	}
	return err
}

// GetClient resolves configured or stored registrations before discovering a
// Client ID Metadata Document (CIMD draft 03 section 9.1). A storage failure
// returns ErrStorageUnavailable without discovery. Discovery restrictions return
// ErrClientMetadataNotAllowed; other metadata fetch errors pass through unchanged.
func (s *Server) GetClient(ctx context.Context, clientID string) (*storage.Client, error) {
	if isClientIDMetadataDocumentURL(clientID) {
		client, err := s.GetRegisteredClient(ctx, clientID)
		if !errors.Is(err, storage.ErrClientNotFound) {
			return client, err
		}
	}
	client, err := s.getOrFetchClient(ctx, clientID)
	if err != nil && !isClientIDMetadataDocumentURL(clientID) && storage.IsTransientError(err) {
		return nil, s.storageUnavailable(ctx, "load client", clientID, "", err)
	}
	return client, err
}

// SaveClient persists an updated client record. A pre-registered client_id
// is refused.
func (s *Server) SaveClient(ctx context.Context, client *storage.Client) error {
	if client != nil {
		if err := s.refusePreRegisteredClientID(client.ClientID); err != nil {
			return err
		}
	}
	return s.clientStore.SaveClient(ctx, client)
}

// DeleteClient permanently retires a client ID (RFC 7592 §2.3).
func (s *Server) DeleteClient(ctx context.Context, clientID string) error {
	if _, ok := s.clientStore.(storage.ClientRevocationStore); !ok {
		return fmt.Errorf("client store does not support durable client revocation")
	}
	if err := s.clientStore.DeleteClient(ctx, clientID); err != nil {
		return err
	}
	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventClientDeleted, ClientID: clientID,
		Details: map[string]any{logKeyReason: "client_deleted", logKeySeverity: "info"},
	})
	return nil
}

// CanRegisterWithTrustedScheme checks if a registration request can proceed without
// an InitialAccessToken based on the redirect URIs using trusted custom URI schemes.
//
// This enables compatibility with MCP clients like Cursor that don't support
// initial access tokens, while maintaining security for other clients.
//
// Security: Custom URI schemes are harder to hijack than web URLs, but protection
// varies by platform (strong on Android App Links, moderate on macOS/Windows/iOS,
// weak on Linux). PKCE is the primary security control and is always enforced.
// See docs/security.md for platform-specific considerations.
//
// Parameters:
//   - redirectURIs: The redirect URIs from the registration request
//
// Returns:
//   - allowed: true if registration can proceed without a token
//   - scheme: the first trusted scheme found (for audit logging), empty if not allowed
//   - error: validation error if any URI is invalid
func (s *Server) CanRegisterWithTrustedScheme(redirectURIs []string) (allowed bool, scheme string, err error) {
	// No trusted schemes configured - require token
	// Use the pre-computed map for O(1) lookup
	if len(s.Config.trustedSchemesMap) == 0 {
		return false, "", nil
	}

	// No redirect URIs provided - require token
	if len(redirectURIs) == 0 {
		return false, "", nil
	}

	// Strict matching is enabled by default unless explicitly disabled
	strictMatching := !s.Config.DisableStrictSchemeMatching

	var firstTrustedScheme string
	trustedCount := 0

	for _, uri := range redirectURIs {
		parsed, err := url.Parse(uri)
		if err != nil {
			// Invalid URI - cannot determine scheme, require token for safety
			return false, "", fmt.Errorf("invalid redirect URI: %w", err)
		}

		// Normalize scheme to lowercase for case-insensitive matching (RFC 3986)
		uriScheme := strings.ToLower(parsed.Scheme)
		if uriScheme == "" {
			// No scheme - require token for safety
			return false, "", fmt.Errorf("redirect URI missing scheme: %s", uri)
		}

		if s.Config.trustedSchemesMap[uriScheme] {
			trustedCount++
			if firstTrustedScheme == "" {
				firstTrustedScheme = uriScheme
			}
		} else if strictMatching {
			// Strict mode: all URIs must use trusted schemes
			// Found an untrusted scheme, require token
			return false, "", nil
		}
	}

	// At least one trusted scheme must be found
	if trustedCount == 0 {
		return false, "", nil
	}

	return true, firstTrustedScheme, nil
}

// CanRegisterWithTrustedRedirectURI reports whether a registration request can
// proceed without an InitialAccessToken because every redirect URI in the
// request matches an entry in TrustedPublicRegistrationRedirectURIs after RFC 3986
// normalization. Strict matching is the only mode: a permissive variant (matching
// any URI when at least one matches) would allow an attacker to attach arbitrary
// callbacks alongside a trusted one. A single non-matching URI causes the request
// to fall through to the token gate.
//
// Returns the first matched (canonical) URI for audit logging.
func (s *Server) CanRegisterWithTrustedRedirectURI(redirectURIs []string) (allowed bool, matchedURI string, err error) {
	if len(s.Config.trustedRedirectURIsSet) == 0 || len(redirectURIs) == 0 {
		return false, "", nil
	}

	var firstMatch string
	for _, uri := range redirectURIs {
		canonical := helpers.NormalizeURL(uri)
		if !s.Config.trustedRedirectURIsSet[canonical] {
			return false, "", nil
		}
		if firstMatch == "" {
			firstMatch = canonical
		}
	}

	return true, firstMatch, nil
}

// GetRegisteredClient loads registered or configured metadata without fetching a URL.
func (s *Server) GetRegisteredClient(ctx context.Context, clientID string) (*storage.Client, error) {
	if client, ok := s.preRegisteredClients[clientID]; ok {
		return clonePreRegisteredClient(client), nil
	}
	client, err := s.clientStore.GetClient(ctx, clientID)
	if storage.IsTransientError(err) {
		return nil, s.storageUnavailable(ctx, "load registered client", clientID, "", err)
	}
	return client, err
}
