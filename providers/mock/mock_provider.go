// Package mock provides mock implementations of the Provider interface for testing.
package mock

import (
	"context"
	"fmt"
	"net/url"
	"sync"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

// Provider is a mock implementation of the Provider interface for testing.
// It also implements JWKSProvider for testing JWKS-based validation.
type Provider struct {
	// NameFunc is called when Name() is invoked
	NameFunc func() string

	// DefaultScopesFunc is called when DefaultScopes() is invoked
	DefaultScopesFunc func() []string

	// AuthorizationURLFunc is called when AuthorizationURL() is invoked
	AuthorizationURLFunc func(state string, codeChallenge string, codeChallengeMethod string, scopes []string, opts *providers.AuthorizationURLOptions) string

	// ExchangeCodeFunc is called when ExchangeCode() is invoked
	ExchangeCodeFunc func(ctx context.Context, code string, codeVerifier string) (*oauth2.Token, error)

	// ValidateTokenFunc is called when ValidateToken() is invoked
	ValidateTokenFunc func(ctx context.Context, accessToken string) (*providers.UserInfo, error)

	// RefreshTokenFunc is called when RefreshToken() is invoked
	RefreshTokenFunc func(ctx context.Context, refreshToken string) (*oauth2.Token, error)

	// RevokeTokenFunc is called when RevokeToken() is invoked
	RevokeTokenFunc func(ctx context.Context, token string) error

	// HealthCheckFunc is called when HealthCheck() is invoked
	HealthCheckFunc func(ctx context.Context) error

	// JWKSURIFunc is called when JWKSURI() is invoked (for JWKSProvider interface)
	JWKSURIFunc func(ctx context.Context) (string, error)

	// IssuerURLFunc is called when IssuerURL() is invoked (for JWKSProvider interface)
	IssuerURLFunc func() string

	// AuthorizationServerMetadataFunc is called when
	// AuthorizationServerMetadata() is invoked (for
	// AuthorizationServerMetadataProvider). Nil reports no metadata, as for
	// an authorization server the provider does not know.
	AuthorizationServerMetadataFunc func() oidc.DiscoveryDocument

	// CallCounts tracks how many times each method was called
	CallCounts map[string]int

	// mu protects CallCounts from concurrent access
	mu sync.RWMutex
}

// buildOIDCParams builds URL query parameters from OIDC authorization options.
// Returns an empty string if opts is nil or contains no parameters.
func buildOIDCParams(opts *providers.AuthorizationURLOptions) string {
	if opts == nil {
		return ""
	}

	var params string
	if opts.Prompt != "" {
		params += "&prompt=" + url.QueryEscape(opts.Prompt)
	}
	if opts.LoginHint != "" {
		params += "&login_hint=" + url.QueryEscape(opts.LoginHint)
	}
	if opts.IDTokenHint != "" {
		params += "&id_token_hint=" + url.QueryEscape(opts.IDTokenHint)
	}
	if opts.MaxAge != nil {
		params += fmt.Sprintf("&max_age=%d", *opts.MaxAge)
	}
	if opts.ACRValues != "" {
		params += "&acr_values=" + url.QueryEscape(opts.ACRValues)
	}
	if opts.Nonce != "" {
		params += "&nonce=" + url.QueryEscape(opts.Nonce)
	}
	return params
}

// NewProvider creates a new mock provider with default implementations
func NewProvider() *Provider {
	return &Provider{
		CallCounts: make(map[string]int),
		NameFunc: func() string {
			return "mock"
		},
		DefaultScopesFunc: func() []string {
			return []string{"openid", "email", "profile"}
		},
		AuthorizationURLFunc: func(state, codeChallenge, codeChallengeMethod string, _ []string, opts *providers.AuthorizationURLOptions) string {
			authURL := fmt.Sprintf("https://mock.example.com/authorize?state=%s&code_challenge=%s&code_challenge_method=%s",
				url.QueryEscape(state), url.QueryEscape(codeChallenge), url.QueryEscape(codeChallengeMethod))
			authURL += buildOIDCParams(opts)
			return authURL
		},
		ExchangeCodeFunc: func(_ context.Context, _ string, _ string) (*oauth2.Token, error) {
			return &oauth2.Token{
				AccessToken:  "mock-access-token",
				TokenType:    "Bearer",
				RefreshToken: "mock-refresh-token",
			}, nil
		},
		ValidateTokenFunc: func(_ context.Context, _ string) (*providers.UserInfo, error) {
			return &providers.UserInfo{
				ID:            "mock-user-123",
				Email:         "mock@example.com",
				EmailVerified: true,
				Name:          "Mock User",
				GivenName:     "Mock",
				FamilyName:    "User",
			}, nil
		},
		RefreshTokenFunc: func(_ context.Context, _ string) (*oauth2.Token, error) {
			return &oauth2.Token{
				AccessToken:  "new-mock-access-token",
				TokenType:    "Bearer",
				RefreshToken: "new-mock-refresh-token",
			}, nil
		},
		RevokeTokenFunc: func(_ context.Context, _ string) error {
			return nil
		},
		HealthCheckFunc: func(_ context.Context) error {
			return nil // Healthy by default
		},
	}
}

// Name returns the provider name
func (m *Provider) Name() string {
	// LOCK PATTERN: Lock only to update counter and read function reference
	// Release lock BEFORE calling user function to prevent deadlocks
	// (user function might call other mock methods)
	m.mu.Lock()
	m.CallCounts["Name"]++
	fn := m.NameFunc
	m.mu.Unlock()

	// Call user function WITHOUT holding lock (deadlock prevention)
	if fn == nil {
		return "mock" // Safe default
	}
	return fn()
}

// DefaultScopes returns the provider's default scopes
func (m *Provider) DefaultScopes() []string {
	m.mu.Lock()
	m.CallCounts["DefaultScopes"]++
	fn := m.DefaultScopesFunc
	m.mu.Unlock()

	if fn == nil {
		return []string{"openid", "email", "profile"} // Safe default
	}
	return fn()
}

// AuthorizationURL generates the URL to redirect users for authentication
func (m *Provider) AuthorizationURL(state string, codeChallenge string, codeChallengeMethod string, scopes []string, opts *providers.AuthorizationURLOptions) string {
	m.mu.Lock()
	m.CallCounts["AuthorizationURL"]++
	fn := m.AuthorizationURLFunc
	m.mu.Unlock()
	if fn == nil {
		return "https://mock.example.com/authorize?state=" + state // Safe default
	}
	return fn(state, codeChallenge, codeChallengeMethod, scopes, opts)
}

// ExchangeCode exchanges an authorization code for tokens
func (m *Provider) ExchangeCode(ctx context.Context, code string, codeVerifier string) (*oauth2.Token, error) {
	m.mu.Lock()
	m.CallCounts["ExchangeCode"]++
	fn := m.ExchangeCodeFunc
	m.mu.Unlock()
	if fn == nil {
		return nil, fmt.Errorf("ExchangeCodeFunc not configured")
	}
	return fn(ctx, code, codeVerifier)
}

// ValidateToken validates an access token and returns user information
func (m *Provider) ValidateToken(ctx context.Context, accessToken string) (*providers.UserInfo, error) {
	m.mu.Lock()
	m.CallCounts["ValidateToken"]++
	fn := m.ValidateTokenFunc
	m.mu.Unlock()
	if fn == nil {
		return nil, fmt.Errorf("ValidateTokenFunc not configured")
	}
	return fn(ctx, accessToken)
}

// RefreshToken refreshes an expired token using a refresh token
func (m *Provider) RefreshToken(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	m.mu.Lock()
	m.CallCounts["RefreshToken"]++
	fn := m.RefreshTokenFunc
	m.mu.Unlock()
	if fn == nil {
		return nil, fmt.Errorf("RefreshTokenFunc not configured")
	}
	return fn(ctx, refreshToken)
}

// RevokeToken revokes a token at the provider
func (m *Provider) RevokeToken(ctx context.Context, token string) error {
	m.mu.Lock()
	m.CallCounts["RevokeToken"]++
	fn := m.RevokeTokenFunc
	m.mu.Unlock()
	if fn == nil {
		return fmt.Errorf("RevokeTokenFunc not configured")
	}
	return fn(ctx, token)
}

// HealthCheck verifies that the provider is reachable and functioning correctly
func (m *Provider) HealthCheck(ctx context.Context) error {
	m.mu.Lock()
	m.CallCounts["HealthCheck"]++
	fn := m.HealthCheckFunc
	m.mu.Unlock()
	if fn == nil {
		return nil // Healthy by default
	}
	return fn(ctx)
}

// ResetCallCounts resets all call counters
func (m *Provider) ResetCallCounts() {
	m.mu.Lock()
	m.CallCounts = make(map[string]int)
	m.mu.Unlock()
}

// GetCallCount returns the number of times a method was called
func (m *Provider) GetCallCount(method string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.CallCounts[method]
}

// JWKSURI returns the JWKS URI for JWT signature verification.
// This implements the JWKSProvider interface for testing SSO token forwarding.
func (m *Provider) JWKSURI(ctx context.Context) (string, error) {
	m.mu.Lock()
	m.CallCounts["JWKSURI"]++
	fn := m.JWKSURIFunc
	m.mu.Unlock()
	if fn == nil {
		// Default: return a mock JWKS URI
		return "https://mock.example.com/.well-known/jwks.json", nil
	}
	return fn(ctx)
}

// IssuerURL returns the issuer URL for JWT validation.
// This implements the JWKSProvider interface for testing SSO token forwarding.
func (m *Provider) IssuerURL() string {
	m.mu.Lock()
	m.CallCounts["IssuerURL"]++
	fn := m.IssuerURLFunc
	m.mu.Unlock()
	if fn == nil {
		// Default: return a mock issuer URL
		return "https://mock.example.com"
	}
	return fn()
}

// AuthorizationServerMetadata implements
// providers.AuthorizationServerMetadataProvider.
func (m *Provider) AuthorizationServerMetadata() oidc.DiscoveryDocument {
	m.mu.Lock()
	m.CallCounts["AuthorizationServerMetadata"]++
	fn := m.AuthorizationServerMetadataFunc
	m.mu.Unlock()
	if fn == nil {
		return oidc.DiscoveryDocument{}
	}
	return fn()
}

var (
	_ providers.JWKSProvider                        = (*Provider)(nil)
	_ providers.AuthorizationServerMetadataProvider = (*Provider)(nil)
)
