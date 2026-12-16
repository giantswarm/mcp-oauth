package dex

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/giantswarm/mcp-oauth/internal/testutil"
	"github.com/giantswarm/mcp-oauth/internal/traced"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
)

// enterpriseGroupCount represents a realistic enterprise Active Directory group count
// from issue #218 where users had 303 groups and were blocked by the previous limit of 100.
const enterpriseGroupCount = 303

// testConfig builds a Config pointing at a loopback httptest server.
// An injected discovery client bypasses SSRF URL validation so that
// tests can use httptest.NewTLSServer on loopback addresses.
func testConfig(server *httptest.Server, options ...func(*Config)) *Config {
	cfg := &Config{
		IssuerURL:       server.URL,
		ClientID:        "test-client",
		ClientSecret:    "test-secret",
		RedirectURL:     "http://localhost:8080/callback",
		HTTPClient:      server.Client(),
		discoveryClient: testutil.NewDiscoveryClient(server.Client(), 1*time.Hour, nil),
	}

	for _, opt := range options {
		opt(cfg)
	}

	return cfg
}

// Test helper: creates a mock Dex server with discovery endpoint
func setupMockDexServer(t *testing.T, options ...func(*mockDexConfig)) *httptest.Server {
	t.Helper()

	cfg := &mockDexConfig{
		discoveryDoc: nil, // Will be set after server creation
		userInfo: &dexUserInfo{
			Sub:           "user123",
			Email:         "user@example.com",
			EmailVerified: true,
			Name:          "Test User",
			GivenName:     "Test",
			FamilyName:    "User",
			Groups:        []string{"developers", "admins"},
		},
		tokenResponse: &tokenResponse{
			AccessToken:  "access_token_123",
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			RefreshToken: "refresh_token_123",
		},
	}

	// Apply options
	for _, opt := range options {
		opt(cfg)
	}

	mux := http.NewServeMux()

	// Discovery endpoint
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(cfg.discoveryDoc); err != nil {
			t.Fatalf("Failed to encode discovery document: %v", err)
		}
	})

	// UserInfo endpoint
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(cfg.userInfo); err != nil {
			t.Fatalf("Failed to encode userinfo: %v", err)
		}
	})

	// Token endpoint (for refresh)
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(cfg.tokenResponse); err != nil {
			t.Fatalf("Failed to encode token response: %v", err)
		}
	})

	// Revocation endpoint
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Use TLS server for HTTPS support
	server := httptest.NewTLSServer(mux)

	// Set discovery document with actual server URL
	cfg.discoveryDoc = &discoveryDocument{
		Issuer:                        server.URL,
		AuthorizationEndpoint:         server.URL + "/auth",
		TokenEndpoint:                 server.URL + "/token",
		UserInfoEndpoint:              server.URL + "/userinfo",
		RevocationEndpoint:            server.URL + "/revoke",
		JWKSUri:                       server.URL + "/keys",
		ScopesSupported:               []string{"openid", "profile", "email", "groups", "offline_access"},
		ResponseTypesSupported:        []string{"code"},
		GrantTypesSupported:           []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported: []string{"S256"},
	}

	return server
}

type mockDexConfig struct {
	discoveryDoc  *discoveryDocument
	userInfo      *dexUserInfo
	tokenResponse *tokenResponse
}

type discoveryDocument struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	UserInfoEndpoint              string   `json:"userinfo_endpoint"`
	RevocationEndpoint            string   `json:"revocation_endpoint,omitempty"`
	JWKSUri                       string   `json:"jwks_uri"`
	ScopesSupported               []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported        []string `json:"response_types_supported"`
	GrantTypesSupported           []string `json:"grant_types_supported,omitempty"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitempty"`

	AuthorizationResponseIssParameterSupported bool `json:"authorization_response_iss_parameter_supported,omitempty"`
}

type dexUserInfo struct {
	Sub           string   `json:"sub"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Name          string   `json:"name"`
	GivenName     string   `json:"given_name"`
	FamilyName    string   `json:"family_name"`
	Picture       string   `json:"picture"`
	Locale        string   `json:"locale"`
	Groups        []string `json:"groups"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
}

// TestNewProvider tests provider creation with valid configuration
func TestNewProvider(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	if provider == nil {
		t.Fatal("NewProvider() returned nil provider")
	}

	if provider.Name() != "dex" {
		t.Errorf("Name() = %q, want %q", provider.Name(), "dex")
	}
}

// The provider reports the discovery document it read, so the iss check
// follows what the Dex instance advertises.
func TestAuthorizationServerMetadata(t *testing.T) {
	for _, supported := range []bool{false, true} {
		var cfg *mockDexConfig
		server := setupMockDexServer(t, func(c *mockDexConfig) { cfg = c })
		defer server.Close()
		cfg.discoveryDoc.AuthorizationResponseIssParameterSupported = supported

		provider, err := NewProvider(testConfig(server))
		require.NoError(t, err)

		metadata := providers.AuthorizationServerMetadataOf(provider)
		require.Equal(t, server.URL, metadata.Issuer)
		require.Equal(t, supported, metadata.AuthorizationResponseIssParameterSupported)
		require.Equal(t, server.URL+"/auth", metadata.AuthorizationEndpoint)
	}
}

// TestNewProvider_ValidationErrors tests provider creation with invalid configuration
func TestNewProvider_ValidationErrors(t *testing.T) {
	tests := []struct {
		name    string
		config  *Config
		wantErr string
	}{
		{
			name: "missing client ID",
			config: &Config{
				IssuerURL:    "https://dex.example.com",
				ClientSecret: "secret",
			},
			wantErr: "client ID is required",
		},
		{
			name: "missing client secret",
			config: &Config{
				IssuerURL: "https://dex.example.com",
				ClientID:  "client",
			},
			wantErr: "client secret is required",
		},
		{
			name: "missing issuer URL",
			config: &Config{
				ClientID:     "client",
				ClientSecret: "secret",
			},
			wantErr: "issuer URL is required",
		},
		{
			name: "HTTP issuer URL",
			config: &Config{
				IssuerURL:    "http://dex.example.com",
				ClientID:     "client",
				ClientSecret: "secret",
			},
			wantErr: "invalid issuer URL",
		},
		{
			name: "issuer query component",
			config: &Config{
				IssuerURL:    "https://dex.example.com?x=1",
				ClientID:     "client",
				ClientSecret: "secret",
			},
			wantErr: "invalid issuer URL",
		},
		{
			name: "invalid connector ID",
			config: &Config{
				IssuerURL:    "https://dex.example.com",
				ClientID:     "client",
				ClientSecret: "secret",
				ConnectorID:  "github<script>",
			},
			wantErr: "invalid connector ID",
		},
		{
			name: "connector ID too long",
			config: &Config{
				IssuerURL:    "https://dex.example.com",
				ClientID:     "client",
				ClientSecret: "secret",
				ConnectorID:  strings.Repeat("a", 65),
			},
			wantErr: "invalid connector ID",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewProvider(tt.config)
			if err == nil {
				t.Fatal("NewProvider() succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("NewProvider() error = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestDefaultScopes tests that default scopes include Dex-specific scopes
func TestDefaultScopes(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	scopes := provider.DefaultScopes()

	// Check that Dex-specific scopes are included
	expectedScopes := map[string]bool{
		"openid":         true,
		"profile":        true,
		"email":          true,
		"groups":         true, // Dex-specific
		"offline_access": true, // Required for refresh tokens
	}

	for _, scope := range scopes {
		if expectedScopes[scope] {
			delete(expectedScopes, scope)
		}
	}

	if len(expectedScopes) > 0 {
		missing := []string{}
		for scope := range expectedScopes {
			missing = append(missing, scope)
		}
		t.Errorf("DefaultScopes() missing expected scopes: %v", missing)
	}
}

// TestDefaultScopes_DeepCopy tests that DefaultScopes returns a deep copy
func TestDefaultScopes_DeepCopy(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	scopes1 := provider.DefaultScopes()
	scopes2 := provider.DefaultScopes()

	// Modify scopes1
	scopes1[0] = "modified"

	// scopes2 should be unchanged
	if scopes2[0] == "modified" {
		t.Error("DefaultScopes() does not return a deep copy - modification affected other calls")
	}
}

// TestAuthorizationURL_ConnectorID tests that connector_id is appended to the URL
func TestAuthorizationURL_ConnectorID(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server, func(cfg *Config) {
		cfg.ConnectorID = "github"
	}))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	url := provider.AuthorizationURL("state123", "challenge", "S256", nil, nil)

	if !strings.Contains(url, "connector_id=github") {
		t.Errorf("AuthorizationURL() = %q, want URL containing 'connector_id=github'", url)
	}
}

// TestAuthorizationURL_WithoutConnectorID tests URL generation without connector_id
func TestAuthorizationURL_WithoutConnectorID(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	url := provider.AuthorizationURL("state123", "challenge", "S256", nil, nil)

	if strings.Contains(url, "connector_id") {
		t.Errorf("AuthorizationURL() = %q, should not contain 'connector_id'", url)
	}
}

// TestAuthorizationURL_PKCE tests PKCE parameter inclusion
func TestAuthorizationURL_PKCE(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	url := provider.AuthorizationURL("state123", "challenge_value", "S256", nil, nil)

	if !strings.Contains(url, "code_challenge=challenge_value") {
		t.Errorf("AuthorizationURL() missing code_challenge parameter")
	}
	if !strings.Contains(url, "code_challenge_method=S256") {
		t.Errorf("AuthorizationURL() missing code_challenge_method parameter")
	}
}

// TestAuthorizationURL_CustomScopes tests that unsupported scopes are filtered out
// while Dex-supported scopes are preserved.
func TestAuthorizationURL_CustomScopes(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	customScopes := []string{"openid", "email", "claudeai", "custom_scope"}
	authURL := provider.AuthorizationURL("state123", "", "", customScopes, nil)

	if strings.Contains(authURL, "custom_scope") {
		t.Errorf("AuthorizationURL() = %q, want unsupported scope 'custom_scope' to be filtered out", authURL)
	}
	if strings.Contains(authURL, "claudeai") {
		t.Errorf("AuthorizationURL() = %q, want unsupported scope 'claudeai' to be filtered out", authURL)
	}
	if !strings.Contains(authURL, "openid") {
		t.Errorf("AuthorizationURL() = %q, want supported scope 'openid' to be present", authURL)
	}
	if !strings.Contains(authURL, "email") {
		t.Errorf("AuthorizationURL() = %q, want supported scope 'email' to be present", authURL)
	}
}

// TestEnsureOpenIDScope tests the defense-in-depth openid injection.
func TestEnsureOpenIDScope(t *testing.T) {
	tests := []struct {
		name    string
		input   []string
		wantLen int
		wantHas string
	}{
		{
			name:    "already has openid",
			input:   []string{"openid", "email", "profile"},
			wantLen: 3,
			wantHas: "openid",
		},
		{
			name:    "missing openid - gets injected",
			input:   []string{"email", "profile"},
			wantLen: 3,
			wantHas: "openid",
		},
		{
			name:    "only non-standard scopes - openid injected",
			input:   []string{"claudeai"},
			wantLen: 2,
			wantHas: "openid",
		},
		{
			name:    "empty scopes - openid injected",
			input:   []string{},
			wantLen: 1,
			wantHas: "openid",
		},
		{
			name:    "nil scopes - openid injected",
			input:   nil,
			wantLen: 1,
			wantHas: "openid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ensureOpenIDScope(tt.input)
			if len(result) != tt.wantLen {
				t.Errorf("ensureOpenIDScope() returned %d scopes, want %d: %v", len(result), tt.wantLen, result)
			}
			found := false
			for _, s := range result {
				if s == tt.wantHas {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("ensureOpenIDScope() result %v does not contain %q", result, tt.wantHas)
			}
		})
	}
}

// TestIsDexSupportedScope tests the scope classification function.
func TestIsDexSupportedScope(t *testing.T) {
	tests := []struct {
		scope    string
		expected bool
	}{
		{"openid", true},
		{"profile", true},
		{"email", true},
		{"offline_access", true},
		{"groups", true},
		{"federated:id", true},
		{"audience:server:client_id:test", true},
		{"audience:server:client_id:k8s-auth", true},
		{"claudeai", false},
		{"custom:scope", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.scope, func(t *testing.T) {
			if got := isDexSupportedScope(tt.scope); got != tt.expected {
				t.Errorf("isDexSupportedScope(%q) = %v, want %v", tt.scope, got, tt.expected)
			}
		})
	}
}

// TestAuthorizationURL_OpenIDAlwaysPresent verifies that the Dex provider always
// includes "openid" in the authorization URL, even when clients send non-standard
// scopes that don't include it.
func TestAuthorizationURL_OpenIDAlwaysPresent(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	tests := []struct {
		name   string
		scopes []string
	}{
		{
			name:   "client sends only non-standard scope",
			scopes: []string{"claudeai"},
		},
		{
			name:   "client sends Dex-specific scopes without openid",
			scopes: []string{"groups", "email"},
		},
		{
			name:   "client sends openid explicitly",
			scopes: []string{"openid", "email"},
		},
		{
			name:   "nil scopes uses defaults which include openid",
			scopes: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authURL := provider.AuthorizationURL("state", "challenge", "S256", tt.scopes, nil)
			if !strings.Contains(authURL, "openid") {
				t.Errorf("AuthorizationURL() should always contain openid scope, got URL: %s", authURL)
			}
		})
	}
}

// TestExchangeCode tests code exchange (mock only, as we can't test actual OAuth flow)
func TestExchangeCode(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	// This will fail with the mock server (can't actually exchange codes)
	// but we can verify the method exists and handles errors correctly
	_, err = provider.ExchangeCode(ctx, "invalid_code", "")
	if err != nil {
		// Expected to fail
		t.Logf("ExchangeCode() failed as expected: %v", err)
	}
}

// TestValidateToken tests token validation with userinfo
func TestValidateToken(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	recorder := tracetest.NewSpanRecorder()
	tracerProvider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { require.NoError(t, tracerProvider.Shutdown(context.WithoutCancel(t.Context()))) })
	provider, err := NewProvider(testConfig(server, func(configuration *Config) {
		client := *configuration.HTTPClient
		client.Transport = otelhttp.NewTransport(client.Transport)
		configuration.HTTPClient = &client
	}))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx, parent := tracerProvider.Tracer("test").Start(t.Context(), "validate token")
	userInfo, err := provider.ValidateToken(ctx, "test_token")
	parent.End()
	if err != nil {
		t.Fatalf("ValidateToken() failed: %v", err)
	}

	if userInfo.ID != "user123" {
		t.Errorf("ValidateToken() ID = %q, want %q", userInfo.ID, "user123")
	}
	spans := recorder.Ended()
	require.Len(t, spans, 2)
	require.Equal(t, parent.SpanContext(), spans[0].Parent())

	if userInfo.Email != "user@example.com" {
		t.Errorf("ValidateToken() Email = %q, want %q", userInfo.Email, "user@example.com")
	}

	if len(userInfo.Groups) != 2 {
		t.Errorf("ValidateToken() Groups = %v, want 2 groups", userInfo.Groups)
	}

	expectedGroups := map[string]bool{"developers": true, "admins": true}
	for _, group := range userInfo.Groups {
		if !expectedGroups[group] {
			t.Errorf("ValidateToken() unexpected group: %q", group)
		}
	}
}

// TestValidateToken_GroupsTruncation tests that groups exceeding the limit are
// truncated instead of rejected, allowing authentication to succeed.
func TestValidateToken_GroupsTruncation(t *testing.T) {
	groups := make([]string, enterpriseGroupCount)
	for i := range groups {
		groups[i] = fmt.Sprintf("group-%d", i)
	}

	server := setupMockDexServer(t, func(cfg *mockDexConfig) {
		cfg.userInfo.Groups = groups
	})
	defer server.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	provider, err := NewProvider(testConfig(server, func(cfg *Config) {
		cfg.MaxGroups = 100
		cfg.Logger = logger
	}))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	userInfo, err := provider.ValidateToken(ctx, "test_token")
	if err != nil {
		t.Fatalf("ValidateToken() should succeed with truncated groups, got: %v", err)
	}

	if len(userInfo.Groups) != 100 {
		t.Errorf("ValidateToken() returned %d groups, want 100 (truncated)", len(userInfo.Groups))
	}

	if !strings.Contains(logBuf.String(), "groups claim truncated") {
		t.Error("expected truncation warning in log output")
	}
	if !strings.Contains(logBuf.String(), fmt.Sprintf("original_count=%d", enterpriseGroupCount)) {
		t.Errorf("expected original_count=%d in log, got: %s", enterpriseGroupCount, logBuf.String())
	}
}

// TestValidateToken_GroupsWithinLimit tests that groups within the limit pass through unchanged.
func TestValidateToken_GroupsWithinLimit(t *testing.T) {
	groups := make([]string, 50)
	for i := range groups {
		groups[i] = fmt.Sprintf("group-%d", i)
	}

	server := setupMockDexServer(t, func(cfg *mockDexConfig) {
		cfg.userInfo.Groups = groups
	})
	defer server.Close()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	provider, err := NewProvider(testConfig(server, func(cfg *Config) {
		cfg.Logger = logger
	}))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	userInfo, err := provider.ValidateToken(ctx, "test_token")
	if err != nil {
		t.Fatalf("ValidateToken() failed: %v", err)
	}

	if len(userInfo.Groups) != 50 {
		t.Errorf("ValidateToken() returned %d groups, want 50", len(userInfo.Groups))
	}

	if strings.Contains(logBuf.String(), "truncated") {
		t.Error("should not log truncation warning when groups are within limit")
	}
}

// TestValidateToken_EnterpriseGroupCount tests that the default limit (600)
// accommodates enterprise group counts.
func TestValidateToken_EnterpriseGroupCount(t *testing.T) {
	groups := make([]string, enterpriseGroupCount)
	for i := range groups {
		groups[i] = fmt.Sprintf("enterprise-group-%d", i)
	}

	server := setupMockDexServer(t, func(cfg *mockDexConfig) {
		cfg.userInfo.Groups = groups
	})
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	userInfo, err := provider.ValidateToken(ctx, "test_token")
	if err != nil {
		t.Fatalf("ValidateToken() should accept %d groups with default limit, got: %v", enterpriseGroupCount, err)
	}

	if len(userInfo.Groups) != enterpriseGroupCount {
		t.Errorf("ValidateToken() returned %d groups, want %d (all preserved)", len(userInfo.Groups), enterpriseGroupCount)
	}
}

// TestValidateToken_InvalidGroupName tests that oversized group names are still rejected.
func TestValidateToken_InvalidGroupName(t *testing.T) {
	groups := []string{"valid-group", strings.Repeat("x", oidc.DefaultMaxGroupNameLength+1)}

	server := setupMockDexServer(t, func(cfg *mockDexConfig) {
		cfg.userInfo.Groups = groups
	})
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	_, err = provider.ValidateToken(ctx, "test_token")
	if err == nil {
		t.Error("ValidateToken() should fail with oversized group name")
	}
	if !strings.Contains(err.Error(), "groups") {
		t.Errorf("ValidateToken() error = %v, want error about groups", err)
	}
}

// TestNewProvider_MaxGroupsConfig tests that MaxGroups configuration is applied.
func TestNewProvider_MaxGroupsConfig(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	t.Run("default max groups", func(t *testing.T) {
		provider, err := NewProvider(testConfig(server))
		if err != nil {
			t.Fatalf("NewProvider() failed: %v", err)
		}
		if provider.maxGroups != oidc.DefaultMaxGroups {
			t.Errorf("maxGroups = %d, want %d", provider.maxGroups, oidc.DefaultMaxGroups)
		}
	})

	t.Run("custom max groups", func(t *testing.T) {
		provider, err := NewProvider(testConfig(server, func(cfg *Config) {
			cfg.MaxGroups = 1000
		}))
		if err != nil {
			t.Fatalf("NewProvider() failed: %v", err)
		}
		if provider.maxGroups != 1000 {
			t.Errorf("maxGroups = %d, want 1000", provider.maxGroups)
		}
	})

	t.Run("zero max groups uses default", func(t *testing.T) {
		provider, err := NewProvider(testConfig(server, func(cfg *Config) {
			cfg.MaxGroups = 0
		}))
		if err != nil {
			t.Fatalf("NewProvider() failed: %v", err)
		}
		if provider.maxGroups != oidc.DefaultMaxGroups {
			t.Errorf("maxGroups = %d, want %d", provider.maxGroups, oidc.DefaultMaxGroups)
		}
	})
}

// TestRefreshToken tests token refresh
func TestRefreshToken(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	// This will fail with the mock server (can't actually refresh tokens)
	// but we can verify the method exists and handles errors correctly
	_, err = provider.RefreshToken(ctx, "invalid_refresh_token")
	if err != nil {
		// Expected to fail
		t.Logf("RefreshToken() failed as expected: %v", err)
	}
}

// TestRevokeToken tests token revocation
func TestRevokeToken(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	err = provider.RevokeToken(ctx, "test_token")
	if err != nil {
		t.Errorf("RevokeToken() failed: %v", err)
	}
}

// TestRevokeToken_NoEndpoint tests graceful degradation when revocation not supported
func TestRevokeToken_NoEndpoint(t *testing.T) {
	// Create a custom server setup that sets RevocationEndpoint to empty
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			doc := &discoveryDocument{
				Issuer:                        server.URL,
				AuthorizationEndpoint:         server.URL + "/auth",
				TokenEndpoint:                 server.URL + "/token",
				UserInfoEndpoint:              server.URL + "/userinfo",
				RevocationEndpoint:            "", // No revocation endpoint
				JWKSUri:                       server.URL + "/keys",
				ScopesSupported:               []string{"openid", "profile", "email", "groups", "offline_access"},
				ResponseTypesSupported:        []string{"code"},
				GrantTypesSupported:           []string{"authorization_code", "refresh_token"},
				CodeChallengeMethodsSupported: []string{"S256"},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(doc)
		}
	}))
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	// Should not error when revocation endpoint is not available
	err = provider.RevokeToken(ctx, "test_token")
	if err != nil {
		t.Errorf("RevokeToken() should gracefully handle missing revocation endpoint, got error: %v", err)
	}
}

// TestHealthCheck tests health check functionality
func TestHealthCheck(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	provider, err := NewProvider(testConfig(server))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	ctx := context.Background()

	err = provider.HealthCheck(ctx)
	if err != nil {
		t.Errorf("HealthCheck() failed: %v", err)
	}
}

// TestHealthCheck_Unreachable tests health check with unreachable provider
func TestHealthCheck_Unreachable(t *testing.T) {
	// Use HTTPS to pass URL validation
	server := setupMockDexServer(t)
	server.Close() // Close it immediately to make it unreachable

	cfg := &Config{
		IssuerURL:        server.URL,
		ClientID:         "test-client",
		ClientSecret:     "test-secret",
		RedirectURL:      "http://localhost:8080/callback",
		HTTPClient:       &http.Client{Timeout: 100 * time.Millisecond},
		RequestTimeout:   100 * time.Millisecond,
		DiscoveryTimeout: 100 * time.Millisecond,
	}

	// This will fail during discovery in NewProvider
	_, err := NewProvider(cfg)
	if err == nil {
		t.Error("NewProvider() should fail with unreachable provider during discovery")
	}
}

// TestCustomScopes tests provider creation with custom scopes
func TestCustomScopes(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	customScopes := []string{"openid", "custom"}

	provider, err := NewProvider(testConfig(server, func(cfg *Config) {
		cfg.Scopes = customScopes
	}))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	scopes := provider.DefaultScopes()

	if len(scopes) != 2 {
		t.Errorf("DefaultScopes() = %v, want 2 scopes", scopes)
	}

	if scopes[0] != "openid" || scopes[1] != "custom" {
		t.Errorf("DefaultScopes() = %v, want [openid custom]", scopes)
	}
}

// TestCustomTimeout tests provider creation with custom timeout
func TestCustomTimeout(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	customTimeout := 5 * time.Second

	provider, err := NewProvider(testConfig(server, func(cfg *Config) {
		cfg.RequestTimeout = customTimeout
	}))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	if provider.requestTimeout != customTimeout {
		t.Errorf("requestTimeout = %v, want %v", provider.requestTimeout, customTimeout)
	}
}

// TestValidateToken_NoUserInfoEndpoint tests error handling when userinfo endpoint is missing
func TestValidateToken_NoUserInfoEndpoint(t *testing.T) {
	server := setupMockDexServer(t, func(_ *mockDexConfig) {
		// We need to set this after server creation, but the discovery doc is set
		// in setupMockDexServer after the server is created. We need to modify approach.
	})
	defer server.Close()

	// We can't easily test this with the current setup since discovery doc is created
	// after server. Skip this test or restructure. For now, just verify ValidateToken
	// handles the case in code review.
	t.Skip("Skipping - requires restructuring mock server to support this test case")
}

// TestTooManyScopes tests validation of excessive scopes
func TestTooManyScopes(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	// Create 51 scopes (exceeds limit of 50)
	excessiveScopes := make([]string, 51)
	for i := 0; i < 51; i++ {
		excessiveScopes[i] = fmt.Sprintf("scope%d", i)
	}

	_, err := NewProvider(testConfig(server, func(cfg *Config) {
		cfg.Scopes = excessiveScopes
	}))

	if err == nil {
		t.Error("NewProvider() should fail with excessive scopes")
	}
	if !strings.Contains(err.Error(), "scopes") {
		t.Errorf("NewProvider() error = %v, want error about scopes", err)
	}
}

func TestResolveHTTPClient(t *testing.T) {
	timeout := 5 * time.Second
	custom := &http.Client{Timeout: 99 * time.Second}

	t.Run("explicit client returned unchanged", func(t *testing.T) {
		require.Same(t, custom, resolveHTTPClient(custom, nil, timeout))
	})

	t.Run("default client honors the proxy environment and pins redirects", func(t *testing.T) {
		client := resolveHTTPClient(nil, nil, timeout)
		require.Equal(t, timeout, client.Timeout)
		tracedTransport, ok := client.Transport.(*traced.Transport)
		require.True(t, ok, "expected *traced.Transport, got %T", client.Transport)
		transport := tracedTransport.Base
		require.NotNil(t, transport.Proxy, "the Dex client must honor HTTP_PROXY, HTTPS_PROXY and NO_PROXY")
		require.NotNil(t, client.CheckRedirect, "the Dex client must pin redirects to the issuer host")
	})
}

func TestAllowPrivateIP_WarningEmitted(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	// HTTPClient = nil drops testConfig's server.Client(), so discovery fails on
	// the test server's self-signed certificate after the warning is logged.
	_, _ = NewProvider(testConfig(server, func(cfg *Config) {
		cfg.AllowPrivateIP = true
		cfg.HTTPClient = nil
		cfg.Logger = logger
	}))

	require.Contains(t, buf.String(), "dex.Config.AllowPrivateIP is deprecated and has no effect")
	require.NotContains(t, buf.String(), "CWE-918")
}

func TestAllowPrivateIP_WarningEmittedWithExplicitClient(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	_, err := NewProvider(testConfig(server, func(cfg *Config) {
		cfg.AllowPrivateIP = true
		// HTTPClient is already set by testConfig (server.Client()); keep it
		cfg.Logger = logger
	}))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	require.Contains(t, buf.String(), "dex.Config.AllowPrivateIP is deprecated and has no effect")
}

// An identity-only sign-in asks Dex for openid alone: offline_access would
// make Dex issue a refresh token and delete the user's previous one for
// this client, the one their sessions refresh with.
func TestAuthorizationURL_IdentityOnly(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()
	cfg := testConfig(server)
	cfg.AudienceResolver = func() []string { return []string{"backend"} }
	provider, err := NewProvider(cfg)
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	authURL := provider.AuthorizationURL("state123", "challenge", "S256", []string{"openid"}, &providers.AuthorizationURLOptions{IdentityOnly: true})

	parsed, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("url.Parse() failed: %v", err)
	}
	if got := parsed.Query().Get("scope"); got != "openid" {
		t.Errorf("scope = %q, want %q", got, "openid")
	}
}

// AuthorizationURLOptions.ConnectorID signs in with another connector than
// the configured one, so a person is sent to the login method their session
// came from. No Extra parameter overrides it.
func TestAuthorizationURL_ConnectorOverride(t *testing.T) {
	server := setupMockDexServer(t)
	defer server.Close()
	provider, err := NewProvider(testConfig(server, func(cfg *Config) {
		cfg.ConnectorID = "github"
	}))
	if err != nil {
		t.Fatalf("NewProvider() failed: %v", err)
	}

	for name, tc := range map[string]struct {
		opts *providers.AuthorizationURLOptions
		want string
	}{
		"override wins":                {opts: &providers.AuthorizationURLOptions{IdentityOnly: true, ConnectorID: "azure-ad"}, want: "azure-ad"},
		"no override keeps configured": {opts: &providers.AuthorizationURLOptions{IdentityOnly: true}, want: "github"},
		"override beats Extra": {opts: &providers.AuthorizationURLOptions{
			ConnectorID: "azure-ad", Extra: map[string]string{"connector_id": "ldap"},
		}, want: "azure-ad"},
		"Extra still overrides the configured connector": {opts: &providers.AuthorizationURLOptions{
			Extra: map[string]string{"connector_id": "ldap"},
		}, want: "ldap"},
	} {
		t.Run(name, func(t *testing.T) {
			authURL := provider.AuthorizationURL("state123", "challenge", "S256", []string{"openid"}, tc.opts)

			parsed, err := url.Parse(authURL)
			if err != nil {
				t.Fatalf("url.Parse() failed: %v", err)
			}
			if got := parsed.Query()["connector_id"]; len(got) != 1 || got[0] != tc.want {
				t.Errorf("connector_id = %q, want [%q]", got, tc.want)
			}
		})
	}
}
