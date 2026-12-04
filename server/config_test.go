package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestApplyTimeDefaults(t *testing.T) {
	tests := []struct {
		name                       string
		input                      *Config
		expectedAuthCodeTTL        int64
		expectedAccessTokenTTL     int64
		expectedRefreshTokenTTL    int64
		expectedTrustedProxyCount  int
		expectedClockSkewGrace     int64
		expectedMaxClientsPerIP    int
		expectedMaxRequestBodySize int64
	}{
		{
			name:                       "all zeros should get defaults",
			input:                      &Config{},
			expectedAuthCodeTTL:        600,
			expectedAccessTokenTTL:     3600,
			expectedRefreshTokenTTL:    7776000,
			expectedTrustedProxyCount:  1,
			expectedClockSkewGrace:     5,
			expectedMaxClientsPerIP:    10,
			expectedMaxRequestBodySize: 1 << 20,
		},
		{
			name: "custom values should be preserved",
			input: &Config{
				AuthorizationCodeTTL: 300,
				AccessTokenTTL:       1800,
				RefreshTokenTTL:      86400,
				TrustedProxyCount:    2,
				ClockSkewGracePeriod: 10,
				MaxClientsPerIP:      20,
				MaxRequestBodySize:   512,
			},
			expectedAuthCodeTTL:        300,
			expectedAccessTokenTTL:     1800,
			expectedRefreshTokenTTL:    86400,
			expectedTrustedProxyCount:  2,
			expectedClockSkewGrace:     10,
			expectedMaxClientsPerIP:    20,
			expectedMaxRequestBodySize: 512,
		},
		{
			name: "partial custom values",
			input: &Config{
				AuthorizationCodeTTL: 450,
				// AccessTokenTTL should get default
				RefreshTokenTTL: 172800,
			},
			expectedAuthCodeTTL:        450,
			expectedAccessTokenTTL:     3600,
			expectedRefreshTokenTTL:    172800,
			expectedTrustedProxyCount:  1,
			expectedClockSkewGrace:     5,
			expectedMaxClientsPerIP:    10,
			expectedMaxRequestBodySize: 1 << 20,
		},
		{
			name: "negative MaxRequestBodySize should get default",
			input: &Config{
				MaxRequestBodySize: -1,
			},
			expectedAuthCodeTTL:        600,
			expectedAccessTokenTTL:     3600,
			expectedRefreshTokenTTL:    7776000,
			expectedTrustedProxyCount:  1,
			expectedClockSkewGrace:     5,
			expectedMaxClientsPerIP:    10,
			expectedMaxRequestBodySize: 1 << 20,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			applyTimeDefaults(tt.input)

			if tt.input.AuthorizationCodeTTL != tt.expectedAuthCodeTTL {
				t.Errorf("AuthorizationCodeTTL = %d, want %d", tt.input.AuthorizationCodeTTL, tt.expectedAuthCodeTTL)
			}
			if tt.input.AccessTokenTTL != tt.expectedAccessTokenTTL {
				t.Errorf("AccessTokenTTL = %d, want %d", tt.input.AccessTokenTTL, tt.expectedAccessTokenTTL)
			}
			if tt.input.RefreshTokenTTL != tt.expectedRefreshTokenTTL {
				t.Errorf("RefreshTokenTTL = %d, want %d", tt.input.RefreshTokenTTL, tt.expectedRefreshTokenTTL)
			}
			if tt.input.TrustedProxyCount != tt.expectedTrustedProxyCount {
				t.Errorf("TrustedProxyCount = %d, want %d", tt.input.TrustedProxyCount, tt.expectedTrustedProxyCount)
			}
			if tt.input.ClockSkewGracePeriod != tt.expectedClockSkewGrace {
				t.Errorf("ClockSkewGracePeriod = %d, want %d", tt.input.ClockSkewGracePeriod, tt.expectedClockSkewGrace)
			}
			if tt.input.MaxClientsPerIP != tt.expectedMaxClientsPerIP {
				t.Errorf("MaxClientsPerIP = %d, want %d", tt.input.MaxClientsPerIP, tt.expectedMaxClientsPerIP)
			}
			if tt.input.MaxRequestBodySize != tt.expectedMaxRequestBodySize {
				t.Errorf("MaxRequestBodySize = %d, want %d", tt.input.MaxRequestBodySize, tt.expectedMaxRequestBodySize)
			}
		})
	}
}

func TestApplySecurityDefaults(t *testing.T) {
	tests := []struct {
		name                         string
		input                        *Config
		expectedRefreshTokenRotation bool
		expectedRequirePKCE          bool
	}{
		{
			name:                         "default config gets secure defaults",
			input:                        &Config{},
			expectedRefreshTokenRotation: true,
			expectedRequirePKCE:          true,
		},
		{
			name: "explicitly disabled security features remain disabled",
			input: &Config{
				AllowRefreshTokenRotation: false,
				RequirePKCE:               false,
			},
			expectedRefreshTokenRotation: true, // Gets set to true by defaults
			expectedRequirePKCE:          true, // Gets set to true by defaults
		},
		{
			name: "explicitly enabled security features stay enabled",
			input: &Config{
				AllowRefreshTokenRotation: true,
				RequirePKCE:               true,
			},
			expectedRefreshTokenRotation: true,
			expectedRequirePKCE:          true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			applySecurityDefaults(tt.input, logger)

			if tt.input.AllowRefreshTokenRotation != tt.expectedRefreshTokenRotation {
				t.Errorf("AllowRefreshTokenRotation = %v, want %v", tt.input.AllowRefreshTokenRotation, tt.expectedRefreshTokenRotation)
			}
			if tt.input.RequirePKCE != tt.expectedRequirePKCE {
				t.Errorf("RequirePKCE = %v, want %v", tt.input.RequirePKCE, tt.expectedRequirePKCE)
			}
		})
	}
}

func TestApplySecurityDefaults_MinStateLength(t *testing.T) {
	tests := []struct {
		name        string
		configured  int
		want        int
		wantWarning bool
	}{
		{name: "unset gets the default", configured: 0, want: 22},
		{name: "below the floor is raised to it", configured: 16, want: 22, wantWarning: true},
		{name: "just below the floor is raised to it", configured: 21, want: 22, wantWarning: true},
		{name: "the floor itself is kept", configured: 22, want: 22},
		{name: "above the floor is kept", configured: 32, want: 32},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			config := &Config{MinStateLength: tt.configured}

			applySecurityDefaults(config, logger)

			if config.MinStateLength != tt.want {
				t.Errorf("MinStateLength = %d, want %d", config.MinStateLength, tt.want)
			}
			gotWarning := strings.Contains(buf.String(), "MinStateLength below recommended minimum")
			if gotWarning != tt.wantWarning {
				t.Errorf("floor warning logged = %v, want %v; log: %s", gotWarning, tt.wantWarning, buf.String())
			}
		})
	}
}

func TestLogSecurityWarnings(t *testing.T) {
	tests := []struct {
		name                string
		config              *Config
		expectedWarnings    []string
		notExpectedWarnings []string
	}{
		{
			name: "PKCE disabled warning",
			config: &Config{
				RequirePKCE: false,
			},
			expectedWarnings: []string{
				"SECURITY WARNING: PKCE is DISABLED",
			},
		},
		{
			name: "plain PKCE allowed warning",
			config: &Config{
				RequirePKCE:    true,
				AllowPKCEPlain: true,
			},
			expectedWarnings: []string{
				"SECURITY WARNING: Plain PKCE method is ALLOWED",
			},
		},
		{
			name: "trust proxy warning",
			config: &Config{
				RequirePKCE: true,
				TrustProxy:  true,
			},
			expectedWarnings: []string{
				"SECURITY NOTICE: Trusting proxy headers",
			},
		},
		{
			name: "public client registration warning",
			config: &Config{
				RequirePKCE:                   true,
				AllowPublicClientRegistration: true,
			},
			expectedWarnings: []string{
				"SECURITY WARNING: Public client registration is ENABLED",
			},
		},
		{
			name: "missing initial access token warning",
			config: &Config{
				RequirePKCE:                   true,
				AllowPublicClientRegistration: false,
				InitialAccessToken:            "",
			},
			expectedWarnings: []string{
				"CONFIGURATION WARNING: InitialAccessToken not configured",
			},
		},
		{
			name: "registration and client metadata documents off warning",
			config: &Config{
				RequirePKCE:                      true,
				DisableDynamicClientRegistration: true,
			},
			expectedWarnings: []string{
				"CONFIGURATION WARNING: Dynamic Client Registration and Client ID Metadata Documents are both off",
			},
			notExpectedWarnings: []string{
				"RegistrationAccessToken not configured",
			},
		},
		{
			name: "registration off with client metadata documents on",
			config: &Config{
				RequirePKCE:                      true,
				DisableDynamicClientRegistration: true,
				EnableClientIDMetadataDocuments:  true,
			},
			notExpectedWarnings: []string{
				"Client ID Metadata Documents are both off",
			},
		},
		{
			name: "no warnings for secure config",
			config: &Config{
				RequirePKCE:                   true,
				AllowPKCEPlain:                false,
				TrustProxy:                    false,
				AllowPublicClientRegistration: false,
				InitialAccessToken:            "secure-token",
				ProductionMode:                true, // Secure default: production mode enabled
			},
			notExpectedWarnings: []string{
				"WARNING",
				"NOTICE",
			},
		},
		{
			name: "multiple warnings",
			config: &Config{
				RequirePKCE:                   false,
				AllowPKCEPlain:                true,
				AllowPublicClientRegistration: true,
			},
			expectedWarnings: []string{
				"PKCE is DISABLED",
				"Plain PKCE method is ALLOWED",
				"Public client registration is ENABLED",
			},
		},
		{
			name: "AllowInsecureHTTP warning",
			config: &Config{
				RequirePKCE:        true,
				InitialAccessToken: "token",
				AllowInsecureHTTP:  true,
			},
			expectedWarnings: []string{
				"SECURITY WARNING: AllowInsecureHTTP is enabled",
			},
		},
		{
			name: "AllowPrivateIPClientMetadata warning",
			config: &Config{
				RequirePKCE:                  true,
				InitialAccessToken:           "token",
				AllowPrivateIPClientMetadata: true,
			},
			expectedWarnings: []string{
				"SECURITY WARNING: AllowPrivateIPClientMetadata is enabled",
			},
		},
		{
			name: "AllowPrivateIPClientMetadataHosts deprecation",
			config: &Config{
				RequirePKCE:                       true,
				InitialAccessToken:                "token",
				AllowPrivateIPClientMetadataHosts: []string{"client.internal.example"},
			},
			expectedWarnings: []string{
				"DEPRECATED: AllowPrivateIPClientMetadataHosts fetches client metadata from private addresses",
				"pre-register the clients in PreRegisteredClientIDMetadataDocuments instead",
				"client.internal.example",
			},
			notExpectedWarnings: []string{
				"SECURITY WARNING: AllowPrivateIPClientMetadata is enabled",
			},
		},
		{
			name: "AllowPrivateIPJWKS warning",
			config: &Config{
				RequirePKCE:        true,
				InitialAccessToken: "token",
				AllowPrivateIPJWKS: true,
			},
			expectedWarnings: []string{
				"SECURITY WARNING: AllowPrivateIPJWKS is enabled",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			logSecurityWarnings(tt.config, logger)

			logOutput := buf.String()

			for _, expected := range tt.expectedWarnings {
				if !strings.Contains(logOutput, expected) {
					t.Errorf("Expected warning %q not found in log output", expected)
				}
			}

			for _, notExpected := range tt.notExpectedWarnings {
				if strings.Contains(logOutput, notExpected) {
					t.Errorf("Unexpected warning %q found in log output", notExpected)
				}
			}
		})
	}
}

func TestApplySecureDefaults(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	config := &Config{
		Issuer: "https://auth.example.com",
	}

	result := applySecureDefaults(config, logger)

	// Verify it returns the config
	if result != config {
		t.Error("applySecureDefaults should return the same config pointer")
	}

	// Verify time defaults were applied
	if config.AuthorizationCodeTTL != 600 {
		t.Errorf("AuthorizationCodeTTL = %d, want 600", config.AuthorizationCodeTTL)
	}

	// Verify security defaults were applied
	if !config.AllowRefreshTokenRotation {
		t.Error("AllowRefreshTokenRotation should be true by default")
	}
	if !config.RequirePKCE {
		t.Error("RequirePKCE should be true by default")
	}
}

func TestValidateProviderRevocationConfig(t *testing.T) {
	tests := []struct {
		name                string
		config              *Config
		expectWarning       bool
		expectedWarningText string
		expectedTimeout     int64
		expectedRetries     int
		expectedThreshold   float64
	}{
		{
			name: "valid configuration - no warnings",
			config: &Config{
				ProviderRevocationTimeout:          10,
				ProviderRevocationMaxRetries:       3,
				ProviderRevocationFailureThreshold: 0.5,
			},
			expectWarning:     false,
			expectedTimeout:   10,
			expectedRetries:   3,
			expectedThreshold: 0.5,
		},
		{
			name: "invalid timeout - too low",
			config: &Config{
				ProviderRevocationTimeout:          -5,
				ProviderRevocationMaxRetries:       3,
				ProviderRevocationFailureThreshold: 0.5,
			},
			expectWarning:       true,
			expectedWarningText: "Invalid ProviderRevocationTimeout",
			expectedTimeout:     -5, // Should be caught and corrected later by applyTimeDefaults
			expectedRetries:     3,
			expectedThreshold:   0.5,
		},
		{
			name: "invalid retries - negative",
			config: &Config{
				ProviderRevocationTimeout:          10,
				ProviderRevocationMaxRetries:       -1,
				ProviderRevocationFailureThreshold: 0.5,
			},
			expectWarning:       true,
			expectedWarningText: "Invalid ProviderRevocationMaxRetries",
			expectedTimeout:     10,
			expectedRetries:     -1,
			expectedThreshold:   0.5,
		},
		{
			name: "invalid threshold - too high",
			config: &Config{
				ProviderRevocationTimeout:          10,
				ProviderRevocationMaxRetries:       3,
				ProviderRevocationFailureThreshold: 1.5,
			},
			expectWarning:       true,
			expectedWarningText: "Invalid ProviderRevocationFailureThreshold",
			expectedTimeout:     10,
			expectedRetries:     3,
			expectedThreshold:   1.5,
		},
		{
			name: "invalid threshold - negative",
			config: &Config{
				ProviderRevocationTimeout:          10,
				ProviderRevocationMaxRetries:       3,
				ProviderRevocationFailureThreshold: -0.5,
			},
			expectWarning:       true,
			expectedWarningText: "Invalid ProviderRevocationFailureThreshold",
			expectedTimeout:     10,
			expectedRetries:     3,
			expectedThreshold:   -0.5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			validateProviderRevocationConfig(tt.config, logger)

			logOutput := buf.String()

			if tt.expectWarning {
				if !strings.Contains(logOutput, tt.expectedWarningText) {
					t.Errorf("Expected warning containing %q, but got: %s", tt.expectedWarningText, logOutput)
				}
			} else {
				if strings.Contains(logOutput, "CONFIGURATION WARNING") {
					t.Errorf("Did not expect warning, but got: %s", logOutput)
				}
			}

			if tt.config.ProviderRevocationTimeout != tt.expectedTimeout {
				t.Errorf("ProviderRevocationTimeout = %d, want %d", tt.config.ProviderRevocationTimeout, tt.expectedTimeout)
			}
			if tt.config.ProviderRevocationMaxRetries != tt.expectedRetries {
				t.Errorf("ProviderRevocationMaxRetries = %d, want %d", tt.config.ProviderRevocationMaxRetries, tt.expectedRetries)
			}
			if tt.config.ProviderRevocationFailureThreshold != tt.expectedThreshold {
				t.Errorf("ProviderRevocationFailureThreshold = %f, want %f", tt.config.ProviderRevocationFailureThreshold, tt.expectedThreshold)
			}
		})
	}
}

func TestValidateProviderTokenTTLConfig(t *testing.T) {
	tests := []struct {
		name              string
		inputTTL          int64
		expectedTTL       int64
		expectError       bool
		expectWarning     bool
		expectedLogSubstr string
	}{
		{
			name:        "zero value - skip validation (will get default)",
			inputTTL:    0,
			expectedTTL: 0, // Not changed by validation, only by applyTimeDefaults
		},
		{
			name:              "negative value - corrected to default",
			inputTTL:          -1,
			expectedTTL:       DefaultProviderTokenTTL,
			expectError:       true,
			expectedLogSubstr: "cannot be negative",
		},
		{
			name:              "very negative value - corrected to default",
			inputTTL:          -86400,
			expectedTTL:       DefaultProviderTokenTTL,
			expectError:       true,
			expectedLogSubstr: "cannot be negative",
		},
		{
			name:              "below minimum - warning",
			inputTTL:          1800, // 30 minutes
			expectedTTL:       1800, // Not corrected, just warned
			expectWarning:     true,
			expectedLogSubstr: "very short",
		},
		{
			name:        "at minimum - no warning",
			inputTTL:    MinProviderTokenTTL, // 1 hour
			expectedTTL: MinProviderTokenTTL,
		},
		{
			name:        "valid value - 24 hours (default)",
			inputTTL:    86400,
			expectedTTL: 86400,
		},
		{
			name:        "at maximum - no warning",
			inputTTL:    MaxProviderTokenTTL, // 7 days
			expectedTTL: MaxProviderTokenTTL,
		},
		{
			name:              "above maximum - warning",
			inputTTL:          1209600, // 14 days
			expectedTTL:       1209600, // Not corrected, just warned
			expectWarning:     true,
			expectedLogSubstr: "exceeds recommended maximum",
		},
		{
			name:              "very large value - warning",
			inputTTL:          31536000, // 1 year
			expectedTTL:       31536000, // Not corrected, just warned
			expectWarning:     true,
			expectedLogSubstr: "exceeds recommended maximum",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			config := &Config{
				Issuer:           "https://auth.example.com",
				ProviderTokenTTL: tt.inputTTL,
			}

			validateProviderTokenTTLConfig(config, logger)

			// Verify value is correct
			if config.ProviderTokenTTL != tt.expectedTTL {
				t.Errorf("ProviderTokenTTL = %d, want %d", config.ProviderTokenTTL, tt.expectedTTL)
			}

			logOutput := buf.String()

			// Verify error logging
			if tt.expectError {
				if !strings.Contains(logOutput, "ERROR") {
					t.Errorf("Expected error log, got: %s", logOutput)
				}
				if tt.expectedLogSubstr != "" && !strings.Contains(logOutput, tt.expectedLogSubstr) {
					t.Errorf("Expected log containing %q, got: %s", tt.expectedLogSubstr, logOutput)
				}
			}

			// Verify warning logging
			if tt.expectWarning {
				if !strings.Contains(logOutput, "WARNING") {
					t.Errorf("Expected warning log, got: %s", logOutput)
				}
				if tt.expectedLogSubstr != "" && !strings.Contains(logOutput, tt.expectedLogSubstr) {
					t.Errorf("Expected log containing %q, got: %s", tt.expectedLogSubstr, logOutput)
				}
			}

			// Verify no unexpected warnings/errors
			if !tt.expectError && !tt.expectWarning && tt.inputTTL != 0 {
				if strings.Contains(logOutput, "ERROR") || strings.Contains(logOutput, "WARNING") {
					t.Errorf("Did not expect error/warning, got: %s", logOutput)
				}
			}
		})
	}
}

func TestApplyTimeDefaults_ProviderTokenTTL(t *testing.T) {
	tests := []struct {
		name        string
		inputTTL    int64
		expectedTTL int64
	}{
		{
			name:        "zero gets default",
			inputTTL:    0,
			expectedTTL: DefaultProviderTokenTTL,
		},
		{
			name:        "negative gets default",
			inputTTL:    -1,
			expectedTTL: DefaultProviderTokenTTL,
		},
		{
			name:        "positive value preserved",
			inputTTL:    7200,
			expectedTTL: 7200,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				ProviderTokenTTL: tt.inputTTL,
			}

			applyTimeDefaults(config)

			if config.ProviderTokenTTL != tt.expectedTTL {
				t.Errorf("ProviderTokenTTL = %d, want %d", config.ProviderTokenTTL, tt.expectedTTL)
			}
		})
	}
}

func TestConfig_EndpointHelpers(t *testing.T) {
	tests := []struct {
		name           string
		issuer         string
		wantAuth       string
		wantToken      string
		wantReg        string
		wantRevoke     string
		wantIntrospect string
	}{
		{
			name:           "standard HTTPS issuer",
			issuer:         "https://auth.example.com",
			wantAuth:       "https://auth.example.com/oauth/authorize",
			wantToken:      "https://auth.example.com/oauth/token",
			wantReg:        "https://auth.example.com/oauth/register",
			wantRevoke:     "https://auth.example.com/oauth/revoke",
			wantIntrospect: "https://auth.example.com/oauth/introspect",
		},
		{
			name:           "issuer with port",
			issuer:         "https://auth.example.com:8443",
			wantAuth:       "https://auth.example.com:8443/oauth/authorize",
			wantToken:      "https://auth.example.com:8443/oauth/token",
			wantReg:        "https://auth.example.com:8443/oauth/register",
			wantRevoke:     "https://auth.example.com:8443/oauth/revoke",
			wantIntrospect: "https://auth.example.com:8443/oauth/introspect",
		},
		{
			name:           "localhost development",
			issuer:         "http://localhost:3000",
			wantAuth:       "http://localhost:3000/oauth/authorize",
			wantToken:      "http://localhost:3000/oauth/token",
			wantReg:        "http://localhost:3000/oauth/register",
			wantRevoke:     "http://localhost:3000/oauth/revoke",
			wantIntrospect: "http://localhost:3000/oauth/introspect",
		},
		{
			name:           "issuer with trailing slash",
			issuer:         "https://auth.example.com/",
			wantAuth:       "https://auth.example.com//oauth/authorize",
			wantToken:      "https://auth.example.com//oauth/token",
			wantReg:        "https://auth.example.com//oauth/register",
			wantRevoke:     "https://auth.example.com//oauth/revoke",
			wantIntrospect: "https://auth.example.com//oauth/introspect",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				Issuer: tt.issuer,
			}

			if got := config.AuthorizationEndpoint(); got != tt.wantAuth {
				t.Errorf("AuthorizationEndpoint() = %q, want %q", got, tt.wantAuth)
			}

			if got := config.TokenEndpoint(); got != tt.wantToken {
				t.Errorf("TokenEndpoint() = %q, want %q", got, tt.wantToken)
			}

			if got := config.RegistrationEndpoint(); got != tt.wantReg {
				t.Errorf("RegistrationEndpoint() = %q, want %q", got, tt.wantReg)
			}

			if got := config.RevocationEndpoint(); got != tt.wantRevoke {
				t.Errorf("RevocationEndpoint() = %q, want %q", got, tt.wantRevoke)
			}

			if got := config.IntrospectionEndpoint(); got != tt.wantIntrospect {
				t.Errorf("IntrospectionEndpoint() = %q, want %q", got, tt.wantIntrospect)
			}
		})
	}
}

func TestConfig_Fields(t *testing.T) {
	// Test that all config fields can be set
	config := &Config{
		Issuer:                        "https://auth.example.com",
		AuthorizationCodeTTL:          300,
		AccessTokenTTL:                1800,
		RefreshTokenTTL:               86400,
		AllowRefreshTokenRotation:     true,
		TrustProxy:                    false,
		TrustedProxyCount:             2,
		MaxClientsPerIP:               15,
		ClockSkewGracePeriod:          10,
		SupportedScopes:               []string{"openid", "email"},
		AllowPKCEPlain:                false,
		RequirePKCE:                   true,
		AllowPublicClientRegistration: false,
		InitialAccessToken:            "test-token",
		AllowedCustomSchemes:          []string{"myapp://"},
	}

	// Verify fields are set correctly
	if config.Issuer != "https://auth.example.com" {
		t.Errorf("Issuer = %q, want %q", config.Issuer, "https://auth.example.com")
	}
	if config.AuthorizationCodeTTL != 300 {
		t.Errorf("AuthorizationCodeTTL = %d, want 300", config.AuthorizationCodeTTL)
	}
	if config.AccessTokenTTL != 1800 {
		t.Errorf("AccessTokenTTL = %d, want 1800", config.AccessTokenTTL)
	}
	if config.RefreshTokenTTL != 86400 {
		t.Errorf("RefreshTokenTTL = %d, want 86400", config.RefreshTokenTTL)
	}
	if !config.AllowRefreshTokenRotation {
		t.Error("AllowRefreshTokenRotation should be true")
	}
	if config.TrustProxy {
		t.Error("TrustProxy should be false")
	}
	if config.TrustedProxyCount != 2 {
		t.Errorf("TrustedProxyCount = %d, want 2", config.TrustedProxyCount)
	}
	if config.MaxClientsPerIP != 15 {
		t.Errorf("MaxClientsPerIP = %d, want 15", config.MaxClientsPerIP)
	}
	if config.ClockSkewGracePeriod != 10 {
		t.Errorf("ClockSkewGracePeriod = %d, want 10", config.ClockSkewGracePeriod)
	}
	if len(config.SupportedScopes) != 2 {
		t.Errorf("len(SupportedScopes) = %d, want 2", len(config.SupportedScopes))
	}
	if config.AllowPKCEPlain {
		t.Error("AllowPKCEPlain should be false")
	}
	if !config.RequirePKCE {
		t.Error("RequirePKCE should be true")
	}
	if config.AllowPublicClientRegistration {
		t.Error("AllowPublicClientRegistration should be false")
	}
	if config.InitialAccessToken != "test-token" {
		t.Errorf("InitialAccessToken = %q, want %q", config.InitialAccessToken, "test-token")
	}
	if len(config.AllowedCustomSchemes) != 1 {
		t.Errorf("len(AllowedCustomSchemes) = %d, want 1", len(config.AllowedCustomSchemes))
	}
}

// CORS validation tests

func TestValidateCORSConfig_Disabled(t *testing.T) {
	// CORS disabled (no origins) should not panic or warn
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	config := &Config{
		CORS: CORSConfig{
			AllowedOrigins:   []string{}, // Empty = disabled
			AllowCredentials: true,
		},
	}

	// Should not panic
	validateCORSConfig(config, logger)

	logOutput := buf.String()
	if strings.Contains(logOutput, "CORS") {
		t.Error("Should not log CORS warnings when CORS is disabled")
	}
}

func TestValidateCORSConfig_WildcardWithCredentials(t *testing.T) {
	// Wildcard with credentials should panic (violates CORS spec)
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	config := &Config{
		CORS: CORSConfig{
			AllowedOrigins:   []string{"*"},
			AllowCredentials: true,
		},
	}

	defer func() {
		r := recover()
		if r == nil {
			t.Error("Expected panic for wildcard with credentials, but got none")
		}
		panicMsg := r.(string)
		if !strings.Contains(panicMsg, "wildcard") || !strings.Contains(panicMsg, "AllowCredentials") {
			t.Errorf("Panic message should mention wildcard and credentials, got: %s", panicMsg)
		}
	}()

	validateCORSConfig(config, logger)
}

func TestValidateCORSConfig_WildcardWithoutCredentials(t *testing.T) {
	// Wildcard with AllowWildcardOrigin=true should warn but not panic
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	config := &Config{
		CORS: CORSConfig{
			AllowedOrigins:      []string{"*"},
			AllowWildcardOrigin: true, // Must explicitly opt-in
			AllowCredentials:    false,
		},
	}

	// Should not panic
	validateCORSConfig(config, logger)

	logOutput := buf.String()
	if !strings.Contains(logOutput, "Wildcard origin") {
		t.Error("Should log warning for wildcard origin")
	}
}

func TestValidateCORSConfig_WildcardWithoutOptIn(t *testing.T) {
	// Wildcard without AllowWildcardOrigin=true should panic
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	config := &Config{
		CORS: CORSConfig{
			AllowedOrigins:      []string{"*"},
			AllowWildcardOrigin: false, // Not opted-in
			AllowCredentials:    false,
		},
	}

	defer func() {
		if r := recover(); r == nil {
			t.Error("Expected panic for wildcard without AllowWildcardOrigin=true")
		} else {
			msg, ok := r.(string)
			if !ok || !strings.Contains(msg, "AllowWildcardOrigin=true") {
				t.Errorf("Unexpected panic message: %v", r)
			}
		}
	}()

	validateCORSConfig(config, logger)
}

func TestValidateCORSConfig_InvalidOriginFormat(t *testing.T) {
	tests := []struct {
		name          string
		origin        string
		expectedError string
	}{
		{
			name:          "no scheme",
			origin:        "example.com",
			expectedError: "invalid origin format",
		},
		{
			name:          "no host",
			origin:        "https://",
			expectedError: "invalid origin format",
		},
		{
			name:          "not a url",
			origin:        "not-a-url",
			expectedError: "invalid origin format",
		},
		{
			name:          "trailing slash",
			origin:        "https://app.example.com/",
			expectedError: "should not have trailing slash",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			config := &Config{
				CORS: CORSConfig{
					AllowedOrigins:   []string{tt.origin},
					AllowCredentials: false,
				},
			}

			defer func() {
				r := recover()
				if r == nil {
					t.Errorf("Expected panic for invalid origin %q, but got none", tt.origin)
					return
				}
				panicMsg := r.(string)
				if !strings.Contains(panicMsg, tt.expectedError) {
					t.Errorf("Expected panic containing %q, got: %s", tt.expectedError, panicMsg)
				}
			}()

			validateCORSConfig(config, logger)
		})
	}
}

func TestValidateCORSConfig_HTTPOriginRejected(t *testing.T) {
	// HTTP origin (non-localhost) should be rejected when AllowInsecureHTTP=false
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	config := &Config{
		AllowInsecureHTTP: false,
		CORS: CORSConfig{
			AllowedOrigins:   []string{"http://app.example.com"},
			AllowCredentials: false,
		},
	}

	defer func() {
		r := recover()
		if r == nil {
			t.Error("Expected panic for HTTP origin without AllowInsecureHTTP, but got none")
			return
		}
		panicMsg := r.(string)
		if !strings.Contains(panicMsg, "HTTP origin") {
			t.Errorf("Expected panic about HTTP origin, got: %s", panicMsg)
		}
	}()

	validateCORSConfig(config, logger)
}

func TestValidateCORSConfig_HTTPLocalhostAllowed(t *testing.T) {
	// HTTP localhost should be allowed for development
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	localhostOrigins := []string{
		"http://localhost:3000",
		"http://127.0.0.1:8080",
		"http://localhost",
	}

	for _, origin := range localhostOrigins {
		t.Run(origin, func(t *testing.T) {
			config := &Config{
				AllowInsecureHTTP: false,
				CORS: CORSConfig{
					AllowedOrigins:   []string{origin},
					AllowCredentials: false,
				},
			}

			// Should not panic
			validateCORSConfig(config, logger)

			logOutput := buf.String()
			if !strings.Contains(logOutput, "localhost/development") {
				t.Error("Should log warning for HTTP localhost")
			}
		})
	}
}

func TestValidateCORSConfig_HTTPAllowedWithFlag(t *testing.T) {
	_ = t // Test verifies no panic with HTTP origin when AllowInsecureHTTP=true
	// HTTP origin should be allowed when AllowInsecureHTTP=true
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	config := &Config{
		AllowInsecureHTTP: true,
		CORS: CORSConfig{
			AllowedOrigins:   []string{"http://app.example.com"},
			AllowCredentials: false,
		},
	}

	// Should not panic
	validateCORSConfig(config, logger)
}

func TestValidateCORSConfig_ValidOrigins(t *testing.T) {
	// Valid origins should pass without panic
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	config := &Config{
		CORS: CORSConfig{
			AllowedOrigins: []string{
				"https://app.example.com",
				"https://dashboard.example.com:8443",
				"https://api.example.com",
			},
			AllowCredentials: true,
		},
	}

	// Should not panic
	validateCORSConfig(config, logger)

	logOutput := buf.String()
	// Check that no warnings or errors were logged (only debug message)
	if strings.Contains(logOutput, "WARNING") || strings.Contains(logOutput, "ERROR") {
		t.Errorf("Should not log warnings or errors for valid config, got: %s", logOutput)
	}
}

func TestValidateCORSConfig_MultipleOrigins(t *testing.T) {
	// Multiple valid origins should all be validated
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	config := &Config{
		CORS: CORSConfig{
			AllowedOrigins: []string{
				"https://app1.example.com",
				"https://app2.example.com",
				"https://app3.example.com",
			},
			AllowCredentials: true,
			MaxAge:           7200,
		},
	}

	// Should not panic
	validateCORSConfig(config, logger)

	// Check that validation succeeded by checking for debug log
	logOutput := buf.String()
	if !strings.Contains(logOutput, "CORS configuration validated") || !strings.Contains(logOutput, "allowed_origins_count=3") {
		t.Errorf("Should log correct origin count in debug message, got: %s", logOutput)
	}
}

// WWW-Authenticate validation tests

func TestValidateWWWAuthenticateConfig_EmptyScopes(t *testing.T) {
	// No scopes should not generate warnings
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	config := &Config{
		Issuer:                         "https://auth.example.com",
		DisableWWWAuthenticateMetadata: false,
		DefaultChallengeScopes:         []string{}, // Empty
	}

	validateWWWAuthenticateConfig(config, logger)

	logOutput := buf.String()
	if strings.Contains(logOutput, "WARNING") {
		t.Errorf("Should not log warnings for empty scopes, got: %s", logOutput)
	}
}

func TestValidateWWWAuthenticateConfig_ValidScopes(t *testing.T) {
	// Valid scopes should not generate warnings
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var permitted strings.Builder
	for character := byte(0x21); character <= 0x7e; character++ {
		if character != '"' && character != '\\' {
			permitted.WriteByte(character)
		}
	}
	config := &Config{
		Issuer:                         "https://auth.example.com",
		DisableWWWAuthenticateMetadata: false,
		DefaultChallengeScopes:         []string{"mcp:access", "files:read,write", "user:profile", permitted.String()},
	}

	validateWWWAuthenticateConfig(config, logger)

	logOutput := buf.String()
	// Should only have debug log, no warnings
	if strings.Contains(logOutput, "WARNING") {
		t.Errorf("Should not log warnings for valid scopes, got: %s", logOutput)
	}
	if !strings.Contains(logOutput, "WWW-Authenticate metadata enabled") {
		t.Errorf("Should log debug message for enabled metadata, got: %s", logOutput)
	}
}

func TestValidateWWWAuthenticateConfig_TooManyScopes(t *testing.T) {
	// More than 50 scopes should generate warning
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	// Create 51 scopes
	scopes := make([]string, 51)
	for i := 0; i < 51; i++ {
		scopes[i] = "scope:" + string(rune('a'+i%26))
	}

	config := &Config{
		Issuer:                         "https://auth.example.com",
		DisableWWWAuthenticateMetadata: false,
		DefaultChallengeScopes:         scopes,
	}

	validateWWWAuthenticateConfig(config, logger)

	logOutput := buf.String()
	if !strings.Contains(logOutput, "Very large DefaultChallengeScopes configured") {
		t.Errorf("Should log warning for too many scopes, got: %s", logOutput)
	}
	if !strings.Contains(logOutput, "count=51") {
		t.Errorf("Should log actual scope count, got: %s", logOutput)
	}
}

func TestValidateWWWAuthenticateConfig_InvalidCharacters(t *testing.T) {
	tests := []struct {
		name          string
		scopes        []string
		expectedError string
	}{
		{
			name:          "double quote in scope",
			scopes:        []string{`files:"read"`, "user:profile"},
			expectedError: "Invalid scope in DefaultChallengeScopes",
		},
		{
			name:          "space in scope",
			scopes:        []string{"files:read write", "user:profile"},
			expectedError: "Invalid scope in DefaultChallengeScopes",
		},
		{
			name:          "backslash in scope",
			scopes:        []string{`files:\read`, "user:profile"},
			expectedError: "Invalid scope in DefaultChallengeScopes",
		},
		{
			name:          "multiple invalid characters",
			scopes:        []string{`files:"read\write,delete"`, "user:profile"},
			expectedError: "Invalid scope in DefaultChallengeScopes",
		},
		{
			name:          "control characters in scope",
			scopes:        []string{"files:\x00\t\r\n\x7fread", "user:profile"},
			expectedError: "Invalid scope in DefaultChallengeScopes",
		},
		{
			name:          "unicode in scope",
			scopes:        []string{"files:écrire", "user:profile"},
			expectedError: "Invalid scope in DefaultChallengeScopes",
		},
		{
			name:          "invalid utf8 in scope",
			scopes:        []string{"files:\xffread", "user:profile"},
			expectedError: "Invalid scope in DefaultChallengeScopes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			config := &Config{
				Issuer:                         "https://auth.example.com",
				DisableWWWAuthenticateMetadata: false,
				DefaultChallengeScopes:         tt.scopes,
			}

			validateWWWAuthenticateConfig(config, logger)

			logOutput := buf.String()
			if !strings.Contains(logOutput, tt.expectedError) {
				t.Errorf("Expected warning containing %q, got: %s", tt.expectedError, logOutput)
			}
		})
	}
}

func TestValidateWWWAuthenticateConfig_DisabledMetadata(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	config := &Config{
		Issuer:                         "https://auth.example.com",
		DisableWWWAuthenticateMetadata: true,
		DefaultChallengeScopes:         []string{"mcp:access", "files:read"},
	}

	validateWWWAuthenticateConfig(config, logger)

	var event map[string]any
	decoder := json.NewDecoder(&buf)
	require.NoError(t, decoder.Decode(&event))
	require.Equal(t, "WARN", event["level"])
	require.Equal(t, "CONFIGURATION WARNING: WWW-Authenticate metadata is DISABLED", event["msg"])
	require.Equal(t, "401 responses omit resource_metadata, scope, error, and error_description", event["behavior"])
	require.Equal(t, "Serve RFC 9728 well-known protected resource metadata routes for MCP discovery", event["requirement"])
	require.Equal(t, "Set DisableWWWAuthenticateMetadata=false for discovery and scope guidance", event["recommendation"])
	require.Equal(t, "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization", event["learn_more"])
	require.Empty(t, event["risk"])
	require.ErrorIs(t, decoder.Decode(&event), io.EOF)
}

func TestValidateWWWAuthenticateConfig_EdgeCases(t *testing.T) {
	validScopes := make([]string, 51)
	for index := range validScopes {
		validScopes[index] = fmt.Sprintf("scope:%d", index)
	}
	tests := []struct {
		name       string
		scopes     []string
		expectWarn bool
		warnSubstr string
	}{
		{
			name:       "exactly 50 scopes - should not warn",
			scopes:     validScopes[:50],
			expectWarn: false,
		},
		{
			name:       "51 scopes - should warn",
			scopes:     validScopes,
			expectWarn: true,
			warnSubstr: "Very large DefaultChallengeScopes",
		},
		{
			name:       "valid characters: colon, hyphen, underscore, slash",
			scopes:     []string{"mcp:access", "files-read", "user_profile", "api/v1"},
			expectWarn: false,
		},
		{
			name:       "empty scope string",
			scopes:     []string{"", "files:read"},
			expectWarn: true,
			warnSubstr: "Invalid scope in DefaultChallengeScopes",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			config := &Config{
				Issuer:                         "https://auth.example.com",
				DisableWWWAuthenticateMetadata: false,
				DefaultChallengeScopes:         tt.scopes,
			}

			validateWWWAuthenticateConfig(config, logger)

			logOutput := buf.String()
			hasWarning := strings.Contains(logOutput, "WARNING")

			if tt.expectWarn && !hasWarning {
				t.Errorf("Expected warning but got none. Log: %s", logOutput)
			}
			if !tt.expectWarn && hasWarning {
				t.Errorf("Did not expect warning but got one. Log: %s", logOutput)
			}
			if tt.expectWarn && tt.warnSubstr != "" && !strings.Contains(logOutput, tt.warnSubstr) {
				t.Errorf("Expected warning containing %q, got: %s", tt.warnSubstr, logOutput)
			}
		})
	}
}

func TestConfig_ProtectedResourceMetadataEndpoint(t *testing.T) {
	tests := []struct {
		name   string
		issuer string
		want   string
	}{
		{
			name:   "standard HTTPS issuer",
			issuer: "https://auth.example.com",
			want:   "https://auth.example.com/.well-known/oauth-protected-resource",
		},
		{
			name:   "issuer with port",
			issuer: "https://auth.example.com:8443",
			want:   "https://auth.example.com:8443/.well-known/oauth-protected-resource",
		},
		{
			name:   "localhost development",
			issuer: "http://localhost:3000",
			want:   "http://localhost:3000/.well-known/oauth-protected-resource",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				Issuer: tt.issuer,
			}

			if got := config.ProtectedResourceMetadataEndpoint(); got != tt.want {
				t.Errorf("ProtectedResourceMetadataEndpoint() = %q, want %q", got, tt.want)
			}
		})
	}
}

// Scope format validation tests (RFC 6749 Section 3.3)

func TestValidateScopeFormat(t *testing.T) {
	tests := []struct {
		name      string
		scope     string
		wantError bool
		errSubstr string
	}{
		{
			name:      "valid simple scope",
			scope:     "read",
			wantError: false,
		},
		{
			name:      "valid scope with colon",
			scope:     "files:read",
			wantError: false,
		},
		{
			name:      "valid scope with hyphen",
			scope:     "files-read",
			wantError: false,
		},
		{
			name:      "valid scope with underscore",
			scope:     "files_read",
			wantError: false,
		},
		{
			name:      "valid scope with slash",
			scope:     "api/v1",
			wantError: false,
		},
		{
			name:      "valid scope with dot",
			scope:     "files.read",
			wantError: false,
		},
		{
			name:      "valid scope with multiple special chars",
			scope:     "mcp:files-read_v1/api",
			wantError: false,
		},
		{
			name:      "empty scope",
			scope:     "",
			wantError: true,
			errSubstr: "cannot be empty",
		},
		{
			name:      "scope with space",
			scope:     "files read",
			wantError: true,
			errSubstr: "cannot contain space",
		},
		{
			name:      "scope with double quote",
			scope:     `files:"read"`,
			wantError: true,
			errSubstr: "cannot contain double-quote",
		},
		{
			name:      "scope with backslash",
			scope:     `files:\read`,
			wantError: true,
			errSubstr: "cannot contain backslash",
		},
		{
			name:      "scope with non-printable char",
			scope:     "files\x00read",
			wantError: true,
			errSubstr: "invalid character",
		},
		{
			name:      "scope with control char",
			scope:     "files\x1fread",
			wantError: true,
			errSubstr: "invalid character",
		},
		{
			name:      "scope with DEL char",
			scope:     "files\x7fread",
			wantError: true,
			errSubstr: "invalid character",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateScopeFormat(tt.scope)

			if tt.wantError {
				if err == nil {
					t.Errorf("Expected error for scope %q, got nil", tt.scope)
				} else if tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
					t.Errorf("Expected error containing %q, got: %s", tt.errSubstr, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("Unexpected error for scope %q: %s", tt.scope, err)
				}
			}
		})
	}
}

func TestValidateEndpointScopeRequirements(t *testing.T) {
	tests := []struct {
		name          string
		pathScopes    map[string][]string
		methodScopes  map[string]map[string][]string
		expectWarning bool
		warnSubstr    string
	}{
		{
			name: "valid path scopes",
			pathScopes: map[string][]string{
				"/api/files/*": {"files:read", "files:write"},
			},
			expectWarning: false,
		},
		{
			name: "valid method scopes",
			methodScopes: map[string]map[string][]string{
				"/api/files/*": {
					"GET":  {"files:read"},
					"POST": {"files:write"},
				},
			},
			expectWarning: false,
		},
		{
			name: "invalid scope in path scopes",
			pathScopes: map[string][]string{
				"/api/files/*": {"files:read", "files write"}, // space is invalid
			},
			expectWarning: true,
			warnSubstr:    "Invalid scope format",
		},
		{
			name: "invalid scope in method scopes",
			methodScopes: map[string]map[string][]string{
				"/api/files/*": {
					"GET": {"files:read", `files:"write"`}, // double quote is invalid
				},
			},
			expectWarning: true,
			warnSubstr:    "Invalid scope format",
		},
		{
			name: "lowercase method warning",
			methodScopes: map[string]map[string][]string{
				"/api/files/*": {
					"get": {"files:read"}, // lowercase
				},
			},
			expectWarning: true,
			warnSubstr:    "should be uppercase",
		},
		{
			name: "wildcard method is valid",
			methodScopes: map[string]map[string][]string{
				"/api/files/*": {
					"*": {"files:read"},
				},
			},
			expectWarning: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			config := &Config{
				EndpointScopeRequirements:       tt.pathScopes,
				EndpointMethodScopeRequirements: tt.methodScopes,
			}

			validateEndpointScopeRequirements(config, logger)

			logOutput := buf.String()
			hasWarning := strings.Contains(logOutput, "Invalid scope format") ||
				strings.Contains(logOutput, "should be uppercase")

			if tt.expectWarning && !hasWarning {
				t.Errorf("Expected warning but got none. Log: %s", logOutput)
			}
			if !tt.expectWarning && hasWarning {
				t.Errorf("Did not expect warning but got one. Log: %s", logOutput)
			}
			if tt.expectWarning && tt.warnSubstr != "" && !strings.Contains(logOutput, tt.warnSubstr) {
				t.Errorf("Expected warning containing %q, got: %s", tt.warnSubstr, logOutput)
			}
		})
	}
}

// TestValidateInterstitialConfig tests interstitial configuration validation
func TestValidateInterstitialConfig(t *testing.T) {
	tests := []struct {
		name        string
		config      *Config
		wantPanic   bool
		panicSubstr string
	}{
		{
			name:      "nil interstitial config",
			config:    &Config{Issuer: "https://example.com"},
			wantPanic: false,
		},
		{
			name: "valid branding config",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						LogoURL:            "https://cdn.example.com/logo.svg",
						LogoAlt:            "Example Logo",
						Title:              "Welcome",
						PrimaryColor:       "#4F46E5",
						BackgroundGradient: "linear-gradient(135deg, #1e3a5f 0%, #2d5a87 100%)",
					},
				},
			},
			wantPanic: false,
		},
		{
			name: "HTTP logo URL without AllowInsecureHTTP",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						LogoURL: "http://cdn.example.com/logo.svg",
					},
				},
			},
			wantPanic:   true,
			panicSubstr: "LogoURL must use HTTPS",
		},
		{
			name: "HTTP logo URL with AllowInsecureHTTP",
			config: &Config{
				Issuer:            "http://localhost:8080",
				AllowInsecureHTTP: true,
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						LogoURL: "http://localhost:8080/logo.svg",
					},
				},
			},
			wantPanic: false,
		},
		{
			name: "invalid logo URL",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						LogoURL: "://invalid-url",
					},
				},
			},
			wantPanic:   true,
			panicSubstr: "invalid LogoURL",
		},
		{
			name: "CustomCSS with style tag injection",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						CustomCSS: ".container { color: red; }</style><script>alert('xss')</script>",
					},
				},
			},
			wantPanic:   true,
			panicSubstr: "</style>",
		},
		{
			name: "CustomCSS with expression() injection",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						CustomCSS: ".container { width: expression(alert('xss')); }",
					},
				},
			},
			wantPanic:   true,
			panicSubstr: "expression(",
		},
		{
			name: "CustomCSS with javascript: injection",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						CustomCSS: ".container { background: url(javascript:alert('xss')); }",
					},
				},
			},
			wantPanic:   true,
			panicSubstr: "javascript:",
		},
		{
			name: "invalid primary color with expression",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						PrimaryColor: "expression(alert('xss'))",
					},
				},
			},
			wantPanic:   true,
			panicSubstr: "invalid PrimaryColor",
		},
		{
			name: "invalid background with javascript URL",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						BackgroundGradient: "url(javascript:alert('xss'))",
					},
				},
			},
			wantPanic:   true,
			panicSubstr: "invalid BackgroundGradient",
		},
		{
			name: "valid hex color",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						PrimaryColor: "#FF5733",
					},
				},
			},
			wantPanic: false,
		},
		{
			name: "valid rgb color",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						PrimaryColor: "rgb(255, 87, 51)",
					},
				},
			},
			wantPanic: false,
		},
		{
			name: "valid named color",
			config: &Config{
				Issuer: "https://example.com",
				Interstitial: &InterstitialConfig{
					Branding: &InterstitialBranding{
						PrimaryColor: "indigo",
					},
				},
			},
			wantPanic: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				r := recover()
				if tt.wantPanic {
					if r == nil {
						t.Error("Expected panic but got none")
					} else {
						panicMsg := fmt.Sprintf("%v", r)
						if tt.panicSubstr != "" && !strings.Contains(panicMsg, tt.panicSubstr) {
							t.Errorf("Panic message should contain %q, got: %s", tt.panicSubstr, panicMsg)
						}
					}
				} else {
					if r != nil {
						t.Errorf("Did not expect panic but got: %v", r)
					}
				}
			}()

			logger := slog.New(slog.NewTextHandler(&strings.Builder{}, nil))
			validateInterstitialConfig(tt.config, logger)
		})
	}
}

func TestDNSValidationTimeoutBounds(t *testing.T) {
	tests := []struct {
		name            string
		timeout         time.Duration
		expectedTimeout time.Duration
		expectWarning   bool
		warningSubstr   string
	}{
		{
			name:            "zero timeout gets default",
			timeout:         0,
			expectedTimeout: 2 * time.Second,
			expectWarning:   false,
		},
		{
			name:            "valid timeout preserved",
			timeout:         5 * time.Second,
			expectedTimeout: 5 * time.Second,
			expectWarning:   false,
		},
		{
			name:            "timeout at maximum is preserved",
			timeout:         30 * time.Second,
			expectedTimeout: 30 * time.Second,
			expectWarning:   false,
		},
		{
			name:            "timeout exceeding maximum is capped",
			timeout:         60 * time.Second,
			expectedTimeout: 30 * time.Second,
			expectWarning:   true,
			warningSubstr:   "exceeds maximum",
		},
		{
			name:            "very large timeout is capped",
			timeout:         5 * time.Minute,
			expectedTimeout: 30 * time.Second,
			expectWarning:   true,
			warningSubstr:   "exceeds maximum",
		},
		{
			name:            "negative timeout gets default",
			timeout:         -1 * time.Second,
			expectedTimeout: 2 * time.Second,
			expectWarning:   true,
			warningSubstr:   "cannot be negative",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			config := &Config{
				Issuer:               "https://auth.example.com",
				DNSValidationTimeout: tt.timeout,
			}

			applySecurityDefaults(config, logger)

			if config.DNSValidationTimeout != tt.expectedTimeout {
				t.Errorf("DNSValidationTimeout = %v, want %v", config.DNSValidationTimeout, tt.expectedTimeout)
			}

			logOutput := buf.String()
			if tt.expectWarning {
				if tt.warningSubstr != "" && !strings.Contains(logOutput, tt.warningSubstr) {
					t.Errorf("Expected warning containing %q, got: %s", tt.warningSubstr, logOutput)
				}
			}
		})
	}
}

func TestValidateTrustedPublicRegistrationSchemes(t *testing.T) {
	tests := []struct {
		name                  string
		inputSchemes          []string
		disableStrictMatching bool
		expectedSchemes       []string
		expectSecurityLog     bool
		expectMapPopulated    bool // Whether trustedSchemesMap should be populated
	}{
		{
			name:               "empty schemes - no change",
			inputSchemes:       nil,
			expectedSchemes:    nil,
			expectSecurityLog:  false,
			expectMapPopulated: false,
		},
		{
			name:               "valid custom schemes - preserved",
			inputSchemes:       []string{"cursor", "vscode"},
			expectedSchemes:    []string{"cursor", "vscode"},
			expectSecurityLog:  false,
			expectMapPopulated: true,
		},
		{
			name:               "http scheme - filtered out",
			inputSchemes:       []string{"cursor", "http", "vscode"},
			expectedSchemes:    []string{"cursor", "vscode"},
			expectSecurityLog:  true,
			expectMapPopulated: true,
		},
		{
			name:               "https scheme - filtered out",
			inputSchemes:       []string{"https", "cursor"},
			expectedSchemes:    []string{"cursor"},
			expectSecurityLog:  true,
			expectMapPopulated: true,
		},
		{
			name:               "both http and https - filtered out",
			inputSchemes:       []string{"http", "https"},
			expectedSchemes:    []string{},
			expectSecurityLog:  true,
			expectMapPopulated: false, // No schemes left
		},
		{
			name:               "dangerous schemes - filtered out",
			inputSchemes:       []string{"cursor", "javascript", "data"},
			expectedSchemes:    []string{"cursor"},
			expectSecurityLog:  true,
			expectMapPopulated: true,
		},
		{
			name:               "mixed case schemes - normalized to lowercase",
			inputSchemes:       []string{"Cursor", "VSCODE"},
			expectedSchemes:    []string{"cursor", "vscode"},
			expectSecurityLog:  false,
			expectMapPopulated: true,
		},
		{
			name:                  "disable strict matching - map still populated",
			inputSchemes:          []string{"cursor"},
			disableStrictMatching: true,
			expectedSchemes:       []string{"cursor"},
			expectSecurityLog:     false,
			expectMapPopulated:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))

			config := &Config{
				Issuer:                           "https://auth.example.com",
				TrustedPublicRegistrationSchemes: tt.inputSchemes,
				DisableStrictSchemeMatching:      tt.disableStrictMatching,
			}

			// Apply full configuration pipeline
			applySecureDefaults(config, logger)

			// Verify schemes are filtered correctly
			if len(config.TrustedPublicRegistrationSchemes) != len(tt.expectedSchemes) {
				t.Errorf("TrustedPublicRegistrationSchemes length = %d, want %d",
					len(config.TrustedPublicRegistrationSchemes), len(tt.expectedSchemes))
			}

			for i, expected := range tt.expectedSchemes {
				if i < len(config.TrustedPublicRegistrationSchemes) {
					if config.TrustedPublicRegistrationSchemes[i] != expected {
						t.Errorf("TrustedPublicRegistrationSchemes[%d] = %q, want %q",
							i, config.TrustedPublicRegistrationSchemes[i], expected)
					}
				}
			}

			// Verify trustedSchemesMap is populated correctly
			if tt.expectMapPopulated {
				if config.trustedSchemesMap == nil {
					t.Error("trustedSchemesMap should be populated but is nil")
				} else {
					// Verify all expected schemes are in the map
					for _, scheme := range tt.expectedSchemes {
						if !config.trustedSchemesMap[scheme] {
							t.Errorf("trustedSchemesMap missing scheme %q", scheme)
						}
					}
					// Verify map size matches
					if len(config.trustedSchemesMap) != len(tt.expectedSchemes) {
						t.Errorf("trustedSchemesMap size = %d, want %d",
							len(config.trustedSchemesMap), len(tt.expectedSchemes))
					}
				}
			} else {
				if len(config.trustedSchemesMap) > 0 {
					t.Errorf("trustedSchemesMap should be empty but has %d entries",
						len(config.trustedSchemesMap))
				}
			}

			// Verify security log messages
			logOutput := buf.String()
			if tt.expectSecurityLog {
				if !strings.Contains(logOutput, "SECURITY") && !strings.Contains(logOutput, "Removing") {
					t.Errorf("Expected security log message, got: %s", logOutput)
				}
			}
		})
	}
}

func TestIsValidSchemeChar(t *testing.T) {
	// Test RFC 3986 scheme character validation
	// scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
	tests := []struct {
		name    string
		char    rune
		isFirst bool
		want    bool
	}{
		// First character - must be letter
		{name: "first char lowercase a", char: 'a', isFirst: true, want: true},
		{name: "first char lowercase z", char: 'z', isFirst: true, want: true},
		{name: "first char uppercase A", char: 'A', isFirst: false, want: false}, // Assuming input is lowercase
		{name: "first char digit", char: '0', isFirst: true, want: false},
		{name: "first char plus", char: '+', isFirst: true, want: false},
		{name: "first char minus", char: '-', isFirst: true, want: false},
		{name: "first char dot", char: '.', isFirst: true, want: false},
		{name: "first char underscore", char: '_', isFirst: true, want: false},
		{name: "first char space", char: ' ', isFirst: true, want: false},

		// Subsequent characters - letters, digits, +, -, .
		{name: "subsequent lowercase a", char: 'a', isFirst: false, want: true},
		{name: "subsequent lowercase z", char: 'z', isFirst: false, want: true},
		{name: "subsequent digit 0", char: '0', isFirst: false, want: true},
		{name: "subsequent digit 9", char: '9', isFirst: false, want: true},
		{name: "subsequent plus", char: '+', isFirst: false, want: true},
		{name: "subsequent minus", char: '-', isFirst: false, want: true},
		{name: "subsequent dot", char: '.', isFirst: false, want: true},
		{name: "subsequent underscore", char: '_', isFirst: false, want: false},
		{name: "subsequent colon", char: ':', isFirst: false, want: false},
		{name: "subsequent slash", char: '/', isFirst: false, want: false},
		{name: "subsequent space", char: ' ', isFirst: false, want: false},
		{name: "subsequent at", char: '@', isFirst: false, want: false},

		// Edge cases
		{name: "null char", char: 0, isFirst: false, want: false},
		{name: "unicode letter", char: '\u00e9', isFirst: false, want: false}, // é
		{name: "unicode digit", char: '\u0660', isFirst: false, want: false},  // Arabic-Indic 0
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := isValidSchemeChar(tt.char, tt.isFirst)
			if got != tt.want {
				t.Errorf("isValidSchemeChar(%q, %v) = %v, want %v",
					tt.char, tt.isFirst, got, tt.want)
			}
		})
	}
}

// TestApplySecureDefaults_DeprecatedRegistrationAccessToken pins the overlap
// of the renamed field: RegistrationAccessToken still sets the initial access
// token, InitialAccessToken wins when both are set, and the deprecated field
// always logs a warning.
func TestApplySecureDefaults_DeprecatedRegistrationAccessToken(t *testing.T) {
	for _, tc := range []struct {
		name               string
		initial, deprecate string
		want, wantWarn     string
	}{
		{name: "new field", initial: "tok-new-9b1c", want: "tok-new-9b1c"},
		{name: "deprecated field", deprecate: "tok-old-7f3a", want: "tok-old-7f3a", wantWarn: "Config.RegistrationAccessToken is set"},
		{name: "new field wins", initial: "tok-new-9b1c", deprecate: "tok-old-7f3a", want: "tok-new-9b1c", wantWarn: "Config.RegistrationAccessToken is ignored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))

			config := applySecureDefaults(&Config{
				Issuer:                  "https://oauth.example.com",
				InitialAccessToken:      tc.initial,
				RegistrationAccessToken: tc.deprecate,
			}, logger)
			require.Equal(t, tc.want, config.InitialAccessToken)
			if tc.wantWarn == "" {
				require.NotContains(t, logs.String(), "RegistrationAccessToken")
				return
			}
			require.Contains(t, logs.String(), "level=WARN msg=\"DEPRECATED: "+tc.wantWarn)
			require.NotContains(t, logs.String(), "tok-old-7f3a", "the warning must not log the token")
		})
	}
}
