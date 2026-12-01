package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/privateaddr"
)

// Redirect URI validation stage constants for metrics.
const (
	// RedirectURIStageRegistration indicates validation during client registration.
	RedirectURIStageRegistration = "registration"
	// RedirectURIStageAuthorization indicates validation during authorization request.
	RedirectURIStageAuthorization = "authorization"
)

// RedirectURISecurityError represents a redirect URI validation error
// with detailed information for operators while keeping error messages generic for clients.
type RedirectURISecurityError struct {
	// Category is the error category for logging/metrics
	Category string
	// URI is the offending redirect URI (sanitized for logging)
	URI string
	// Reason is the detailed internal reason (for logs, not returned to client)
	Reason string
	// ClientMessage is the message safe to return to clients
	ClientMessage string
}

func (e *RedirectURISecurityError) Error() string {
	return e.ClientMessage
}

// newRedirectURISecurityError creates a new RedirectURISecurityError with automatic URI sanitization.
// This constructor ensures that URIs are always sanitized for logging, reducing code duplication
// and preventing accidental exposure of sensitive URI components (query params, credentials).
func newRedirectURISecurityError(category, rawURI, reason, clientMessage string) *RedirectURISecurityError {
	return &RedirectURISecurityError{
		Category:      category,
		URI:           sanitizeURIForLogging(rawURI),
		Reason:        reason,
		ClientMessage: clientMessage,
	}
}

// Redirect URI security error categories for metrics and logging.
const (
	RedirectURIErrorCategoryBlockedScheme = "blocked_scheme"
	RedirectURIErrorCategoryPrivateIP     = "private_ip"
	RedirectURIErrorCategoryLinkLocal     = "link_local"
	// Deprecated: never returned; loopback redirect URIs are always allowed.
	RedirectURIErrorCategoryLoopback        = "loopback_not_allowed"
	RedirectURIErrorCategoryHTTPNotAllowed  = "http_not_allowed"
	RedirectURIErrorCategoryDNSPrivateIP    = "dns_resolves_to_private_ip"
	RedirectURIErrorCategoryDNSLinkLocal    = "dns_resolves_to_link_local"
	RedirectURIErrorCategoryDNSFailure      = "dns_resolution_failed"
	RedirectURIErrorCategoryInvalidFormat   = "invalid_format"
	RedirectURIErrorCategoryFragment        = "fragment_not_allowed"
	RedirectURIErrorCategoryUnspecifiedAddr = "unspecified_address"
	// RedirectURIErrorCategoryLoopbackRequired marks a redirect URI that is
	// not loopback while RestrictRegistrationToLoopbackRedirectURIs is set.
	RedirectURIErrorCategoryLoopbackRequired = "loopback_required"
)

// ValidateRedirectURIForRegistration performs comprehensive security validation
// on a redirect URI during client registration. This is the primary entry point
// for redirect URI validation with full security controls.
//
// This implements OAuth 2.0 Security BCP Section 4.1 and addresses:
// - Authorization codes redirected to private or link-local addresses (browser-redirect policy)
// - XSS attacks via dangerous schemes (javascript:, data:)
// - Open redirect vulnerabilities
//
// The validation is configurable via Config to support different deployment scenarios:
// - Production SaaS: Strict validation (default)
// - Internal/VPN: Allow private IPs
// - Development: Relaxed validation
//
// With RestrictRegistrationToLoopbackRedirectURIs, only http and https
// redirect URIs on a loopback host are accepted. That check runs first, so a
// refused URI never triggers a DNS lookup of its host.
func (s *Server) ValidateRedirectURIForRegistration(ctx context.Context, redirectURI string) error {
	var err error
	if s.Config.RestrictRegistrationToLoopbackRedirectURIs {
		err = validateLoopbackRedirectURI(redirectURI)
	}
	if err == nil {
		err = s.validateRedirectURIInternal(ctx, redirectURI)
	}
	if err != nil {
		// Record security metric for monitoring/alerting
		category := GetRedirectURIErrorCategory(err)
		if category != "" {
			s.recordRedirectURISecurityMetric(ctx, category, RedirectURIStageRegistration)
		}
	}
	return err
}

// validateLoopbackRedirectURI refuses a redirect URI that is not http or
// https on a loopback host (localhost, 127.0.0.0/8, [::1]; RFC 8252 §7.3).
func validateLoopbackRedirectURI(redirectURI string) error {
	parsed, err := url.Parse(redirectURI)
	if err == nil {
		scheme := strings.ToLower(parsed.Scheme)
		if (scheme == SchemeHTTP || scheme == SchemeHTTPS) && isLoopbackAddress(parsed.Hostname()) {
			return nil
		}
	}
	return newRedirectURISecurityError(
		RedirectURIErrorCategoryLoopbackRequired,
		redirectURI,
		"RestrictRegistrationToLoopbackRedirectURIs=true requires a loopback redirect URI",
		"redirect_uri: only loopback redirect URIs (http://127.0.0.1, http://[::1], http://localhost) may be registered",
	)
}

// validateRedirectURIInternal performs the actual redirect URI validation.
// This is separated from ValidateRedirectURIForRegistration to allow metrics
// recording at the appropriate stage (registration vs authorization).
func (s *Server) validateRedirectURIInternal(ctx context.Context, redirectURI string) error {
	// Parse the redirect URI first
	parsed, err := url.Parse(redirectURI)
	if err != nil {
		return newRedirectURISecurityError(
			RedirectURIErrorCategoryInvalidFormat,
			redirectURI,
			fmt.Sprintf("URL parse error: %v", err),
			"redirect_uri: invalid URI format",
		)
	}

	// OAuth 2.0 Security BCP Section 4.1.3: redirect_uri MUST NOT contain fragments
	// Fragments could be used for XSS attacks
	if parsed.Fragment != "" {
		return newRedirectURISecurityError(
			RedirectURIErrorCategoryFragment,
			redirectURI,
			"URI contains fragment which is prohibited by OAuth 2.0 Security BCP",
			"redirect_uri: fragments are not allowed (OAuth 2.0 Security BCP)",
		)
	}

	scheme := strings.ToLower(parsed.Scheme)

	// Step 1: Check for blocked schemes (always blocked, regardless of mode)
	if err := s.validateSchemeNotBlocked(scheme, redirectURI); err != nil {
		return err
	}

	// Step 2: Handle HTTP/HTTPS schemes
	if scheme == SchemeHTTP || scheme == SchemeHTTPS {
		return s.validateHTTPRedirectURI(ctx, parsed, redirectURI)
	}

	// Step 3: Handle custom schemes (for native apps)
	// Custom schemes are validated separately via validateCustomScheme in validation.go
	if err := validateCustomScheme(scheme, s.Config.AllowedCustomSchemes); err != nil {
		return newRedirectURISecurityError(
			RedirectURIErrorCategoryBlockedScheme,
			redirectURI,
			err.Error(),
			fmt.Sprintf("redirect_uri: scheme '%s' is not allowed", scheme),
		)
	}

	return nil
}

// validateSchemeNotBlocked checks if a URI scheme is in the blocked list.
// Blocked schemes are never allowed regardless of configuration (security invariant).
// Both the scheme parameter and blocked list entries are normalized to lowercase
// for case-insensitive comparison (defense in depth).
// The rawURI parameter is sanitized automatically when creating the error.
func (s *Server) validateSchemeNotBlocked(scheme, rawURI string) error {
	// Normalize scheme to lowercase for case-insensitive comparison (defense in depth)
	normalizedScheme := strings.ToLower(scheme)
	for _, blocked := range s.Config.BlockedRedirectSchemes {
		if normalizedScheme == strings.ToLower(blocked) {
			return newRedirectURISecurityError(
				RedirectURIErrorCategoryBlockedScheme,
				rawURI,
				fmt.Sprintf("scheme '%s' is in blocked list", blocked),
				fmt.Sprintf("redirect_uri: scheme '%s' is blocked for security reasons", normalizedScheme),
			)
		}
	}
	return nil
}

// validateHTTPRedirectURI validates HTTP/HTTPS redirect URIs with full security checks.
// This is the core validation logic that applies ProductionMode rules.
// The rawURI parameter is sanitized automatically when creating errors.
func (s *Server) validateHTTPRedirectURI(ctx context.Context, parsed *url.URL, rawURI string) error {
	scheme := strings.ToLower(parsed.Scheme)
	hostname := parsed.Hostname()

	// Step 1: loopback addresses (localhost, 127.x.x.x, ::1) are always
	// allowed, over HTTP too (RFC 8252 §7.3, §8.3)
	if isLoopbackAddress(hostname) {
		return nil
	}

	// Step 2: In ProductionMode, non-loopback HTTP is not allowed
	if s.Config.ProductionMode && scheme == SchemeHTTP {
		return newRedirectURISecurityError(
			RedirectURIErrorCategoryHTTPNotAllowed,
			rawURI,
			"ProductionMode=true requires HTTPS for non-loopback URIs",
			"redirect_uri: HTTPS is required in production (HTTP only allowed for localhost)",
		)
	}

	// Step 3: Check if hostname is an IP address
	if ip := net.ParseIP(hostname); ip != nil {
		return s.validateIPAddress(ip, rawURI)
	}

	// Step 4: Hostname-based validation (optionally with DNS resolution)
	if s.Config.DNSValidation {
		return s.validateHostnameWithDNS(ctx, hostname, rawURI)
	}

	return nil
}

// validateIPAddress checks if an IP address is allowed based on security configuration.
// It keeps authorization codes from being redirected to internal networks or
// cloud metadata addresses; the server itself never connects to the redirect URI.
// The rawURI parameter is sanitized automatically when creating errors.
//
// IMPORTANT: This function does NOT check for loopback addresses. Loopback handling is
// done separately by validateHTTPRedirectURI to allow HTTP on loopback per RFC 8252
// Section 7.3. The caller must check isLoopbackAddress() before calling this function
// if loopback addresses need special treatment (e.g., allowing HTTP).
func (s *Server) validateIPAddress(ip net.IP, rawURI string) error {
	// Check for unspecified addresses (0.0.0.0, ::)
	// These are always blocked as they can bind to all interfaces or have undefined behavior
	if ip.IsUnspecified() {
		return newRedirectURISecurityError(
			RedirectURIErrorCategoryUnspecifiedAddr,
			rawURI,
			fmt.Sprintf("IP %s is unspecified (0.0.0.0 or ::)", ip.String()),
			"redirect_uri: unspecified addresses (0.0.0.0, ::) are not allowed",
		)
	}

	// Check for private IP ranges (RFC 1918, RFC 4193)
	if ip.IsPrivate() {
		if !s.Config.AllowPrivateIPRedirectURIs {
			return newRedirectURISecurityError(
				RedirectURIErrorCategoryPrivateIP,
				rawURI,
				fmt.Sprintf("IP %s is in private range (RFC 1918)", ip.String()),
				"redirect_uri: private IP addresses are not allowed",
			)
		}
	}

	// Check for link-local addresses (169.254.x.x, fe80::/10) and link-local multicast
	// (cloud metadata services live at 169.254.169.254)
	if helpers.IsLinkLocal(ip) && !s.Config.AllowLinkLocalRedirectURIs {
		return newRedirectURISecurityError(
			RedirectURIErrorCategoryLinkLocal,
			rawURI,
			fmt.Sprintf("IP %s is link-local (could target cloud metadata services)", ip.String()),
			"redirect_uri: link-local addresses are not allowed",
		)
	}

	return nil
}

// validateHostnameWithDNS resolves a hostname and validates the resulting IP addresses.
// This provides defense against DNS rebinding attacks where an attacker controls DNS
// to initially resolve to a public IP (for validation) but later to an internal IP.
//
// Behavior on DNS failure:
// - DNSValidationStrict=false (default): Log warning and allow registration (fail-open)
// - DNSValidationStrict=true: Block registration (fail-closed)
//
// SECURITY NOTE (TOCTOU): DNS validation at registration time does not fully prevent
// DNS rebinding attacks. An attacker could:
// 1. Register with a hostname resolving to a public IP
// 2. Later change DNS to resolve to an internal IP
// For full protection, enable ValidateRedirectURIAtAuthorization to re-validate
// at authorization time.
func (s *Server) validateHostnameWithDNS(ctx context.Context, hostname, rawURI string) error {
	// Create timeout context for DNS resolution
	resolveCtx, cancel := context.WithTimeout(ctx, s.Config.DNSValidationTimeout)
	defer cancel()

	resolver := s.Config.DNSResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	ips, err := resolver.LookupIP(resolveCtx, "ip", hostname)
	if err != nil {
		// DNS resolution failed
		if s.Config.DNSValidationStrict {
			// Strict mode: fail-closed - block registration on DNS failure
			s.Logger.Warn("DNS resolution failed during redirect URI validation (strict mode - blocking)",
				"hostname", hostname,
				logKeyError, err,
				logKeyAction, "blocking_registration",
				"mode", "strict")
			return newRedirectURISecurityError(
				RedirectURIErrorCategoryDNSFailure,
				rawURI,
				fmt.Sprintf("DNS resolution failed for hostname '%s': %v (strict mode)", hostname, err),
				"redirect_uri: hostname could not be resolved (DNS validation required)",
			)
		}
		// Default mode: fail-open - log warning but allow registration
		// This prevents false positives for legitimate hostnames with temporary DNS issues
		s.Logger.Warn("DNS resolution failed during redirect URI validation (allowing registration)",
			"hostname", hostname,
			logKeyError, err,
			logKeyAction, "allowing_registration",
			"mode", "permissive",
			"recommendation", "Enable DNSValidationStrict=true for fail-closed behavior")
		return nil
	}

	allowPrivate := s.Config.AllowPrivateIPRedirectURIs || privateaddr.NewHostSet(s.Config.AllowPrivateIPRedirectURIHosts).Contains(hostname)
	for _, ip := range ips {
		if ip.IsPrivate() && !allowPrivate {
			return newRedirectURISecurityError(
				RedirectURIErrorCategoryDNSPrivateIP,
				rawURI,
				fmt.Sprintf("hostname '%s' resolves to private IP %s", hostname, ip.String()),
				"redirect_uri: hostname resolves to private IP address",
			)
		}

		// Check for link-local IPs (unicast and multicast)
		if helpers.IsLinkLocal(ip) && !s.Config.AllowLinkLocalRedirectURIs {
			return newRedirectURISecurityError(
				RedirectURIErrorCategoryDNSLinkLocal,
				rawURI,
				fmt.Sprintf("hostname '%s' resolves to link-local IP %s", hostname, ip.String()),
				"redirect_uri: hostname resolves to link-local address",
			)
		}
	}

	return nil
}

// ValidateRedirectURIsForRegistration validates multiple redirect URIs for client registration.
// Returns an error for the first invalid URI found.
func (s *Server) ValidateRedirectURIsForRegistration(ctx context.Context, redirectURIs []string) error {
	if len(redirectURIs) == 0 {
		return fmt.Errorf("redirect_uri: at least one redirect URI is required")
	}

	for _, uri := range redirectURIs {
		if err := s.ValidateRedirectURIForRegistration(ctx, uri); err != nil {
			return err
		}
	}

	return nil
}

// sanitizeURIForLogging removes potentially sensitive information from URIs for logging.
// This prevents leaking credentials or tokens in logs while still providing useful context.
func sanitizeURIForLogging(uri string) string {
	parsed, err := url.Parse(uri)
	if err != nil {
		// If we can't parse it, truncate for safety
		if len(uri) > 100 {
			return uri[:100] + "...[truncated]"
		}
		return uri
	}

	// Remove query parameters and fragment
	parsed.RawQuery = ""
	parsed.Fragment = ""

	// Remove userinfo (user:password in URLs)
	parsed.User = nil

	return parsed.String()
}

// IsRedirectURISecurityError checks if an error is a redirect URI security validation error.
// Uses errors.As to properly handle wrapped errors.
func IsRedirectURISecurityError(err error) bool {
	var secErr *RedirectURISecurityError
	return errors.As(err, &secErr)
}

// GetRedirectURIErrorCategory returns the error category if the error is a RedirectURISecurityError.
// Uses errors.As to properly handle wrapped errors.
func GetRedirectURIErrorCategory(err error) string {
	var secErr *RedirectURISecurityError
	if errors.As(err, &secErr) {
		return secErr.Category
	}
	return ""
}

// recordRedirectURISecurityMetric records a redirect URI security rejection metric.
func (s *Server) recordRedirectURISecurityMetric(ctx context.Context, category, stage string) {
	s.Instrumentation.Metrics().RecordRedirectURISecurityRejected(ctx, category, stage)
}

// ValidateRedirectURIAtAuthorizationTime performs security validation on a redirect URI
// during the authorization request. This is a secondary validation point that provides
// defense against TOCTOU (Time-of-Check to Time-of-Use) attacks.
//
// This method is only called when Config.ValidateRedirectURIAtAuthorization=true.
//
// Security context:
// The primary validation happens at client registration (ValidateRedirectURIForRegistration).
// However, DNS rebinding attacks can bypass registration-time validation:
// 1. Attacker registers with hostname "evil.com" resolving to public IP 1.2.3.4
// 2. After registration, attacker changes DNS to resolve to internal IP 10.0.0.1
// 3. The authorization response redirects the browser, with the code, to the internal network
//
// By re-validating at authorization time, we catch DNS rebinding attacks.
// The trade-off is additional latency for DNS lookups during authorization.
//
// Note: This only applies security validation. The registered redirect_uri matching
// is still performed separately by validateRedirectURI().
func (s *Server) ValidateRedirectURIAtAuthorizationTime(ctx context.Context, redirectURI string) error {
	// Skip if authorization-time validation is disabled
	if !s.Config.ValidateRedirectURIAtAuthorization {
		return nil
	}

	// Reuse the same validation logic as registration
	// This ensures consistent security checks at both stages
	err := s.validateRedirectURIInternal(ctx, redirectURI)
	if err != nil {
		// Record security metric with authorization stage
		category := GetRedirectURIErrorCategory(err)
		if category != "" {
			s.recordRedirectURISecurityMetric(ctx, category, RedirectURIStageAuthorization)
		}
	}
	return err
}

// HighSecurityRedirectURIConfig returns a Config with strict redirect URI security settings.
// This is a convenience function for high-security deployments.
//
// Settings enabled:
// - ProductionMode=true: HTTPS required for non-loopback
// - AllowPrivateIPRedirectURIs=false: Refuse redirects to private addresses
// - AllowLinkLocalRedirectURIs=false: Refuse redirects to link-local addresses
// - DNSValidation=true: Resolve hostnames to check IPs
// - DNSValidationStrict=true: Fail-closed on DNS failures
// - ValidateRedirectURIAtAuthorization=true: Catch DNS rebinding
//
// Use this as a starting point and adjust for your environment:
//
//	config := server.HighSecurityRedirectURIConfig()
//	config.Issuer = "https://auth.example.com"
//	config.AllowPrivateIPRedirectURIs = true  // For internal deployments
func HighSecurityRedirectURIConfig() *Config {
	return &Config{
		ProductionMode:                     true,
		AllowPrivateIPRedirectURIs:         false,
		AllowLinkLocalRedirectURIs:         false,
		DNSValidation:                      true,
		DNSValidationStrict:                true,
		ValidateRedirectURIAtAuthorization: true,
	}
}
