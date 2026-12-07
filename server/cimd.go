// Package server provides OAuth 2.1 authorization server implementation with MCP support
package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/giantswarm/mcp-oauth/internal/egress"
	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/privateaddr"
	"github.com/giantswarm/mcp-oauth/internal/proxytunnel"
	"github.com/giantswarm/mcp-oauth/security"
)

// Constants for localhost detection in redirect URIs
const (
	localhostHostname     = "localhost"
	localhostIPv4Loopback = "127.0.0.1"
	localhostIPv6Loopback = "::1"
)

// isClientIDMetadataDocumentURL reports whether clientID satisfies the CIMD identifier restrictions.
// Per draft-ietf-oauth-client-id-metadata-document-00:
// - MUST be an HTTPS URL
// - MUST have a hostname
// - MUST contain a path without single-dot or double-dot segments
// - MUST NOT contain userinfo, query parameters, or fragments (security hardening)
func isClientIDMetadataDocumentURL(clientID string) bool {
	// Empty strings are not URLs
	if clientID == "" {
		return false
	}

	// Parse as URL
	u, err := url.Parse(clientID)
	if err != nil {
		return false
	}

	// MUST be HTTPS (security requirement)
	if u.Scheme != SchemeHTTPS {
		return false
	}

	// MUST have a hostname
	if u.Host == "" {
		return false
	}

	// SECURITY: Reject URLs with userinfo (credentials in URL)
	// Prevents: https://user:pass@example.com/
	if u.User != nil {
		return false
	}

	// SECURITY: Reject URLs with query parameters
	// Prevents injection attacks like: https://example.com?redirect=http://evil.com
	if u.RawQuery != "" {
		return false
	}

	// A literal '#' introduces a fragment even when its value is empty.
	if strings.Contains(clientID, "#") {
		return false
	}

	if u.Path == "" {
		return false
	}
	for segment := range strings.SplitSeq(u.Path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

// isPrivateIP reports whether ip is an address a metadata fetch must not
// reach: every address that is not globally reachable. An IPv4 address in
// IPv6 form is checked as IPv4. It is the guard of the outbound package.
func isPrivateIP(ip net.IP) bool {
	return egress.Restricted(ip)
}

// validateAndSanitizeMetadataURL performs SSRF protection checks and returns a sanitized URL
// Per draft-ietf-oauth-client-id-metadata-document-00 Section 6:
// "Authorization servers fetching metadata documents SHOULD consider
// Server-Side Request Forgery (SSRF) risks"
//
// allowPrivateIP lifts the private-IP check for every host, allowedPrivateHosts
// for the listed hostnames only; see Config.AllowPrivateIPClientMetadata and
// Config.AllowPrivateIPClientMetadataHosts.
func validateAndSanitizeMetadataURL(clientID string, allowPrivateIP bool, allowedPrivateHosts []string, checkListed listedHostCheck) (string, error) {
	u, err := url.Parse(clientID)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}

	// CRITICAL SECURITY: MUST be HTTPS only (no HTTP)
	if u.Scheme != SchemeHTTPS {
		return "", fmt.Errorf("client_id metadata URL must use HTTPS, got: %s", u.Scheme)
	}
	if !isClientIDMetadataDocumentURL(clientID) {
		return "", fmt.Errorf("client_id metadata URL must contain a path without dot segments and must not contain userinfo, a query, or a fragment")
	}

	// Extract hostname for IP validation
	hostname := u.Hostname()

	// Resolve hostname to IP addresses
	ips, err := net.LookupIP(hostname)
	if err != nil {
		return "", fmt.Errorf("failed to resolve hostname %s: %w", hostname, err)
	}

	// CRITICAL SECURITY: Block requests to private/internal IP ranges
	// This prevents SSRF attacks against internal services
	switch {
	case allowPrivateIP:
	case privateaddr.NewHostSet(allowedPrivateHosts).Contains(hostname):
		if err := checkListed(hostname, ips); err != nil {
			return "", fmt.Errorf("client_id metadata URL: %w (SSRF protection)", err)
		}
	default:
		for _, ip := range ips {
			if isPrivateIP(ip) {
				return "", fmt.Errorf("client_id metadata URL resolves to private/internal IP address: %s -> %s (SSRF protection)",
					hostname, ip.String())
			}
		}
	}

	// Reconstruct URL from validated components to break taint flow
	sanitized := &url.URL{
		Scheme:  u.Scheme,
		Host:    u.Host,
		Path:    u.Path,
		RawPath: u.RawPath,
	}
	return sanitized.String(), nil
}

// createSSRFProtectedTransport creates the guarded transport of the outbound
// package for metadata fetches. It dials only the addresses it validated, so a
// DNS answer that changes between validation and connection (DNS rebinding)
// cannot reach a private address.
//
// allowPrivateIP lifts the guard for every host, allowedPrivateHosts for the listed
// hostnames only. rootCAs, when non-nil, replaces the system pool for TLS verification.
// When proxyFor names a proxy for the host, the validated addresses are reached
// through a CONNECT tunnel to each IP, so the proxy never resolves the host again.
func createSSRFProtectedTransport(allowPrivateIP bool, allowedPrivateHosts []string, rootCAs *x509.CertPool, proxyFor proxytunnel.Selector, checkListed listedHostCheck) *egress.Transport {
	return egress.NewTransport(egress.Options{
		Policy: egress.Policy{
			AllowPrivateAddresses: allowPrivateIP,
			PrivateHosts:          allowedPrivateHosts,
			CheckListed:           checkListed,
			ProxyFor:              proxyFor,
		},
		RootCAs:     rootCAs,
		DialTimeout: 5 * time.Second,
	})
}

// listedHostCheck decides whether a listed host may be reached at the
// addresses it resolved to.
type listedHostCheck func(host string, ips []net.IP) error

// checkListedMetadataHost lets a listed metadata host reach RFC 1918,
// RFC 4193 and RFC 6598 addresses on top of the globally reachable ones isPrivateIP allows.
func checkListedMetadataHost(host string, ips []net.IP) error {
	return privateaddr.CheckListedHost(host, ips, isPrivateIP)
}

// fetchClientMetadata fetches and validates OAuth client metadata from an HTTPS URL
// Implements draft-ietf-oauth-client-id-metadata-document-00
//
// Returns the metadata and how long it may be cached (0: do not cache)
//
// Security considerations per Section 6:
//   - SSRF protection: blocks private/internal IP addresses at connection time (prevents DNS rebinding)
//     unless AllowPrivateIPClientMetadata or AllowPrivateIPClientMetadataHosts lifts it
//   - HTTPS only: rejects HTTP URLs
//   - Timeout protection: enforces reasonable timeout
//   - Size limit: prevents memory exhaustion and validates full document read
func (s *Server) fetchClientMetadata(ctx context.Context, clientID string) (*ClientMetadata, time.Duration, error) {
	fetchStart := time.Now()
	allowPrivateIP := s.Config.AllowPrivateIPClientMetadata

	if allowPrivateIP {
		s.Logger.Debug("CIMD fetch with private IP allowance enabled",
			paramClientID, clientID,
			"config", "AllowPrivateIPClientMetadata=true")
	}

	sanitizedURL, err := validateAndSanitizeMetadataURL(clientID, allowPrivateIP, s.Config.AllowPrivateIPClientMetadataHosts, checkListedMetadataHost)
	if err != nil {
		s.recordCIMDFetchMetric(ctx, "blocked", fetchStart)
		s.logMetadataFetchEvent(ctx, "client_metadata_fetch_blocked", clientID, map[string]any{
			logKeyReason: err.Error(),
			"ssrf":       "protected",
		})
		return nil, 0, fmt.Errorf("metadata URL validation failed: %w", err)
	}

	// Defense-in-depth: verify the sanitized URL is HTTPS before making the request.
	// This check is redundant with validateAndSanitizeMetadataURL but serves two purposes:
	//  1. Guards against regressions in the validation function
	//  2. Satisfies CodeQL's SSRF barrier guard analysis (CWE-918), which requires
	//     a url.Parse + scheme check in the same scope as the HTTP request
	if verifyURL, parseErr := url.Parse(sanitizedURL); parseErr != nil || verifyURL.Scheme != SchemeHTTPS {
		s.recordCIMDFetchMetric(ctx, "blocked", fetchStart)
		return nil, 0, fmt.Errorf("post-validation URL verification failed for %s", clientID)
	}

	timeout := s.calculateFetchTimeout(ctx)
	client := s.createMetadataHTTPClient(timeout)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sanitizedURL, nil)
	if err != nil {
		s.recordCIMDFetchMetric(ctx, logKeyError, fetchStart)
		return nil, 0, fmt.Errorf("failed to create metadata request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mcp-oauth")

	resp, err := client.Do(req)
	if err != nil {
		s.recordCIMDFetchMetric(ctx, logKeyError, fetchStart)
		return nil, 0, metadataFetchError(clientID, err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			s.Logger.Warn("Failed to close response body", logKeyError, closeErr)
		}
	}()

	metadata, cacheLifetime, err := s.processMetadataResponse(ctx, resp, clientID, fetchStart)
	if err != nil {
		return nil, 0, err
	}

	return metadata, cacheLifetime, nil
}

// processMetadataResponse validates, parses, and processes a CIMD HTTP response.
func (s *Server) processMetadataResponse(ctx context.Context, resp *http.Response, clientID string, fetchStart time.Time) (*ClientMetadata, time.Duration, error) {
	if resp.StatusCode != http.StatusOK {
		s.recordCIMDFetchMetric(ctx, logKeyError, fetchStart)
		return nil, 0, fmt.Errorf("metadata fetch returned HTTP %d: %s", resp.StatusCode, resp.Status)
	}

	if err := validateResponseContentType(resp); err != nil {
		s.recordCIMDFetchMetric(ctx, logKeyError, fetchStart)
		return nil, 0, err
	}

	const maxMetadataSize int64 = 1 * 1024 * 1024 // 1MB
	bodyBytes, err := readAndValidateResponseBody(resp, maxMetadataSize)
	if err != nil {
		s.recordCIMDFetchMetric(ctx, logKeyError, fetchStart)
		return nil, 0, err
	}

	var document struct {
		ClientMetadata
		ClientSecret          json.RawMessage `json:"client_secret"`
		ClientSecretExpiresAt json.RawMessage `json:"client_secret_expires_at"`
	}
	if err := json.Unmarshal(bodyBytes, &document); err != nil {
		s.recordCIMDFetchMetric(ctx, logKeyError, fetchStart)
		return nil, 0, fmt.Errorf("failed to parse metadata JSON: %w", err)
	}
	if len(document.ClientSecret) > 0 || len(document.ClientSecretExpiresAt) > 0 {
		s.recordCIMDFetchMetric(ctx, logKeyError, fetchStart)
		return nil, 0, fmt.Errorf("client metadata must not contain client_secret or client_secret_expires_at")
	}
	metadata := &document.ClientMetadata

	if err := s.validateFetchedClientMetadata(ctx, metadata, clientID); err != nil {
		s.recordCIMDFetchMetric(ctx, logKeyError, fetchStart)
		return nil, 0, err
	}

	setClientMetadataDefaults(metadata)

	cacheLifetime := metadataCacheLifetime(resp.Header, time.Now(), s.defaultClientMetadataCacheLifetime())

	s.logMetadataFetchEvent(ctx, "client_metadata_fetched", clientID, map[string]any{
		"client_name":    metadata.ClientName,
		"redirect_count": len(metadata.RedirectURIs),
		"document_size":  len(bodyBytes),
		"cache_lifetime": cacheLifetime.String(),
	})
	s.recordCIMDFetchMetric(ctx, "success", fetchStart)

	s.Logger.Debug("Fetched client metadata from URL",
		paramClientID, clientID,
		"client_name", metadata.ClientName,
		"redirect_uris", len(metadata.RedirectURIs),
		"size_bytes", len(bodyBytes),
		"cache_lifetime", cacheLifetime)

	return metadata, cacheLifetime, nil
}

// defaultClientMetadataCacheLifetime is the cache lifetime of a metadata
// response that states no freshness lifetime.
func (s *Server) defaultClientMetadataCacheLifetime() time.Duration {
	if s.Config.ClientMetadataCacheTTL > 0 {
		return s.Config.ClientMetadataCacheTTL
	}
	return defaultClientMetadataCacheLifetime
}

// validateResponseContentType validates the Content-Type header for JSON responses
// Returns an error if the content type is not application/json with valid charset
func validateResponseContentType(resp *http.Response) error {
	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		return fmt.Errorf("metadata response missing Content-Type header")
	}

	// Parse media type and parameters
	parts := strings.Split(contentType, ";")
	mediaType := strings.ToLower(strings.TrimSpace(parts[0]))
	if mediaType != "application/json" {
		return fmt.Errorf("metadata must be application/json, got: %s", contentType)
	}

	// Validate charset parameter if present (must be UTF-8)
	for i := 1; i < len(parts); i++ {
		param := strings.TrimSpace(parts[i])
		if kv := strings.SplitN(param, "=", 2); len(kv) == 2 {
			key := strings.ToLower(strings.TrimSpace(kv[0]))
			value := strings.Trim(strings.ToLower(strings.TrimSpace(kv[1])), "\" ")

			if key == "charset" && value != "utf-8" && value != "utf8" {
				return fmt.Errorf("unsupported charset: %s (only UTF-8 is supported for JSON)", value)
			}
		}
	}

	return nil
}

// readAndValidateResponseBody reads the response body with size validation
// Returns the body bytes or an error if the body exceeds the size limit
func readAndValidateResponseBody(resp *http.Response, maxSize int64) ([]byte, error) {
	// Check declared size before reading body
	if contentLength := resp.Header.Get("Content-Length"); contentLength != "" {
		size, parseErr := strconv.ParseInt(contentLength, 10, 64)
		if parseErr == nil && size > maxSize {
			return nil, fmt.Errorf("metadata Content-Length (%d bytes) exceeds maximum size of %d bytes", size, maxSize)
		}
	}

	// Read entire response body with size limit
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	// Check if response was truncated
	if int64(len(bodyBytes)) > maxSize {
		return nil, fmt.Errorf("metadata document exceeds maximum size of %d bytes", maxSize)
	}

	return bodyBytes, nil
}

// validateFetchedClientMetadata performs security validation on fetched client metadata.
// This includes client_id matching, redirect URI validation, and client_name sanitization.
func (s *Server) validateFetchedClientMetadata(ctx context.Context, metadata *ClientMetadata, expectedClientID string) error {
	// CRITICAL SECURITY: Validate that client_id in document matches the URL
	if metadata.ClientID != expectedClientID {
		s.logMetadataFetchEvent(ctx, "client_metadata_id_mismatch", expectedClientID, map[string]any{
			"document_client_id": metadata.ClientID,
			"url_client_id":      expectedClientID,
			logKeySeverity:       severityHigh,
		})
		return fmt.Errorf("client_id mismatch: document contains %q but was fetched from %q (security violation)",
			metadata.ClientID, expectedClientID)
	}

	return validateClientMetadata(metadata)
}

// validateClientMetadata checks both fetched and operator-pinned documents.
//
// CIMD draft 03 section 5 defines client authentication method selection.
// This server supports public clients and private_key_jwt clients using
// the JWT bearer grant with inline public keys.
func validateClientMetadata(metadata *ClientMetadata) error {
	authenticationMethod, err := selectClientMetadataAuthMethod(metadata)
	if err != nil {
		return err
	}
	metadata.TokenEndpointAuthMethod = authenticationMethod
	switch authenticationMethod {
	case TokenEndpointAuthMethodNone:
		if err := validateClientMetadataRedirectURIs(metadata.RedirectURIs); err != nil {
			return err
		}
	case TokenEndpointAuthMethodPrivateKeyJWT:
		if err := validatePrivateKeyJWTClientMetadata(metadata); err != nil {
			return err
		}
	}
	if strings.TrimSpace(metadata.ClientName) == "" {
		return fmt.Errorf("client_name is required in client metadata")
	}
	if err := helpers.ValidateClientName(metadata.ClientName); err != nil {
		return fmt.Errorf("invalid client metadata: %w", err)
	}
	return nil
}

func selectClientMetadataAuthMethod(metadata *ClientMetadata) (string, error) {
	methods := metadata.TokenEndpointAuthMethodsSupported
	if methods == nil {
		if metadata.TokenEndpointAuthMethod == "" {
			return TokenEndpointAuthMethodNone, nil
		}
		methods = []string{metadata.TokenEndpointAuthMethod}
	} else if metadata.TokenEndpointAuthMethod != "" && !slices.Contains(methods, metadata.TokenEndpointAuthMethod) {
		return "", fmt.Errorf("token_endpoint_auth_method must be included in token_endpoint_auth_methods_supported")
	}
	for _, method := range methods {
		if method == TokenEndpointAuthMethodBasic || method == TokenEndpointAuthMethodPost || method == "client_secret_jwt" {
			return "", fmt.Errorf("client metadata token_endpoint_auth_methods_supported must not include shared-secret methods")
		}
	}
	for _, method := range []string{TokenEndpointAuthMethodPrivateKeyJWT, TokenEndpointAuthMethodNone} {
		if slices.Contains(methods, method) {
			return method, nil
		}
	}
	return "", fmt.Errorf("client metadata token_endpoint_auth_method must be none or %s; no supported authentication method", TokenEndpointAuthMethodPrivateKeyJWT)
}

// validatePrivateKeyJWTClientMetadata limits discovered confidential clients to
// ID-JAG redemption: the trusted IdP authorizes the client independently of its
// self-published metadata (MCP Enterprise-Managed Authorization section 5).
func validatePrivateKeyJWTClientMetadata(metadata *ClientMetadata) error {
	if !slices.Contains(metadata.GrantTypes, GrantTypeJWTBearer) {
		return fmt.Errorf("%s client metadata must support the %s grant", TokenEndpointAuthMethodPrivateKeyJWT, GrantTypeJWTBearer)
	}
	// Retain only the supported grant; a non-redirect grant has no response types
	// (CIMD draft 03 sections 4.2 and 6).
	metadata.GrantTypes = []string{GrantTypeJWTBearer}
	metadata.ResponseTypes = nil
	if len(metadata.RedirectURIs) > 0 {
		if err := validateClientMetadataRedirectURIs(metadata.RedirectURIs); err != nil {
			return err
		}
	}
	if err := ValidateClientKeyMetadata(metadata.TokenEndpointAuthMethod, metadata.JWKS, metadata.TokenEndpointAuthSigningAlg, metadata.JWKSURI); err != nil {
		return fmt.Errorf("invalid client metadata keys: %w", err)
	}
	return nil
}

// setClientMetadataDefaults sets default values for optional metadata fields
func setClientMetadataDefaults(metadata *ClientMetadata) {
	if len(metadata.GrantTypes) == 0 {
		metadata.GrantTypes = []string{grantTypeAuthorizationCode}
	}
	if len(metadata.ResponseTypes) == 0 && slices.Contains(metadata.GrantTypes, grantTypeAuthorizationCode) {
		metadata.ResponseTypes = []string{responseTypeCode}
	}
	if metadata.TokenEndpointAuthMethod == "" {
		metadata.TokenEndpointAuthMethod = "none" // Default for public clients
	}
}

// calculateFetchTimeout determines the timeout to use for metadata fetch
// Returns the configured timeout or a shorter one if context deadline is sooner
func (s *Server) calculateFetchTimeout(ctx context.Context) time.Duration {
	timeout := 10 * time.Second
	if s.Config.ClientMetadataFetchTimeout > 0 {
		timeout = s.Config.ClientMetadataFetchTimeout
	}

	if deadline, ok := ctx.Deadline(); ok {
		timeUntilDeadline := time.Until(deadline)
		if timeUntilDeadline > 0 && timeUntilDeadline < timeout {
			s.Logger.Debug("Using context deadline for metadata fetch",
				"original_timeout", s.Config.ClientMetadataFetchTimeout,
				"adjusted_timeout", timeUntilDeadline,
				logKeyReason, "context deadline")
			return timeUntilDeadline
		}
	}

	return timeout
}

// logMetadataFetchEvent logs an audit event for metadata fetch operations
func (s *Server) logMetadataFetchEvent(ctx context.Context, eventType, clientID string, details map[string]any) {
	s.Auditor.LogEvent(ctx, security.Event{
		Type:     eventType,
		ClientID: clientID,
		Details:  details,
	})
}

// createMetadataHTTPClient creates an HTTP client configured for metadata fetching,
// with the private-IP allowance and CA pool of the server's Config.
func (s *Server) createMetadataHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: createSSRFProtectedTransport(
			s.Config.AllowPrivateIPClientMetadata,
			s.Config.AllowPrivateIPClientMetadataHosts,
			s.Config.ClientMetadataRootCAs,
			proxytunnel.FromEnvironment(),
			checkListedMetadataHost,
		),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// metadataFetchError wraps a failed metadata request. A proxy that allows
// destinations by domain cannot match the CONNECT to the checked IP that the
// SSRF guard sends and answers 403, so that refusal names pre-registration as
// the fix.
func metadataFetchError(clientID string, err error) error {
	var refused *proxytunnel.ConnectRefusedError
	if errors.As(err, &refused) && refused.StatusCode == http.StatusForbidden {
		return fmt.Errorf("failed to fetch metadata from %s: %w (a proxy that allows by domain refuses a CONNECT to an IP address: pre-register this client in PreRegisteredClientIDMetadataDocuments)", clientID, err)
	}
	return fmt.Errorf("failed to fetch metadata from %s: %w", clientID, err)
}

// recordCIMDFetchMetric records CIMD fetch metrics.
func (s *Server) recordCIMDFetchMetric(ctx context.Context, result string, fetchStart time.Time) {
	durationMs := time.Since(fetchStart).Seconds() * 1000
	s.Instrumentation.Metrics().RecordCIMDFetch(ctx, result, durationMs)
}

// hasLocalhostRedirectURIsOnly checks if all redirect URIs point to localhost
// Used to display security warnings per draft-ietf-oauth-client-id-metadata-document-00 Section 6
func hasLocalhostRedirectURIsOnly(redirectURIs []string) bool {
	if len(redirectURIs) == 0 {
		return false
	}

	for _, uri := range redirectURIs {
		u, err := url.Parse(uri)
		if err != nil || !isLoopbackAddress(u.Hostname()) {
			return false
		}
	}

	return true
}

const (
	// defaultClientMetadataCacheLifetime applies when neither
	// ClientMetadataCacheTTL nor the response states a lifetime.
	defaultClientMetadataCacheLifetime = 5 * time.Minute

	// maxClientMetadataCacheLifetime bounds the lifetime a metadata response
	// can claim for itself.
	maxClientMetadataCacheLifetime = time.Hour

	// maxDeltaSeconds is the value a delta-seconds too large to represent
	// stands for (RFC 9111 section 1.2.2).
	maxDeltaSeconds = 1 << 31
)

// metadataCacheLifetime returns how long a client metadata response received
// at receivedAt may be reused, following RFC 9111 as
// draft-ietf-oauth-client-id-metadata-document-00 section 4.4 recommends: its
// freshness lifetime minus its initial age, capped at
// maxClientMetadataCacheLifetime, or defaultLifetime when it states none. Zero
// means it must not be stored. The cache belongs to this server alone, so
// s-maxage and private do not apply.
func metadataCacheLifetime(header http.Header, receivedAt time.Time, defaultLifetime time.Duration) time.Duration {
	lifetime, stated, storable := statedFreshnessLifetime(header, receivedAt)
	switch {
	case !storable:
		return 0
	case !stated:
		return defaultLifetime
	}
	lifetime -= initialAge(header, receivedAt)
	if lifetime <= 0 {
		return 0
	}
	return min(lifetime, maxClientMetadataCacheLifetime)
}

// statedFreshnessLifetime reads the freshness lifetime a response states
// (RFC 9111 section 4.2.1). storable is false when the response forbids
// storing it or reusing it without revalidation, or states its lifetime
// invalidly; stated is false when it states none.
func statedFreshnessLifetime(header http.Header, receivedAt time.Time) (lifetime time.Duration, stated, storable bool) {
	lifetime, stated, storable = cacheControlFreshnessLifetime(header)
	if stated || !storable {
		return lifetime, stated, storable
	}
	return expiresFreshnessLifetime(header, receivedAt)
}

// cacheControlFreshnessLifetime applies no-store, no-cache and max-age of the
// Cache-Control header. A repeated max-age makes the response stale, as RFC
// 9111 section 4.2.1 allows.
func cacheControlFreshnessLifetime(header http.Header) (lifetime time.Duration, stated, storable bool) {
	for _, line := range header.Values("Cache-Control") {
		for _, directive := range strings.Split(line, ",") {
			name, value, _ := strings.Cut(directive, "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache":
				return 0, true, false
			case "max-age":
				maxAge, valid := parseDeltaSeconds(value)
				if !valid || stated {
					return 0, true, false
				}
				lifetime, stated = maxAge, true
			}
		}
	}
	return lifetime, stated, true
}

// expiresFreshnessLifetime measures Expires from the response date. An invalid
// Expires means already expired (RFC 9111 section 5.3).
func expiresFreshnessLifetime(header http.Header, receivedAt time.Time) (lifetime time.Duration, stated, storable bool) {
	expires := header.Values("Expires")
	if len(expires) == 0 {
		return 0, false, true
	}
	expiresAt, err := http.ParseTime(expires[0])
	if err != nil {
		return 0, true, false
	}
	return expiresAt.Sub(responseDate(header, receivedAt)), true, true
}

// initialAge is the age of a response when it was received: the larger of its
// Age and the time since its Date (corrected_initial_age, RFC 9111 section
// 4.2.3, with request and response time taken as equal).
func initialAge(header http.Header, receivedAt time.Time) time.Duration {
	age := max(receivedAt.Sub(responseDate(header, receivedAt)), 0)
	if stated, valid := parseDeltaSeconds(header.Get("Age")); valid {
		age = max(age, stated)
	}
	return age
}

// responseDate is the Date of a response, or receivedAt when Date is absent
// or invalid.
func responseDate(header http.Header, receivedAt time.Time) time.Time {
	if date, err := http.ParseTime(header.Get("Date")); err == nil {
		return date
	}
	return receivedAt
}

// parseDeltaSeconds parses an RFC 9111 delta-seconds value, accepting the
// quoted form.
func parseDeltaSeconds(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if unquoted, ok := strings.CutPrefix(value, `"`); ok {
		value, ok = strings.CutSuffix(unquoted, `"`)
		if !ok {
			return 0, false
		}
	}
	if value == "" || strings.Trim(value, "0123456789") != "" {
		return 0, false
	}
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil || seconds > maxDeltaSeconds {
		seconds = maxDeltaSeconds
	}
	return time.Duration(seconds) * time.Second, true
}
