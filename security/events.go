package security

// Event type constants for security audit logging.
// These constants ensure consistency across the codebase and prevent typos
// when logging security-relevant events.
const (
	// Token lifecycle events

	// EventTokenIssued is logged when a new access token is issued to a client
	EventTokenIssued = "token_issued"

	// EventTokenRefreshed is logged when an access token is refreshed using a refresh token
	EventTokenRefreshed = "token_refreshed"

	// EventTokenProactivelyRefreshed is logged when a token is proactively refreshed before expiry
	EventTokenProactivelyRefreshed = "token_proactively_refreshed"

	// EventTokenRevoked is logged when a token is revoked by the user or client
	EventTokenRevoked = "token_revoked"

	// EventAllTokensRevoked is logged when all tokens for a user are revoked
	EventAllTokensRevoked = "all_tokens_revoked" //nolint:gosec // G101: False positive - this is an event type name, not a credential

	// Authorization flow events

	// EventAuthorizationFlowStarted is logged when an authorization flow is initiated
	EventAuthorizationFlowStarted = "authorization_flow_started"

	// EventClientConsentShown is logged when the consent page is shown for a client
	EventClientConsentShown = "client_consent_shown"

	// EventClientConsentApproved is logged when the person approves a client on the consent page
	EventClientConsentApproved = "client_consent_approved"

	// EventClientConsentDenied is logged when the person denies a client on the consent page
	EventClientConsentDenied = "client_consent_denied"

	// EventAuthorizationCodeIssued is logged when an authorization code is issued
	EventAuthorizationCodeIssued = "authorization_code_issued"

	// EventAuthorizationCodeReuseDetected is logged when an authorization code is reused (attack)
	EventAuthorizationCodeReuseDetected = "authorization_code_reuse_detected"

	// EventIdentityCodeIssued is logged when the provider callback of an
	// identity flow issues an identity code
	EventIdentityCodeIssued = "identity_code_issued"

	// EventIdentityCodeExchanged is logged when Server.ExchangeIdentityCode
	// accepts an identity code and returns its subject
	EventIdentityCodeExchanged = "identity_code_exchanged"

	// EventIdentityCodeRedeemed is the former name of
	// EventIdentityCodeExchanged. Nothing logs it any more.
	//
	// Deprecated: Use EventIdentityCodeExchanged. This constant will be removed
	// in a future major version.
	EventIdentityCodeRedeemed = "identity_code_redeemed"

	// Client registration events

	// EventClientRegistered is logged when a new OAuth client is registered
	EventClientRegistered = "client_registered"

	// EventClientDeleted is logged after a client ID is permanently retired.
	EventClientDeleted = "client_deleted"

	// EventClientUpdated is logged after an RFC 7592 update replaces a client's
	// registration. Its details name the changed fields, never their values.
	EventClientUpdated = "client_updated"

	// EventClientRegisteredViaTrustedScheme is logged when a client is registered without a token
	// because it uses only trusted custom URI schemes (e.g., cursor://, vscode://).
	// This enables compatibility with MCP clients that don't support initial access tokens.
	EventClientRegisteredViaTrustedScheme = "client_registered_via_trusted_scheme"

	// EventClientRegisteredViaTrustedRedirectURI is logged when a client is registered without a token
	// because every redirect_uri matches the TrustedPublicRegistrationRedirectURIs allowlist.
	EventClientRegisteredViaTrustedRedirectURI = "client_registered_via_trusted_redirect_uri"

	// EventClientRegistrationRejected is logged when client registration is rejected for security reasons
	EventClientRegistrationRejected = "client_registration_rejected"

	// EventClientRegistrationRateLimitExceeded is logged when client registration rate limit is exceeded
	EventClientRegistrationRateLimitExceeded = "client_registration_rate_limit_exceeded"

	// Security violation events

	// EventAuthFailure is logged when authentication fails (wrong credentials, etc.)
	EventAuthFailure = "auth_failure"

	// EventRateLimitExceeded is logged when a rate limit is exceeded
	EventRateLimitExceeded = "rate_limit_exceeded"

	// EventInvalidPKCE is logged when PKCE validation fails
	EventInvalidPKCE = "invalid_pkce"

	// EventPKCEValidationFailed is logged when PKCE code_verifier validation fails
	EventPKCEValidationFailed = "pkce_validation_failed"

	// EventPKCERequiredForPublicClient is logged when a public client attempts flow without PKCE
	EventPKCERequiredForPublicClient = "pkce_required_for_public_client"

	// EventInsecurePublicClientWithoutPKCE is logged when insecure flow is attempted
	EventInsecurePublicClientWithoutPKCE = "insecure_public_client_without_pkce"

	// EventTokenReuseDetected is logged when refresh token reuse is detected (theft)
	EventTokenReuseDetected = "token_reuse_detected" //nolint:gosec // G101: False positive - this is an event type name, not a credential

	// EventRefreshTokenReuseDetected is logged when a refresh token is reused in the same family
	EventRefreshTokenReuseDetected = "refresh_token_reuse_detected"

	// EventRefreshTokenMissingClientBinding is logged when a refresh token lacks client binding
	// This may occur for legacy tokens issued before OAuth 2.1 client binding was implemented
	EventRefreshTokenMissingClientBinding = "refresh_token_missing_client_binding"

	// EventRefreshTokenClientBindingMismatch is logged when the requesting client doesn't match
	// the client that was originally issued the refresh token (OAuth 2.1 Section 6 violation)
	// This is a critical security event indicating possible cross-client token theft
	EventRefreshTokenClientBindingMismatch = "refresh_token_client_binding_mismatch"

	// EventRefreshTokenFamilyRevoked is logged when an entire refresh token family is revoked
	// during explicit token revocation (all tokens sharing the same family ID become invalid)
	EventRefreshTokenFamilyRevoked = "refresh_token_family_revoked"

	// EventRevokedTokenFamilyReuseAttempt is logged when a revoked token family is accessed
	EventRevokedTokenFamilyReuseAttempt = "revoked_token_family_reuse_attempt"

	// EventSuspiciousActivity is logged for general suspicious behavior
	EventSuspiciousActivity = "suspicious_activity"

	// EventInvalidRedirect is logged when an invalid redirect URI is used
	EventInvalidRedirect = "invalid_redirect"

	// EventScopeEscalationAttempt is logged when a client tries to escalate scopes
	EventScopeEscalationAttempt = "scope_escalation_attempt"

	// EventScopeDefaultsApplied is logged when provider default scopes are used (forensics/compliance)
	EventScopeDefaultsApplied = "scope_defaults_applied"

	// EventResourceMismatch is logged when resource parameter doesn't match (RFC 8707)
	EventResourceMismatch = "resource_mismatch"

	// EventCrossClientTokenAccepted is logged when a token is accepted via TrustedAudiences.
	// This occurs in SSO scenarios where tokens issued to a trusted upstream (e.g., muster)
	// are accepted by a downstream MCP server. This event is logged for security monitoring
	// and forensics to track cross-client token usage patterns.
	EventCrossClientTokenAccepted = "cross_client_token_accepted"

	// EventForwardedIDTokenAccepted is logged when a forwarded ID token (JWT) is validated
	// and accepted via JWKS signature verification. This is part of SSO token forwarding
	// where an upstream MCP server's ID token is passed as a Bearer token to downstream services.
	EventForwardedIDTokenAccepted = "forwarded_id_token_accepted"

	// EventSelfIssuedJWTAccepted is logged when a self-issued JWT access token
	// (server.AccessTokenFormatJWT mode, RFC 9068) is validated locally via
	// signature verification against the configured public key. Useful for
	// audit trails and for distinguishing local-validation hot-path bearers
	// from opaque-storage bearers in dashboards.
	EventSelfIssuedJWTAccepted = "self_issued_jwt_accepted"

	// EventSelfIssuedJWTRevoked is logged when /oauth/revoke records a
	// self-issued JWT access token's jti in the RevokedTokenStore denylist.
	EventSelfIssuedJWTRevoked = "self_issued_jwt_revoked"

	// EventIntrospectionRequesterDenied is logged when /oauth/introspect is
	// called by a client that is neither the token's client_id nor on the
	// IntrospectionResourceServers allowlist. The endpoint returns
	// {"active": false} per RFC 7662 §2.2 so the denial is invisible to the
	// caller, but the audit record preserves the cross-client probe attempt.
	EventIntrospectionRequesterDenied = "introspection_requester_denied"

	// EventUserInfoServed is logged when /oauth/userinfo (OIDC Core 1.0 §5.3)
	// returns claims to an authenticated caller. The audit record carries the
	// subject and the scope-derived claim groups that were emitted so
	// operators can audit personal-data egress.
	EventUserInfoServed = "userinfo_served"

	// Provider-related events

	// EventInvalidProviderCallback is logged when provider callback validation fails
	EventInvalidProviderCallback = "invalid_provider_callback"

	// EventProviderStateMismatch is logged when provider state parameter doesn't match
	EventProviderStateMismatch = "provider_state_mismatch"

	// EventProviderNonceMismatch is logged when an upstream id_token's `nonce`
	// claim does not echo the value bound at /authorize.
	EventProviderNonceMismatch = "provider_nonce_mismatch"

	// EventProviderCodeExchangeFailed is logged when code exchange with provider fails (PKCE, etc.)
	EventProviderCodeExchangeFailed = "provider_code_exchange_failed"

	// EventProviderRevocationThresholdExceeded is logged when provider revocation partial failure occurs
	EventProviderRevocationThresholdExceeded = "provider_revocation_threshold_exceeded"

	// EventProviderRevocationCompleteFailure is logged when all provider revocation attempts fail
	EventProviderRevocationCompleteFailure = "provider_revocation_complete_failure"

	// EventTokenRevocationNotSupported is logged when provider doesn't support token revocation
	EventTokenRevocationNotSupported = "token_revocation_not_supported"

	// Operational events

	// EventProactiveRefreshFailed is logged when proactive token refresh fails
	EventProactiveRefreshFailed = "proactive_refresh_failed"

	// EventTokenRefreshHandlerSkipped is logged when a provider token was
	// refreshed but the TokenRefreshHandler was not called, because the token
	// metadata yielded no user ID or no family ID. The refresh itself
	// succeeded, so no other event marks the consumer's missing notification.
	EventTokenRefreshHandlerSkipped = "token_refresh_handler_skipped"

	// EventProviderTokenStorageFailed is logged when persisting the upstream
	// provider token (or its associated UserInfo) to the token store fails.
	// Dashboards key off this event to surface SSO-token-forwarding outages
	// that previously manifested only as silent post-auth breakage.
	EventProviderTokenStorageFailed = "provider_token_storage_failed"
)
