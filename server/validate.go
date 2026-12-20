package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

// checkTypeHeader verifies the JWT typ header against an accepted set. An
// empty string in accepted matches a token with no typ header (Kubernetes
// ServiceAccount tokens omit it). The check runs on the verified token;
// reading the header from a re-parse is safe because the JWS signature
// covers the header bytes.
func checkTypeHeader(tokenString string, accepted []string) error {
	parsed, err := josejwt.ParseSigned(tokenString, supportedAccessTokenAlgs)
	if err != nil {
		return fmt.Errorf("parse JWT header: %w", err)
	}
	if len(parsed.Headers) == 0 {
		return errors.New("JWT has no header")
	}
	typ, _ := parsed.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	if slices.Contains(accepted, typ) {
		return nil
	}
	return fmt.Errorf("typ header is %q, accepted %q (RFC 9068 §4 unless overridden per issuer)", typ, accepted)
}

// DefaultTokenValidationTimeout is the Config.TokenValidationTimeout default:
// well inside common client request timeouts, so a provider outage reaches the
// client as 503 with Retry-After instead of a client-side timeout, and far
// above a healthy identity provider's userinfo or JWKS latency.
const DefaultTokenValidationTimeout = 5 * time.Second

// ErrUnknownJWTBearer is returned by [Server.ValidateToken] for a compact JWT
// bearer that no configured validation path accepts. Callers respond with 401.
var ErrUnknownJWTBearer = errors.New("JWT bearer is not accepted by any validation path")

var errInvalidAccessToken = errors.New("bearer is not an issued access token")

const (
	auditReasonUnknownJWTBearer = "unknown_jwt_bearer" // #nosec G101 -- audit reason, not a credential
)

// supportedAccessTokenAlgs lists the asymmetric signing algorithms accepted
// for JWT access tokens. HMAC and "none" are absent by design (RFC 9068 §4
// alg confusion mitigations).
var supportedAccessTokenAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.PS256, jose.PS384, jose.PS512,
}

// isTokenExpiredLocally checks if a token is expired considering clock skew grace period.
// Returns true if the token is expired beyond the grace period.
func (s *Server) isTokenExpiredLocally(token *oauth2.Token) bool {
	return security.IsTokenExpiredWithGracePeriod(token.Expiry, time.Duration(s.Config.ClockSkewGracePeriod)*time.Second)
}

// preserveRefreshToken returns a copy of newToken with the old refresh token
// carried forward when the provider omitted it in the refresh response.
// OAuth 2.0 RFC 6749 Section 5.1 allows providers to omit refresh_token,
// in which case the client should keep using the previous one.
func preserveRefreshToken(newToken *oauth2.Token, oldRefreshToken string) *oauth2.Token {
	if newToken == nil || newToken.RefreshToken != "" || oldRefreshToken == "" {
		return newToken
	}
	clonedToken := *newToken
	clonedToken.RefreshToken = oldRefreshToken
	return &clonedToken
}

// updateLegacyProviderTokenMappings keeps the access-token and refresh-token
// copies in sync when the provider rotates the refresh token.
func (s *Server) updateLegacyProviderTokenMappings(ctx context.Context, accessToken string, newProviderToken *oauth2.Token) {
	if saveErr := s.tokenStore.SaveToken(ctx, accessToken, newProviderToken); saveErr != nil {
		s.Logger.Warn("Failed to save refreshed provider token for access key", logKeyError, saveErr)
	}
	if pairedRT, ok := s.tokenPairs.Load(accessToken); ok {
		if saveErr := s.tokenStore.SaveToken(ctx, pairedRT.(string), newProviderToken); saveErr != nil {
			s.Logger.Warn("Failed to save refreshed provider token for refresh key", logKeyError, saveErr)
		}
	}
}

// refreshProviderDuringValidation refreshes the provider token backing an
// issued access token during validation (both the proactive near-expiry path
// and the reactive expired-token path).
//
// Unified layout: route through the per-user single-flight coordinator, which
// deduplicates concurrent refreshes across the user's sessions (same-pod via
// singleflight, cross-pod via the per-user lock) and persists the rotated
// token to the shared entry under the lock — so this MUST NOT write it back.
// The coordinator waits under the CALLER's ctx: a cancelled request stops
// waiting promptly instead of polling out the refresh window, while the
// winner's provider round-trip and write-back are detached inside the
// coordinator, so one cancelled request
// can neither abort nor poison the refresh the user's other sessions adopt.
//
// Legacy layout: a direct provider refresh, coalesced per access token so
// concurrent validations of the same token hit the provider once, followed by
// a write-back to the token copies. The refresh and its write-back are
// detached from the caller and bounded by providerRefreshWaitTimeout: a
// provider that rotates refresh tokens must never have its rotation dropped
// because the caller stopped waiting. The caller waits under its own ctx.
func (s *Server) refreshProviderDuringValidation(ctx context.Context, accessToken string, storedToken *oauth2.Token) (*oauth2.Token, error) {
	if upts, unified := s.userProviderTokenStore(); unified {
		return s.coordinatedRefreshByIssuedToken(ctx, upts, accessToken, storedToken)
	}

	ch := s.refreshGroup.DoChan(accessToken, func() (any, error) {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), providerRefreshWaitTimeout)
		defer cancel()
		newProviderToken, err := s.provider.RefreshToken(refreshCtx, storedToken.RefreshToken)
		if err != nil {
			s.storeLegacyRejection(refreshCtx, accessToken, storedToken, err)
			return nil, err
		}
		newProviderToken = preserveRefreshToken(newProviderToken, storedToken.RefreshToken)
		s.updateLegacyProviderTokenMappings(refreshCtx, accessToken, newProviderToken)
		return newProviderToken, nil
	})

	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*oauth2.Token), nil
	case <-ctx.Done():
		return nil, fmt.Errorf("gave up waiting for in-flight provider refresh: %w", ctx.Err())
	}
}

// storeLegacyRejection replaces the provider token copy accessToken holds
// (legacy layout) when the provider rejected its refresh token for good, the
// way rejectedProviderToken replaces the shared entry: so the next validation
// of accessToken does not send the rejected refresh token again. The copy is
// replaced only while it still holds stored, so a token another replica
// rotated in since then is kept.
func (s *Server) storeLegacyRejection(ctx context.Context, accessToken string, stored *oauth2.Token, refreshErr error) {
	rejection := rejectedProviderToken(stored, refreshErr)
	if rejection == nil {
		return
	}
	version, err := providerTokenVersion(stored)
	if err == nil {
		store := providerTokenStore{server: s}
		key := providerTokenKey{legacyTokenID: accessToken}
		if rejection.Remove {
			_, err = store.CompareAndDelete(ctx, key, version)
		} else {
			_, _, _, err = store.CompareAndSwap(ctx, key, version, rejection.Replacement)
		}
	}
	// Neither the error nor the key is logged: a store error can name its key,
	// here the access token. The storage span records the error.
	if err != nil && !storage.IsNotFoundError(err) {
		s.Logger.Warn("Failed to drop a rejected provider refresh token from an access token's provider token copy")
	}
}

// fireTokenRefreshHandler invokes the registered TokenRefreshHandler (if any)
// after a provider token has been refreshed. It retrieves the userID and familyID
// from stored token metadata so callers don't need to plumb them through.
//
// The handler fires only with both IDs resolved. Consumers key per-session state
// on them, so an event they cannot attribute is worse than no event: a metadata
// miss drops it.
func (s *Server) fireTokenRefreshHandler(ctx context.Context, accessToken string, newProviderToken *oauth2.Token) {
	if s.tokenRefreshHandler == nil {
		return
	}

	var (
		userID, familyID, clientID string
		metadataReadFailed         bool
	)
	if metaGetter, ok := s.tokenStore.(storage.TokenMetadataGetter); ok {
		meta, err := metaGetter.GetTokenMetadata(accessToken)
		switch {
		case err == nil && meta != nil:
			userID = meta.UserID
			familyID = meta.FamilyID
			clientID = meta.ClientID
		case err != nil && !storage.IsNotFoundError(err):
			// Warn, not Debug: the refresh itself succeeded and pushed the
			// expiry out, so the consumer loses this event and gets no
			// replacement for the rest of the token lifetime. Absence
			// (storage.ErrTokenNotFound, which every in-tree store returns on a
			// miss) is not a failure: it falls through to the drop below.
			metadataReadFailed = true
			s.Logger.Warn("Dropping token refresh handler event: token metadata read failed",
				logKeyError, err,
				"token_hash", helpers.HashForLogging(accessToken))
		}
	}

	if userID == "" || familyID == "" {
		// Debug: an absent metadata record is an expected shape. The read-error
		// case already logged at Warn above, with the token hash.
		s.Logger.Debug("Skipping token refresh handler: unattributable refresh event",
			"has_user_id", userID != "",
			"has_family_id", familyID != "",
			"metadata_read_failed", metadataReadFailed)

		// Whatever the metadata did yield is the only handle on the dropped
		// event: no other record ties it to a session.
		s.Auditor.LogEvent(ctx, security.Event{
			Type:     security.EventTokenRefreshHandlerSkipped,
			UserID:   userID,
			ClientID: clientID,
			Details: map[string]any{
				"has_user_id":          userID != "",
				"has_family_id":        familyID != "",
				"metadata_read_failed": metadataReadFailed,
			},
		})
		return
	}

	s.tokenRefreshHandler(context.WithoutCancel(ctx), userID, familyID, newProviderToken)
}

// resolveProviderToken returns the provider token backing the given issued
// token. Unified layout: the token key is a reference — resolve token → user →
// shared provider entry. Legacy layout: the token key holds its own copy.
func (s *Server) resolveProviderToken(ctx context.Context, token string) (*oauth2.Token, error) {
	if upts, unified := s.userProviderTokenStore(); unified {
		userID, err := upts.GetProviderTokenRef(ctx, token)
		if err != nil {
			return nil, err
		}
		return upts.GetUserProviderToken(ctx, userID)
	}
	return s.tokenStore.GetToken(ctx, token)
}

// shouldProactivelyRefresh determines if a token should be proactively refreshed based on
// expiry threshold and refresh token availability.
func (s *Server) shouldProactivelyRefresh(token *oauth2.Token) bool {
	if token.RefreshToken == "" {
		return false
	}

	refreshThreshold := time.Duration(s.Config.TokenRefreshThreshold) * time.Second
	timeUntilExpiry := time.Until(token.Expiry)

	return timeUntilExpiry > 0 && timeUntilExpiry <= refreshThreshold
}

// attemptProactiveRefresh attempts to refresh a token that is near expiry.
// It runs detached from the validation that triggered it; failures are logged
// and audited only. Its wait is bounded by providerRefreshWaitTimeout.
func (s *Server) attemptProactiveRefresh(ctx context.Context, accessToken string, storedToken *oauth2.Token) {
	refreshThreshold := time.Duration(s.Config.TokenRefreshThreshold) * time.Second
	timeUntilExpiry := time.Until(storedToken.Expiry)

	s.Logger.Debug("Token near expiry, attempting proactive refresh",
		"expiry", storedToken.Expiry,
		"time_until_expiry", timeUntilExpiry,
		"refresh_threshold", refreshThreshold,
		"token_hash", helpers.HashForLogging(accessToken))

	// Refresh the provider token — coordinated through the per-user
	// single-flight lock in the unified layout, direct in the legacy layout.
	newProviderToken, err := s.refreshProviderDuringValidation(ctx, accessToken, storedToken)
	if err != nil {
		// Refresh failed - log warning but continue with validation (graceful degradation)
		s.proactiveRefreshPause.failed(storedToken, time.Now())
		s.Logger.Warn("Proactive token refresh failed, falling back to validation",
			logKeyError, err,
			"token_hash", helpers.HashForLogging(accessToken),
			"time_until_expiry", timeUntilExpiry,
			"retry_in", proactiveRefreshRetryInterval)

		s.Auditor.LogEvent(ctx, security.Event{
			Type: security.EventProactiveRefreshFailed,
			Details: map[string]any{
				logKeyError:         err.Error(),
				"time_until_expiry": timeUntilExpiry.String(),
				"fallback":          "validation",
			},
		})
		return
	}

	s.proactiveRefreshPause.succeeded(storedToken)
	s.fireTokenRefreshHandler(ctx, accessToken, newProviderToken)

	s.Logger.Debug("Token proactively refreshed",
		"old_expiry", storedToken.Expiry,
		"new_expiry", newProviderToken.Expiry,
		"token_hash", helpers.HashForLogging(accessToken))

	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventTokenProactivelyRefreshed,
		Details: map[string]any{
			"old_expiry": storedToken.Expiry,
			"new_expiry": newProviderToken.Expiry,
			"threshold":  refreshThreshold.String(),
		},
	})
}

// ValidateToken validates an access token across every accepted bearer
// format. Validation is format-agnostic by design — operators of one
// server instance pick one issuance format, but operators running multiple
// instances or upgrading progressively can rely on the validator accepting
// every format their consumers have already received.
//
// Validation pipeline:
//
//  1. Self-issued JWT (when AccessTokenFormatJWT mode is on AND the bearer
//     is a JWT whose iss claim equals Config.Issuer). Local signature
//     verification against the configured public key. No provider
//     round-trip. See [Server.validateSelfIssuedJWT] for the security
//     boundary checks (signature, typ, exp, aud, jti, family).
//  2. Forwarded upstream ID token (when the bearer's aud matches
//     Config.TrustedAudiences, it carries neither act nor cnf, and
//     RequireResourceAccessTokens is unset). Signature, iss and exp
//     verified against the provider's JWKS; any failure is a hard rejection.
//  3. Trusted-issuer JWT (when WithTrustedIssuers is configured AND the
//     bearer's iss matches a configured entry). Signature verified via the
//     entry's JWKS; aud checked against the entry's AllowedAudiences
//     (defaulting to Config.GetResourceIdentifier when empty), and must also
//     include Config.GetResourceIdentifier under
//     Config.RequireResourceAccessTokens; typ header checked against the
//     entry's AcceptedTypHeaders (default RFC 9068 §4 at+jwt). A
//     non-matching iss falls through. Any other validation failure is a
//     hard rejection.
//  4. Stored access token (TokenStore lookup and access-token metadata,
//     then provider userinfo with the mapped provider access token). Unknown
//     bearers, refresh tokens and ID-token metadata cannot authorize requests.
//
// Steps 1, 2 and 3 are opt-in (AccessTokenFormatJWT, TrustedAudiences and
// WithTrustedIssuers); step 4 is always available. Rate limiting belongs at
// the HTTP layer using the IP address.
//
// The whole call runs under Config.TokenValidationTimeout, layered on ctx.
//
// Error responses: an error matching ErrStorageUnavailable or
// ErrProviderUnavailable (errors.Is) means the token store or the identity
// provider did not answer (within the validation timeout or at all), so the
// token was neither validated nor rejected;
// callers answer it as 503 with a Retry-After header
// and never as 401, which clients read as a dead token (the handler
// package's ValidateToken middleware does this). For every
// other error callers SHOULD respond with a single 401 form
// regardless of the returned error class. The error message distinguishes
// expired / revoked / audience-mismatch / family-revoked / unknown for
// audit logs and operator dashboards; surfacing those distinctions to
// the client enables token-state probing across all three branches
// (opaque, SSO, self-issued JWT). Use the returned error for logging,
// not for setting the response body.
func (s *Server) ValidateToken(ctx context.Context, accessToken string) (*providers.UserInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, s.Config.TokenValidationTimeout)
	defer cancel()

	// PRIORITY 1: Self-issued JWT (RFC 9068, AccessTokenFormatJWT mode).
	// We peek at the unverified iss claim to decide whether to take this
	// branch — the verified parse below re-checks signature, typ, iss,
	// exp, aud, jti, and family_id before any authorization decision, so
	// the unverified peek is safe.
	//
	// A bearer that claims iss == Config.Issuer is committed to this
	// branch: any validation failure is a hard rejection. Falling through
	// to other branches would let an attacker who forges a bearer with
	// our iss bypass JWT-mode security by tripping the opaque or
	// forwarded-token path.
	if s.Config.IsJWTAccessTokenFormat() && s.looksLikeSelfIssuedJWT(accessToken) {
		userInfo, _, err := s.validateSelfIssuedJWT(ctx, accessToken)
		return userInfo, err
	}

	// PRIORITY 2: Forwarded upstream ID token (TrustedAudiences). It runs
	// before the trusted issuers so that an ID token issued to a trusted
	// client is the caller's identity even when its issuer is also a trusted
	// issuer.
	if !s.Config.RequireResourceAccessTokens && len(s.Config.TrustedAudiences) > 0 && oidc.IsJWT(accessToken) {
		if userInfo, err := s.validateForwardedIDTokenBearer(ctx, accessToken); userInfo != nil || err != nil {
			return userInfo, err
		}
	}

	// PRIORITY 3: Trusted-issuer JWT (WithTrustedIssuers).
	if userInfo, err := s.validateTrustedIssuerJWT(ctx, accessToken); userInfo != nil || err != nil {
		return userInfo, err
	}

	// Without an authorization server there are no stored tokens and no
	// provider to ask.
	if s.Config.DisableAuthorizationServer {
		return nil, s.rejectUnknownBearer(ctx, accessToken)
	}

	// Provider credentials are usable only through a local access-token mapping.
	storedToken, metadata, err := s.validateStoredToken(ctx, accessToken)
	if err != nil {
		return nil, err
	}
	if storedToken == nil {
		return nil, s.rejectUnknownBearer(ctx, accessToken)
	}
	return s.validateProviderAccessToken(ctx, storedToken, metadata.ClientID)
}

// validateProviderAccessToken answers the provider's account for an access
// token this server issued to clientID. The provider's own idea of the
// client is dropped: the client is the one the token was issued to.
func (s *Server) validateProviderAccessToken(ctx context.Context, storedToken *oauth2.Token, clientID string) (*providers.UserInfo, error) {
	userInfo, err := s.provider.ValidateToken(ctx, storedToken.AccessToken)
	if err != nil {
		if isTransientProviderError(err) {
			// The provider did not answer, so it rejected nothing: a 401
			// here would make the client discard a live token.
			return nil, s.providerUnavailable(ctx, "token validation", "", "", err)
		}
		s.Auditor.LogAuthFailure(ctx, "", "", "", err.Error())
		return nil, err
	}

	if userInfo == nil || userInfo.ID == "" {
		return nil, errors.New("provider returned no subject")
	}
	validatedUserInfo := *userInfo
	userInfo = &validatedUserInfo
	userInfo.Username = cmp.Or(userInfo.Username, userInfo.ID)
	userInfo.Issuer = s.Config.Issuer
	userInfo.ClientID = clientID
	userInfo.TokenSource = providers.TokenSourceOAuth

	if err := s.tokenStore.SaveUserInfo(ctx, userInfo.ID, providerUserInfoToStorage(userInfo)); err != nil {
		s.Logger.Warn("Failed to save user info", logKeyError, err)
	}

	return userInfo, nil
}

// isCompactJOSE classifies compact JWS and JWE shapes for rejection, including
// empty segments in unsecured JWTs (RFC 7519 §6) and malformed serializations.
func isCompactJOSE(token string) bool {
	separators := strings.Count(token, ".")
	return separators == 2 || separators == 4
}

func (s *Server) rejectUnknownBearer(ctx context.Context, bearer string) error {
	if isCompactJOSE(bearer) {
		s.Auditor.LogAuthFailure(ctx, "", "", "", auditReasonUnknownJWTBearer)
		s.logUnknownJWTBearer(bearer)
		return ErrUnknownJWTBearer
	}
	s.Auditor.LogAuthFailure(ctx, "", "", "", "unknown_bearer")
	return errInvalidAccessToken
}

// These bound the caller-controlled values a refusal log line carries: an
// unauthenticated bearer header can hold up to http.DefaultMaxHeaderBytes of
// claims. An error keeps more, since its cause is at the end of the chain.
const (
	maxLoggedValueBytes = 256
	maxLoggedAudiences  = 4
	maxLoggedErrorBytes = 1024
)

// logUnknownJWTBearer logs the iss and aud a refused JWT asserts, next to
// the configured TrustedAudiences when the forwarded-ID-token path is on,
// so an operator can see which client an ID token was issued to. The claims
// are unverified, so the caller controls them; they never reach the
// response or a decision.
func (s *Server) logUnknownJWTBearer(bearer string) {
	var attrs []any
	if !s.Config.RequireResourceAccessTokens {
		attrs = append(attrs, "trusted_audiences", s.Config.TrustedAudiences)
	}
	if claims, err := oidc.ParseUnverifiedClaims(bearer); err == nil {
		issuer, _ := claims["iss"].(string)
		attrs = append(attrs,
			"token_issuer", helpers.SafeTruncate(issuer, maxLoggedValueBytes),
			"token_audience", truncatedForLog(oidc.GetAudienceFromClaims(claims)))
	}
	s.Logger.Warn("Unknown JWT bearer refused", attrs...)
}

// truncatedForLog keeps the first maxLoggedAudiences values, each cut to
// maxLoggedValueBytes.
func truncatedForLog(values []string) []string {
	kept := make([]string, min(len(values), maxLoggedAudiences))
	for i := range kept {
		kept[i] = helpers.SafeTruncate(values[i], maxLoggedValueBytes)
	}
	return kept
}

// refreshExpiredProviderToken refreshes a stored provider token past expiry
// during validation — coordinated through the per-user single-flight lock
// (unified layout, cross-pod) or the per-access-token singleflight (legacy
// layout). Either way at most one refresh reaches the provider; the rest
// adopt its result.
//
// The refresh and its TokenRefreshHandler dispatch run detached from ctx and
// bounded by providerRefreshWaitTimeout; the caller waits under its own ctx.
// A validation that stops waiting at its deadline therefore neither aborts
// the refresh nor drops the handler event for accessToken.
func (s *Server) refreshExpiredProviderToken(ctx context.Context, accessToken string, storedToken *oauth2.Token) (*oauth2.Token, error) {
	type refreshResult struct {
		token *oauth2.Token
		err   error
	}
	done := make(chan refreshResult, 1)
	go func() {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), providerRefreshWaitTimeout)
		defer cancel()
		newProviderToken, err := s.refreshProviderDuringValidation(refreshCtx, accessToken, storedToken)
		if err == nil {
			s.fireTokenRefreshHandler(refreshCtx, accessToken, newProviderToken)
		}
		done <- refreshResult{newProviderToken, err}
	}()

	var res refreshResult
	select {
	case res = <-done:
	case <-ctx.Done():
		res.err = fmt.Errorf("gave up waiting for provider token refresh: %w", ctx.Err())
	}
	if res.err != nil {
		if errors.Is(res.err, ErrStorageUnavailable) {
			// Classified, logged and audited where the store call failed;
			// the same refresh can succeed once the store answers, so this
			// is not an expired token.
			return nil, res.err
		}
		if isTransientProviderError(res.err) {
			// The provider did not answer the refresh (or not within the
			// validation timeout), so it rejected nothing: a 401 here would
			// make the client discard a live token.
			return nil, s.providerUnavailable(ctx, "provider token refresh during validation", "", "", res.err)
		}
		s.Logger.Debug("Token expired locally and refresh failed",
			"expiry", storedToken.Expiry,
			"grace_period_seconds", s.Config.ClockSkewGracePeriod,
			"refresh_error", res.err,
			"token_hash", helpers.HashForLogging(accessToken))

		s.Auditor.LogAuthFailure(ctx, "", "", "", "token_expired_locally")

		return nil, fmt.Errorf("access token expired (local validation, refresh failed: %w)", res.err)
	}

	s.Logger.Debug("Expired provider token refreshed during validation",
		"old_expiry", storedToken.Expiry,
		"new_expiry", res.token.Expiry,
		"token_hash", helpers.HashForLogging(accessToken))
	return res.token, nil
}

// validateStoredToken checks if a stored token exists and validates it locally.
// It returns the stored token and the metadata it was issued with, both nil
// when the token is unknown, or an error if validation fails.
func (s *Server) validateStoredToken(ctx context.Context, accessToken string) (*oauth2.Token, *storage.TokenMetadata, error) {
	storedToken, err := s.resolveProviderToken(ctx, accessToken)
	if err != nil {
		if storage.IsTransientError(err) {
			// The store did not answer, so the token's state is unknown:
			// neither validate nor reject it. Falling through would present
			// the issued token to the provider's userinfo endpoint, which
			// rejects it — a storage outage read by the client as a dead
			// token.
			return nil, nil, s.storageUnavailable(ctx, "read provider token", "", "", err)
		}
		return nil, nil, nil
	}
	metadata, err := s.TokenMetadata(ctx, accessToken)
	if err != nil {
		return nil, nil, err
	}
	if storedToken == nil || storedToken.AccessToken == "" || metadata == nil || metadata.TokenType != "access" || metadata.Audience == "" {
		s.Auditor.LogAuthFailure(ctx, "", "", "", "invalid_access_token_metadata")
		return nil, nil, errInvalidAccessToken
	}
	if err := s.validateIssuedTokenBinding(ctx, accessToken, metadata); err != nil {
		return nil, nil, err
	}

	// Token found - validate expiry with grace period for clock skew
	if s.isTokenExpiredLocally(storedToken) {
		if storedToken.RefreshToken == "" {
			s.Logger.Debug("Token expired locally",
				"expiry", storedToken.Expiry,
				"grace_period_seconds", s.Config.ClockSkewGracePeriod,
				"token_hash", helpers.HashForLogging(accessToken))

			s.Auditor.LogAuthFailure(ctx, "", "", "", "token_expired_locally")

			return nil, nil, fmt.Errorf("access token expired (local validation)")
		}

		refreshed, err := s.refreshExpiredProviderToken(ctx, accessToken, storedToken)
		if err != nil {
			return nil, nil, err
		}
		storedToken = refreshed
	}

	s.Logger.Debug("Token passed local expiry validation",
		"expiry", storedToken.Expiry,
		"grace_period_seconds", s.Config.ClockSkewGracePeriod)

	// PROACTIVE REFRESH: the stored token is still valid and is what the
	// provider check below presents, so the refresh runs in the background
	// instead of spending the validation deadline. After a failed attempt the
	// next one waits for proactiveRefreshRetryInterval.
	if s.shouldProactivelyRefresh(storedToken) && s.proactiveRefreshPause.due(storedToken, time.Now()) {
		go s.attemptProactiveRefresh(context.WithoutCancel(ctx), accessToken, storedToken)
	}

	return storedToken, metadata, nil
}

func (s *Server) validateIssuedTokenBinding(ctx context.Context, accessToken string, metadata *storage.TokenMetadata) error {
	if !metadata.ExpiresAt.IsZero() && security.IsTokenExpiredWithGracePeriod(metadata.ExpiresAt, time.Duration(s.Config.ClockSkewGracePeriod)*time.Second) {
		s.Auditor.LogAuthFailure(ctx, "", "", "", "access_token_expired")
		return fmt.Errorf("access token expired: %w", errInvalidAccessToken)
	}
	if err := s.validateTokenAudience(ctx, accessToken, metadata); err != nil {
		return err
	}
	if err := s.checkFamilyRevocation(ctx, metadata.FamilyID, metadata.ClientID); err != nil {
		return err
	}
	return s.checkClientRegistered(ctx, metadata.ClientID)
}

// TokenMetadata returns the metadata recorded when this server issued
// accessToken: audience, scopes, client and refresh-token family. It is nil
// when the token store keeps no metadata (it does not implement
// storage.TokenMetadataGetter) or has no record for the token; every bearer
// that ValidateToken accepts by signature alone, such as a trusted-issuer JWT
// or a self-issued exchange JWT, can be in that second group,
// so nil is an expected answer, not a fault. A store that does not answer is
// ErrStorageUnavailable: a caller must not proceed as if the token had no
// metadata, or its scopes and session identity would silently change for the
// outage's duration.
func (s *Server) TokenMetadata(ctx context.Context, accessToken string) (*storage.TokenMetadata, error) {
	metadataStore, ok := s.tokenStore.(storage.TokenMetadataGetter)
	if !ok {
		return nil, nil
	}
	metadata, err := metadataStore.GetTokenMetadata(accessToken)
	if err != nil {
		if storage.IsTransientError(err) {
			return nil, s.storageUnavailable(ctx, "read token metadata", "", "", err)
		}
		return nil, nil
	}
	return metadata, nil
}

// validateTokenAudience validates RFC 8707 audience binding for the token.
// The token's audience must name a resource from acceptedAudiences.
func (s *Server) validateTokenAudience(ctx context.Context, accessToken string, metadata *storage.TokenMetadata) error {
	accepted := s.acceptedAudiences(ctx)
	if slices.ContainsFunc(accepted, func(resource string) bool { return resourcesMatch(metadata.Audience, resource) }) {
		s.Logger.Debug("Token audience validation passed",
			paramAudience, metadata.Audience,
			"token_hash", helpers.HashForLogging(accessToken))
		return nil
	}

	// Audience mismatch - log and return error
	s.logAudienceMismatch(ctx, accessToken, metadata, strings.Join(accepted, " "))
	return fmt.Errorf("token not intended for this resource server (RFC 8707 audience mismatch)")
}

// validateTrustedIssuerJWT runs the WithTrustedIssuers Bearer branch of
// ValidateToken. Returns (nil, nil) when no validator is configured or the
// token's iss is not a configured peer (caller falls through); (userInfo,
// nil) on success; (nil, err) on any other validation failure (caller
// returns the error). The typ header enforcement (per-issuer
// AcceptedTypHeaders, default RFC 9068 at+jwt) runs only after the JWS
// signature has been verified by Validate.
func (s *Server) validateTrustedIssuerJWT(ctx context.Context, accessToken string) (*providers.UserInfo, error) {
	if s.trustedIssuerValidator == nil {
		return nil, nil
	}
	identity, err := s.trustedIssuerValidator.Validate(ctx, accessToken, s.acceptedAudiences(ctx))
	if errors.Is(err, ErrIssuerNotTrusted) {
		return nil, nil
	}
	if err != nil && isTransientProviderError(err) {
		// The issuer's JWKS endpoint did not answer: the token was not
		// rejected.
		return nil, s.providerUnavailable(ctx, "trusted issuer JWT validation", "", "", err)
	}
	if errors.Is(err, ErrActorNotTrusted) {
		s.Auditor.LogAuthFailure(ctx, "", "", "", auditReasonTrustedIssuerActorNotTrusted)
		return nil, fmt.Errorf("trusted issuer JWT validation failed: %w", err)
	}
	if err != nil {
		s.Auditor.LogAuthFailure(ctx, "", "", "", "trusted_issuer_jwt_invalid")
		return nil, fmt.Errorf("trusted issuer JWT validation failed: %w", err)
	}
	if err := checkTypeHeader(accessToken, s.trustedIssuerValidator.BearerTypHeaders(identity.Issuer)); err != nil {
		s.Auditor.LogAuthFailure(ctx, identity.Subject, "", "", "trusted_issuer_typ_invalid")
		return nil, fmt.Errorf("trusted issuer JWT: %w", err)
	}
	resourceAudience, err := s.checkTrustedIssuerAudience(ctx, identity)
	if err != nil {
		return nil, err
	}
	userInfo := s.trustedIssuerUserInfo(identity, s.isLegacyIDTokenAudience(identity.Issuer, resourceAudience))
	s.logTrustedIssuerJWTAccepted(ctx, accessToken, s.deriveForwardedSessionID(accessToken), identity.Issuer, userInfo)
	s.Instrumentation.Metrics().RecordTrustedIssuerTokenAccepted(ctx, identity.Issuer, resourceAudience)
	return userInfo, nil
}

// logTrustedIssuerJWTAccepted records a successful Bearer validation against
// a WithTrustedIssuers entry.
func (s *Server) logTrustedIssuerJWTAccepted(ctx context.Context, accessToken, sessionID, issuer string, userInfo *providers.UserInfo) {
	s.Logger.Debug("Trusted-issuer JWT accepted",
		"issuer", issuer,
		"user_id_hash", helpers.HashForLogging(userInfo.ID),
		"email_hash", helpers.HashForLogging(userInfo.Email),
		"token_hash", helpers.HashForLogging(accessToken))
	s.Auditor.LogEvent(ctx, security.Event{
		Type:   security.EventForwardedIDTokenAccepted,
		UserID: userInfo.ID,
		Details: map[string]any{
			logKeyValidationMethod: "trusted_issuer_jwks",
			"trusted_issuer":       issuer,
			"email_hash":           helpers.HashForLogging(userInfo.Email),
			logKeySessionID:        sessionID,
		},
	})
}

// logAudienceMismatch logs an audience mismatch security event.
func (s *Server) logAudienceMismatch(ctx context.Context, accessToken string, metadata *storage.TokenMetadata, expectedAudience string) {
	if s.SecurityEventRateLimiter == nil || s.SecurityEventRateLimiter.Allow(metadata.UserID+":"+metadata.ClientID+":audience_mismatch") {
		s.Logger.Warn("Token audience mismatch - token not intended for this resource server",
			"token_audience", metadata.Audience,
			"server_identifier", expectedAudience,
			"token_hash", helpers.HashForLogging(accessToken),
			"user_id", metadata.UserID,
			paramClientID, metadata.ClientID)
	}

	s.Auditor.LogEvent(ctx, security.Event{
		Type:     security.EventResourceMismatch,
		UserID:   metadata.UserID,
		ClientID: metadata.ClientID,
		Details: map[string]any{
			logKeySeverity:      severityCritical,
			"token_audience":    metadata.Audience,
			"server_identifier": expectedAudience,
			"attack_indicator":  "token_replay_to_wrong_resource_server",
		},
	})
	s.Auditor.LogAuthFailure(ctx, metadata.UserID, metadata.ClientID, "", "audience_mismatch")
}
