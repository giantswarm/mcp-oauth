package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

// unregisterTokenPairByAccess removes both directions of a token pair using access token key.
func (s *Server) unregisterTokenPairByAccess(accessToken string) {
	pairedRT, ok := s.tokenPairs.Load(accessToken)
	s.tokenPairs.Delete(accessToken)
	if ok {
		s.tokenPairsByRefresh.Delete(pairedRT.(string))
	}
}

// unregisterTokenPairByRefresh removes both directions of a token pair using refresh token key.
func (s *Server) unregisterTokenPairByRefresh(refreshToken string) {
	pairedAT, ok := s.tokenPairsByRefresh.Load(refreshToken)
	s.tokenPairsByRefresh.Delete(refreshToken)
	if ok {
		s.tokenPairs.Delete(pairedAT.(string))
	}
}

// unregisterTokenPairIfPresent attempts cleanup regardless of whether token is
// an access token or a refresh token.
func (s *Server) unregisterTokenPairIfPresent(token string) {
	s.unregisterTokenPairByAccess(token)
	s.unregisterTokenPairByRefresh(token)
}

// RevokeToken revokes a token (access or refresh).
//
// Three input shapes are accepted:
//   - Client-bound self-issued JWT access token: jti is added to RevokedTokenStore so
//     the next ValidateToken call rejects it. The denylist entry
//     expires after the JWT's expiration and configured clock-skew allowance.
//   - Opaque access token: TokenStore deletion.
//   - Refresh token: family invalidation and associated-token deletion.
//
// Per RFC 7009 §2.2 revocation always returns success when the token is
// not found or already invalid — clients have no way to distinguish "this
// token was never issued" from "this token has been forgotten" from
// "revocation succeeded", and surfacing those distinctions enables token
// scanning attacks. JWTs without a client binding, including unidentified
// self-issued exchanges, cannot be revoked through this client-owned endpoint.
func (s *Server) RevokeToken(ctx context.Context, token, clientID, clientIP string) error {
	if err := s.requireAuthorizationServer(); err != nil {
		return err
	}
	if recognized, err := s.revokeSelfIssuedJWT(ctx, token, clientID, clientIP); recognized {
		return err
	}
	owner, family, err := s.revocationTokenOwner(ctx, token)
	if err != nil {
		return s.storageUnavailable(ctx, "read revocation token owner", clientID, "", err)
	}
	if owner == "" || owner != clientID {
		return nil
	}

	// A shared provider grant serves the user's other families and clients.
	// Only the legacy per-token layout has a provider grant scoped to this token.
	if _, unified := s.userProviderTokenStore(); !unified {
		if providerToken, err := s.resolveProviderToken(ctx, token); err == nil && providerToken.AccessToken != "" {
			if err := s.provider.RevokeToken(ctx, providerToken.AccessToken); err != nil {
				s.Logger.Warn("Failed to revoke token at provider", logKeyError, err)
			}
		}
	}

	// Delete locally. Unified layout: the token's reference AND its
	// refresh-token record are removed. The record is what the refresh grant
	// gates on (GetRefreshTokenInfo / AtomicConsumeRefreshToken), and family
	// revocation alone cannot invalidate it: family metadata writes are
	// best-effort at issuance, so family-less refresh tokens are reachable and
	// must be hard-deleted independent of family state. The shared per-user
	// provider entry stays, since the user's other sessions still resolve to
	// it (matching the legacy behavior where each session held its own copy
	// and only this one was deleted).
	deleteError := s.deleteRevokedToken(ctx, token)
	s.unregisterTokenPairIfPresent(token)
	familyError := s.revokeTokenFamilyIfNeeded(ctx, family, clientID, clientIP)
	if err := errors.Join(deleteError, familyError); err != nil {
		return s.storageUnavailable(ctx, "revoke token", clientID, "", err)
	}

	s.Auditor.LogTokenRevoked(ctx, "", clientID, clientIP, "access_or_refresh")

	s.Logger.Debug("Token revoked", paramClientID, clientID, "ip", clientIP)
	return nil
}

func (s *Server) deleteRevokedToken(ctx context.Context, token string) error {
	if store, unified := s.userProviderTokenStore(); unified {
		return errors.Join(
			revocationWriteError(store.DeleteProviderTokenRef(ctx, token)),
			revocationWriteError(s.tokenStore.DeleteRefreshToken(ctx, token)),
		)
	}
	return revocationWriteError(s.tokenStore.DeleteToken(ctx, token))
}

func revocationWriteError(err error) error {
	if storage.IsNotFoundError(err) || storage.IsExpiredError(err) {
		return nil
	}
	return err
}

// lookupRefreshTokenFamily returns the family metadata for token, or
// (nil, nil) when the backend has no family store or the token has no
// (known) family. A non-not-found error is returned as-is: during
// revocation, silently mapping a transient storage failure to "no family"
// would skip sibling revocation while reporting success.
func (s *Server) lookupRefreshTokenFamily(ctx context.Context, token string) (*storage.RefreshTokenFamilyMetadata, error) {
	familyStore, ok := s.tokenStore.(storage.RefreshTokenFamilyStore)
	if !ok {
		return nil, nil
	}
	f, err := familyStore.GetRefreshTokenFamily(ctx, token)
	if err != nil {
		if storage.IsNotFoundError(err) || storage.IsExpiredError(err) {
			return nil, nil
		}
		return nil, err
	}
	return f, nil
}

func (s *Server) revokeTokenFamilyIfNeeded(ctx context.Context, family *storage.RefreshTokenFamilyMetadata, clientID, clientIP string) error {
	if family == nil {
		return nil
	}
	familyStore, ok := s.tokenStore.(storage.RefreshTokenFamilyStore)
	if !ok {
		return nil
	}
	var revocationError error
	if store, ok := s.tokenStore.(storage.TokenFamilyRevocationStore); ok {
		_, revocationError = store.RevokeTokensForFamily(ctx, family.UserID, clientID, family.FamilyID)
	} else {
		revocationError = familyStore.RevokeRefreshTokenFamily(ctx, family.FamilyID)
	}
	if revocationError != nil {
		return revocationError
	}
	s.Logger.Debug("Revoked refresh token family on explicit revocation",
		logKeyFamilyID, family.FamilyID, paramClientID, clientID, "ip", clientIP)

	if s.sessionRevocationHandler != nil {
		s.sessionRevocationHandler(ctx, family.UserID, family.FamilyID)
	}

	s.Auditor.LogEvent(ctx, security.Event{
		Type:     security.EventRefreshTokenFamilyRevoked,
		UserID:   family.UserID,
		ClientID: clientID,
		Details: map[string]any{
			logKeyFamilyID: family.FamilyID,
			logKeyReason:   "explicit_revocation",
			"ip":           clientIP,
		},
	})
	return nil
}

// RevokeAllTokensForUserClient revokes all tokens (access + refresh) for a specific user+client combination.
// This is called when authorization code reuse is detected (OAuth 2.1 security requirement); refresh token
// reuse revokes only the reused family (revokeReusedFamily).
// It provides defense against token theft by invalidating all tokens when an attack is detected.
//
// SECURITY: This function revokes tokens at BOTH the provider (Google/GitHub) and locally.
// The storage backend MUST implement TokenRevocationStore for OAuth 2.1 compliance.
//
// Provider Revocation Behavior:
// - Attempts to revoke all tokens at the OAuth provider (Google/GitHub/etc) FIRST before local revocation
// - Uses exponential backoff retry logic (configurable via ProviderRevocationMaxRetries)
// - Individual token failures are logged but don't stop the process
// - If provider revocation failures exceed ProviderRevocationFailureThreshold (default 50%), returns error
// - If ALL provider revocations fail (100% failure rate), returns error and logs critical alert
// - Tokens are ALWAYS revoked locally, even if provider revocation fails
// - This ensures defense-in-depth: tokens become invalid locally while operators investigate provider issues
//
// Error Handling:
// - Returns error if storage doesn't support TokenRevocationStore (OAuth 2.1 compliance failure)
// handleRevocationNotSupported handles the case when storage doesn't support revocation
func (s *Server) handleRevocationNotSupported(ctx context.Context, userID, clientID string) error {
	s.Logger.Error("CRITICAL: Token storage does not support TokenRevocationStore - OAuth 2.1 NOT compliant",
		"user_id", userID, paramClientID, clientID)

	s.Auditor.LogEvent(ctx, security.Event{
		Type: security.EventTokenRevocationNotSupported, UserID: userID, ClientID: clientID,
		Details: map[string]any{logKeySeverity: severityCritical, "message": "Storage backend does not support bulk token revocation - OAuth 2.1 compliance FAILED"},
	})

	return fmt.Errorf("storage backend must implement TokenRevocationStore for OAuth 2.1 compliance")
}

// providerRevocableTokens returns tokens minus the id_token metadata keys,
// preserving order. An id_token key carries no provider-token mapping (it is
// never registered via SaveToken), so it is not revocable at the provider; its
// sibling access/refresh tokens cover that. Falls back to the full list when
// the backend exposes no metadata getter, so a genuine token is never dropped.
func (s *Server) providerRevocableTokens(tokens []string) []string {
	metaGetter, ok := s.tokenStore.(storage.TokenMetadataGetter)
	if !ok {
		return tokens
	}
	revocable := make([]string, 0, len(tokens))
	for _, tokenID := range tokens {
		if meta, err := metaGetter.GetTokenMetadata(tokenID); err == nil && meta != nil && meta.TokenType == "id" {
			continue
		}
		revocable = append(revocable, tokenID)
	}
	return revocable
}

// revokeTokensAtProvider revokes all tokens at the provider
// Returns (revokedCount, failedCount, totalCount)
//
// In the unified layout every token ID resolves to the user's ONE shared
// provider entry, so the same upstream credential is deduplicated and revoked
// once rather than once per issued token. When the shared entry's refresh
// token has been revoked upstream, the now-dead entry itself is deleted
// (best-effort): the user's OTHER clients still resolve to it, and leaving a
// dead credential in place would make their every coordinated refresh fail
// opaquely at the provider — deleting it gives them fail-fast re-login
// semantics instead. This deletion is intentionally confined to this
// theft/user+client-revocation flow; plain RFC 7009 RevokeToken deliberately
// preserves the shared entry for the user's other sessions.
func (s *Server) revokeTokensAtProvider(ctx context.Context, tokens []string, userID, clientID string) (int, int, int) {
	revokedAtProvider := 0
	failedAtProvider := 0
	totalTokensToRevoke := 0
	seen := make(map[string]bool)      // credential -> revocation attempted
	succeeded := make(map[string]bool) // credential -> revoked at provider

	revokeOnce := func(ctx context.Context, credential, tokenType string) bool {
		if credential == "" {
			return false
		}
		if seen[credential] {
			return succeeded[credential]
		}
		seen[credential] = true
		totalTokensToRevoke++
		if err := s.revokeTokenWithRetry(ctx, credential, tokenType, userID, clientID); err != nil {
			failedAtProvider++
			return false
		}
		revokedAtProvider++
		succeeded[credential] = true
		return true
	}

	tokens = s.providerRevocableTokens(tokens)
	if store, unified := s.userProviderTokenStore(); unified {
		if err := s.revokeSharedProviderToken(ctx, store, tokens, userID, revokeOnce); err != nil {
			s.Logger.Warn("Shared provider token revocation could not complete",
				"user_id_hash", helpers.HashForLogging(userID), paramClientID, clientID)
			failedAtProvider++
			totalTokensToRevoke++
		}
		return revokedAtProvider, failedAtProvider, totalTokensToRevoke
	}

	// id_token metadata keys are dropped up front: they carry no provider-token
	// mapping (never registered via SaveToken) and their sibling access/refresh
	// tokens already drive provider revocation. Attempting them here would emit
	// a guaranteed, non-actionable warning on this security-critical path and
	// inflate the failure-rate denominator that gates whether revocation aborts.
	for _, tokenID := range tokens {
		providerToken, err := s.resolveProviderToken(ctx, tokenID)
		if err != nil {
			s.Logger.Warn("Could not get provider token for revocation",
				"token_id", helpers.SafeTruncate(tokenID, 8), logKeyError, err)
			continue
		}

		revokeOnce(ctx, providerToken.AccessToken, "access")
		revokeOnce(ctx, providerToken.RefreshToken, "refresh")
	}
	return revokedAtProvider, failedAtProvider, totalTokensToRevoke
}

var errRetainSharedProviderToken = errors.New("shared provider token remains active")

func (s *Server) revokeSharedProviderToken(ctx context.Context, store storage.UserProviderTokenStore, tokens []string, userID string, revokeOnce func(context.Context, string, string) bool) error {
	var readErr error
	for _, tokenID := range tokens {
		owner, err := store.GetProviderTokenRef(ctx, tokenID)
		if storage.IsTransientError(err) {
			readErr = err
		}
		if err != nil || owner != userID {
			continue
		}
		coordinator, err := s.providerTokenCoordinator()
		if err != nil {
			return err
		}
		err = coordinator.Delete(ctx, providerTokenKey{userID: userID}, func(lockedCtx context.Context, token *oauth2.Token) error {
			revokeOnce(lockedCtx, token.AccessToken, "access")
			if !revokeOnce(lockedCtx, token.RefreshToken, "refresh") {
				return errRetainSharedProviderToken
			}
			return nil
		})
		if errors.Is(err, errRetainSharedProviderToken) {
			return nil
		}
		return err
	}
	return readErr
}

// checkProviderRevocationFailure checks if provider revocation failure rate exceeds threshold
func (s *Server) checkProviderRevocationFailure(ctx context.Context, userID, clientID string, totalTokens, revokedCount, failedCount int, failureRate float64) error {
	if totalTokens > 0 && failureRate > s.Config.ProviderRevocationFailureThreshold {
		s.Logger.Error("CRITICAL: Provider revocation failure rate exceeds threshold",
			"user_id", userID, paramClientID, clientID,
			"failure_rate", fmt.Sprintf("%.2f%%", failureRate*100),
			"threshold", fmt.Sprintf("%.2f%%", s.Config.ProviderRevocationFailureThreshold*100),
			"failed_count", failedCount, "total_count", totalTokens)

		s.Auditor.LogEvent(ctx, security.Event{
			Type: security.EventProviderRevocationThresholdExceeded, UserID: userID, ClientID: clientID,
			Details: map[string]any{
				logKeySeverity: severityCritical, "failure_rate": failureRate, "threshold": s.Config.ProviderRevocationFailureThreshold,
				"failed_count": failedCount, "total_count": totalTokens, logKeyOAuthSpec: oauthSpecSection412,
			},
		})

		return fmt.Errorf("provider revocation failure rate %.2f%% exceeds threshold %.2f%% (%d/%d failed)",
			failureRate*100, s.Config.ProviderRevocationFailureThreshold*100, failedCount, totalTokens)
	}

	if revokedCount == 0 && totalTokens > 0 {
		s.Logger.Error("CRITICAL: All provider revocations failed - tokens still valid at provider!",
			"user_id", userID, paramClientID, clientID, "token_count", totalTokens)

		s.Auditor.LogEvent(ctx, security.Event{
			Type: security.EventProviderRevocationCompleteFailure, UserID: userID, ClientID: clientID,
			Details: map[string]any{logKeySeverity: severityCritical, "token_count": totalTokens, logKeyOAuthSpec: oauthSpecSection412},
		})

		return fmt.Errorf("all provider revocations failed (0/%d succeeded)", totalTokens)
	}

	return nil
}

// RevokeAllTokensForUserClient revokes all tokens for a user-client pair per OAuth 2.1.
// Returns error if provider revocation failure rate exceeds threshold or if local revocation fails.
// Logs detailed information about partial failures for operator investigation.
func (s *Server) RevokeAllTokensForUserClient(ctx context.Context, userID, clientID string) error {
	if err := s.requireAuthorizationServer(); err != nil {
		return err
	}
	revocationStore, supportsRevocation := s.tokenStore.(storage.TokenRevocationStore)

	if !supportsRevocation {
		return s.handleRevocationNotSupported(ctx, userID, clientID)
	}

	tokens, err := revocationStore.GetTokensByUserClient(ctx, userID, clientID)
	if err != nil {
		return fmt.Errorf("failed to get tokens for revocation: %w", err)
	}

	revokedAtProvider, failedAtProvider, totalTokensToRevoke := s.revokeTokensAtProvider(ctx, tokens, userID, clientID)

	failureRate := 0.0
	if totalTokensToRevoke > 0 {
		failureRate = float64(failedAtProvider) / float64(totalTokensToRevoke)
	}

	s.Logger.Debug("Provider revocation complete",
		"user_id", userID, paramClientID, clientID, "revoked_at_provider", revokedAtProvider,
		"failed_at_provider", failedAtProvider, "total_tokens", totalTokensToRevoke,
		"failure_rate", fmt.Sprintf("%.2f%%", failureRate*100))

	if err := s.checkProviderRevocationFailure(ctx, userID, clientID, totalTokensToRevoke, revokedAtProvider, failedAtProvider, failureRate); err != nil {
		return err
	}

	// Now revoke locally
	revokedCount, err := revocationStore.RevokeAllTokensForUserClient(ctx, userID, clientID)
	if err != nil {
		s.Logger.Error("Failed to revoke tokens locally",
			"user_id", userID,
			paramClientID, clientID,
			logKeyError, err)
		return fmt.Errorf("failed to revoke tokens locally: %w", err)
	}

	for _, tokenID := range tokens {
		s.unregisterTokenPairIfPresent(tokenID)
	}

	// Log the revocation
	s.Logger.Warn("Revoked all tokens for user+client due to security event",
		"user_id", userID,
		paramClientID, clientID,
		"tokens_revoked_locally", revokedCount,
		"tokens_revoked_at_provider", revokedAtProvider,
		logKeyReason, "reuse_detection")

	s.Auditor.LogEvent(ctx, security.Event{
		Type:     security.EventAllTokensRevoked,
		UserID:   userID,
		ClientID: clientID,
		Details: map[string]any{
			logKeySeverity:            severityCritical,
			"tokens_revoked_local":    revokedCount,
			"tokens_revoked_provider": revokedAtProvider,
			logKeyReason:              "authorization_code_reuse_detected",
			logKeyOAuthSpec:           oauthSpecSection412,
		},
	})

	return nil
}

// revokeTokenWithRetry attempts to revoke a token at the provider with exponential backoff retry logic.
// Returns nil if revocation succeeds within the retry limit, or an error if all attempts fail.
// Implements exponential backoff: 100ms, 200ms, 400ms, 800ms, 1600ms between retries.
func (s *Server) revokeTokenWithRetry(ctx context.Context, token, tokenType, userID, clientID string) error {
	maxRetries := s.Config.ProviderRevocationMaxRetries
	timeout := time.Duration(s.Config.ProviderRevocationTimeout) * time.Second

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		// Create per-attempt timeout context
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)

		// Attempt revocation
		err := s.provider.RevokeToken(attemptCtx, token)
		cancel() // Clean up context immediately after attempt

		if err == nil {
			// Success - log if this wasn't the first attempt
			if attempt > 0 {
				s.Logger.Debug("Provider token revocation succeeded after retry",
					fieldTokenType, tokenType,
					"attempt", attempt+1,
					"max_retries", maxRetries,
					"user_id", userID,
					paramClientID, clientID)
			}
			return nil
		}

		lastErr = err

		// Check if we should retry (not on last attempt)
		if attempt < maxRetries {
			// Exponential backoff: 100ms * 2^attempt
			backoffDuration := time.Duration(100*math.Pow(2, float64(attempt))) * time.Millisecond

			// Don't log transient failures at high severity - only on final failure
			s.Logger.Debug("Provider token revocation failed, retrying",
				fieldTokenType, tokenType,
				"attempt", attempt+1,
				"max_retries", maxRetries,
				"backoff_ms", backoffDuration.Milliseconds(),
				logKeyError, err)

			// Wait before retry (check for context cancellation)
			select {
			case <-ctx.Done():
				return fmt.Errorf("revocation cancelled during backoff: %w", ctx.Err())
			case <-time.After(backoffDuration):
				// Continue to next retry
			}
		}
	}

	// All attempts failed
	s.Logger.Warn("Provider token revocation failed after all retries",
		fieldTokenType, tokenType,
		"attempts", maxRetries+1,
		"user_id", userID,
		paramClientID, clientID,
		"final_error", lastErr)

	return fmt.Errorf("provider revocation failed after %d attempts: %w", maxRetries+1, lastErr)
}
