package server

import (
	"fmt"
	"net"
	"time"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

// Option configures a Server during construction.
type Option func(*Server)

// WithAuditor sets the security auditor used for OAuth audit events.
// Passing nil panics; use security.NewAuditor(nil, false) for a noop.
func WithAuditor(aud *security.Auditor) Option {
	if aud == nil {
		panic("WithAuditor: nil auditor; use security.NewAuditor(nil, false) for a noop")
	}
	return func(s *Server) { s.Auditor = aud }
}

// WithRateLimiter sets the IP-based rate limiter consulted on every
// authenticated request.
func WithRateLimiter(rl *security.RateLimiter) Option {
	return func(s *Server) { s.RateLimiter = rl }
}

// WithUserRateLimiter sets the user-based rate limiter applied after
// authentication. Use alongside WithRateLimiter for layered protection.
func WithUserRateLimiter(rl *security.RateLimiter) Option {
	return func(s *Server) { s.UserRateLimiter = rl }
}

// WithSecurityEventRateLimiter sets the rate limiter that bounds the
// emission of security-event log lines. Prevents log flooding from
// repeated failures (e.g. a malformed-token attack against /oauth/token).
func WithSecurityEventRateLimiter(rl *security.RateLimiter) Option {
	return func(s *Server) { s.SecurityEventRateLimiter = rl }
}

// WithClientSecretCache accepts a confidential client's secret that passed
// its bcrypt check again without bcrypt for ttl, while the client's stored
// hash is unchanged: a rotated or deleted secret is not accepted from the
// cache. Entries are keyed by an HMAC-SHA256 of client ID and secret, under a
// random key that is never stored, and kept in memory only, at most
// maxEntries. Zero values take
// DefaultClientSecretCacheTTL and DefaultClientSecretCacheEntries.
//
// The HMAC is a fast verifier to whoever also reads the key from the
// process's memory: enable the cache only
// where client secrets are generated with high entropy, as the ones this
// server generates are. Secrets shorter than MinCachedClientSecretLength are
// never cached, but length does not prove entropy.
func WithClientSecretCache(ttl time.Duration, maxEntries int) Option {
	return func(s *Server) { s.clientSecretCache = newClientSecretCache(ttl, maxEntries) }
}

// WithClientSecretFailureLimit bounds the bcrypt work failed client secret
// checks cause: each source (the client IP) may fail perSecond checks of one
// client's secret a second, burst at once; past that, its checks of that
// client's secrets that are not cached are refused with 429 until the budget
// refills. Zero values take
// DefaultClientSecretFailureRate and DefaultClientSecretFailureBurst. Behind a
// proxy, set TrustProxy so sources are the clients, not the proxy.
func WithClientSecretFailureLimit(perSecond float64, burst int) Option {
	return func(s *Server) { s.clientSecretFailures = newClientSecretFailures(perSecond, burst) }
}

// WithClientRegistrationRateLimiter sets the time-windowed rate limiter
// for /oauth/register. Prevents resource exhaustion via repeated
// registration / deletion cycles.
func WithClientRegistrationRateLimiter(rl *security.ClientRegistrationRateLimiter) Option {
	return func(s *Server) { s.ClientRegistrationRateLimiter = rl }
}

// WithMetadataFetchRateLimiter sets the per-domain rate limiter for
// Client ID Metadata Document fetches. Prevents abuse via repeated
// metadata fetches from many distinct URLs.
func WithMetadataFetchRateLimiter(rl *security.RateLimiter) Option {
	return func(s *Server) { s.metadataFetchRateLimiter = rl }
}

// WithSessionCreationHandler registers a callback that fires synchronously
// when a new token family is created during authorization-code exchange.
// The handler is only invoked when the token store implements
// storage.RefreshTokenFamilyStore; a startup warning is logged if the
// configured store does not support families.
func WithSessionCreationHandler(handler SessionCreationHandler) Option {
	return func(s *Server) {
		s.sessionCreationHandler = handler
		if handler == nil {
			return
		}
		if _, ok := s.tokenStore.(storage.RefreshTokenFamilyStore); !ok {
			s.Logger.Warn("SessionCreationHandler registered but token store does not support refresh token families -- handler will never fire")
		}
	}
}

// WithSessionRevocationHandler registers a callback that fires when a
// token family is revoked (e.g. on logout or reuse detection). Lets
// consumers clean up per-session state keyed on the family ID.
func WithSessionRevocationHandler(handler SessionRevocationHandler) Option {
	return func(s *Server) { s.sessionRevocationHandler = handler }
}

// WithTokenRefreshHandler registers a callback that fires after a
// provider token is refreshed. Two entry points reach it, and they differ
// on the id_token: the validation path (proactively near expiry or
// reactively on an expired token) fires for any refreshed provider token,
// while [Server.RefreshSessionProvider] fires only when the refreshed
// token carries an id_token. Neither fires on the client refresh-token
// grant (RefreshAccessToken / [Server.RefreshSession]).
//
// Both entry points give the handler a non-empty userID and familyID. The
// validation path resolves them from the access token's metadata and drops
// the event when either is missing, so a store that does not implement
// storage.TokenMetadataGetter (a startup warning is logged for it) never
// reaches the handler from there. RefreshSessionProvider takes them from
// the family record and fails the call when the record carries no user ID.
func WithTokenRefreshHandler(handler TokenRefreshHandler) Option {
	return func(s *Server) {
		s.tokenRefreshHandler = handler
		if handler == nil {
			return
		}
		if _, ok := s.tokenStore.(storage.TokenMetadataGetter); !ok {
			s.Logger.Warn("TokenRefreshHandler registered but token store does not support TokenMetadataGetter -- the handler will not fire from the token-validation path, which cannot attribute a refresh without token metadata")
		}
	}
}

// WithTrustedAudiences sets the client IDs whose upstream ID tokens are
// accepted as forwarded identities (see Config.TrustedAudiences).
//
// Equivalent to setting Config.TrustedAudiences; provided as a functional
// option for symmetry with WithTrustedIssuers. If both are used, the option
// takes precedence over the Config field.
//
// Empty slice is a no-op.
func WithTrustedAudiences(audiences []string) Option {
	return func(s *Server) {
		if len(audiences) == 0 {
			return
		}
		s.Config.TrustedAudiences = audiences
	}
}

// WithTrustedIssuers configures JWT validation for token exchange and resource
// access. Both check the issuer's AllowedAudiences and AllowedClaims; resource
// bearers also pass the typ check, and must name the resource identifier in aud
// under Config.RequireResourceAccessTokens.
// Invalid issuer configuration makes the server constructor return an error.
func WithTrustedIssuers(issuers []TrustedIssuer) Option {
	return func(s *Server) {
		if len(issuers) == 0 {
			return
		}
		logTrustedIssuerPrivateIPDeprecations(issuers, s.Logger)
		logTrustedIssuerIdPDeprecations(issuers, s.Logger)
		validator, err := NewOIDCValidator(issuers)
		if err != nil {
			s.initializationError = fmt.Errorf("trusted issuers: %w", err)
			return
		}
		if s.subjectValidators == nil {
			s.subjectValidators = make(map[string]SubjectTokenValidator)
		}
		s.subjectValidators[SubjectTokenTypeIDToken] = validator
		s.subjectValidators[SubjectTokenTypeAccessToken] = validator
		s.subjectValidators[SubjectTokenTypeJWT] = validator
		s.trustedIssuerValidator = validator
	}
}

// WithExchanger enables the brokered RFC 8693 token-exchange flow. When a
// client sends an `audience` parameter with the token-exchange grant, the
// server validates the subject token, enforces the per-client audience
// allowlist (Config.TokenExchangeClientAudiences), and delegates the
// downstream exchange to e. The host owns the audience→downstream-issuer
// mapping; mcp-oauth owns validation, policy, and audit.
//
// Without this option, requests carrying an audience parameter are rejected
// with invalid_target.
func WithExchanger(e Exchanger) Option {
	return func(s *Server) { s.exchanger = e }
}

// WithSubjectTokenValidator registers a custom SubjectTokenValidator for the
// given subject_token_type URN. Use this to register a custom validator
// alongside or instead of OIDCValidator.
func WithSubjectTokenValidator(tokenType string, v SubjectTokenValidator) Option {
	return func(s *Server) {
		if s.subjectValidators == nil {
			s.subjectValidators = make(map[string]SubjectTokenValidator)
		}
		s.subjectValidators[tokenType] = v
	}
}

// WithDPoPReplayCache sets the DPoP proof replay cache. When set, the server
// uses this cache to detect replayed DPoP proofs across requests. When not
// set, each request creates a transient in-memory cache with no cross-request
// replay protection — use NewMemoryDPoPReplayCache() for single-process
// deployments, or a Valkey-backed implementation for multi-instance deployments.
func WithDPoPReplayCache(cache DPoPReplayCache) Option {
	return func(s *Server) {
		s.dpopReplayCache = cache
	}
}

// WithDPoPNonceProvider enables RFC 9449 §8 nonce enforcement. When set,
// [ValidateDPoPProof] requires every DPoP proof to carry a currently-valid
// server-issued nonce; proofs without one are rejected with [ErrDPoPNonceInvalid].
// Pass [NewHMACNonceProvider] for a stateless HMAC-based implementation.
func WithDPoPNonceProvider(provider DPoPNonceProvider) Option {
	return func(s *Server) {
		s.dpopNonceProvider = provider
	}
}

// WithTrustedProxyCIDRs registers the CIDRs from which X-Forwarded-Proto and
// X-Forwarded-Host headers are trusted for DPoP htu URL reconstruction. Required
// when the server runs behind agw, Envoy, or any reverse proxy that terminates TLS.
// Leave unset (or pass nil) when the server is directly exposed.
func WithTrustedProxyCIDRs(cidrs []*net.IPNet) Option {
	return func(s *Server) {
		s.trustedProxyCIDRs = cidrs
	}
}

// WithInstrumentation installs an OpenTelemetry pipeline on the server.
// Build the *instrumentation.Instrumentation with instrumentation.New and
// pass it here. The same instance should be passed to the storage constructor
// (memory.WithInstrumentation / valkey.WithInstrumentation) so both the
// server and the store share one pipeline.
func WithInstrumentation(inst *instrumentation.Instrumentation) Option {
	return func(s *Server) {
		s.Instrumentation = inst
		if inst == nil {
			return
		}
		s.tracer = inst.Tracer("server")
	}
}
