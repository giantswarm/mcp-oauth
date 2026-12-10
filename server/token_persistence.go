package server

import (
	"context"

	"github.com/giantswarm/mcp-oauth/storage"
)

// discardTokenPair removes staged credentials without revoking the shared
// provider grant or the session's existing token family.
func (s *Server) discardTokenPair(ctx context.Context, accessToken, refreshToken string) {
	cleanupContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), storage.DefaultOperationTimeout)
	defer cancel()
	for _, tokenID := range []string{accessToken, refreshToken} {
		if tokenID == "" {
			continue
		}
		if store, unified := s.userProviderTokenStore(); unified {
			if err := store.DeleteProviderTokenRef(cleanupContext, tokenID); err != nil {
				s.Logger.Warn("Failed to discard provider token reference", logKeyError, err)
			}
		}
		if err := s.tokenStore.DeleteToken(cleanupContext, tokenID); err != nil {
			s.Logger.Warn("Failed to discard token mapping", logKeyError, err)
		}
	}
	if refreshToken != "" {
		if err := s.tokenStore.DeleteRefreshToken(cleanupContext, refreshToken); err != nil {
			s.Logger.Warn("Failed to discard refresh token", logKeyError, err)
		}
	}
}
