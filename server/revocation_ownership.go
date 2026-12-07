package server

import (
	"context"

	"github.com/giantswarm/mcp-oauth/storage"
)

// GetRevocationClient resolves client metadata to determine whether revocation
// requires client authentication (RFC 7009 section 2.1).
func (s *Server) GetRevocationClient(ctx context.Context, clientID string) (*storage.Client, error) {
	return s.GetClient(ctx, clientID)
}

func (s *Server) revocationTokenOwner(ctx context.Context, token string) (string, *storage.RefreshTokenFamilyMetadata, error) {
	family, err := s.lookupRefreshTokenFamily(ctx, token)
	if err != nil {
		return "", nil, err
	}
	if family != nil {
		return family.ClientID, family, nil
	}
	getter, ok := s.tokenStore.(storage.TokenMetadataGetter)
	if !ok {
		return "", nil, nil
	}
	metadata, err := getter.GetTokenMetadata(token)
	if storage.IsNotFoundError(err) || storage.IsExpiredError(err) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	if metadata == nil {
		return "", nil, nil
	}
	return metadata.ClientID, nil, nil
}
