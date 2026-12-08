package server

import (
	"context"
	"errors"
	"net/url"

	"github.com/giantswarm/mcp-oauth/providers"
)

// ErrNoSubjectIdentifier reports a caller this server cannot name as an
// account at an issuer.
var ErrNoSubjectIdentifier = errors.New("no subject identifier for this caller")

// SubjectIdentifier names the account behind a validated caller at the issuer
// that assigned its subject: the provider for a token this server issued,
// since such a token carries the provider's subject, and the token's own
// issuer for a forwarded or trusted issuer's token. The SubjectClaim-mapped
// Username is not used. A self-issued JWT access token is refused: its subject
// is the one this server put in it, which may be a mapped name.
func (s *Server) SubjectIdentifier(user *providers.UserInfo) (providers.SubjectIdentifier, error) {
	if user == nil || user.ID == "" {
		return providers.SubjectIdentifier{}, ErrNoSubjectIdentifier
	}
	issuer := user.Issuer
	switch user.TokenSource {
	case providers.TokenSourceOAuth:
		issuer = providers.IssuerOf(s.provider)
	case providers.TokenSourceJWT:
		return providers.SubjectIdentifier{}, ErrNoSubjectIdentifier
	}
	if issuer == "" {
		return providers.SubjectIdentifier{}, ErrNoSubjectIdentifier
	}
	return providers.SubjectIdentifier{Issuer: issuer, Subject: user.ID}, nil
}

// ExchangeIdentity is ExchangeIdentityCode naming the account that signed in
// at the provider, the same SubjectIdentifier a token of that account names.
func (s *Server) ExchangeIdentity(ctx context.Context, code string, returnURL *url.URL, codeVerifier string) (providers.SubjectIdentifier, error) {
	issuer := providers.IssuerOf(s.provider)
	if issuer == "" {
		return providers.SubjectIdentifier{}, ErrNoSubjectIdentifier
	}
	subject, err := s.ExchangeIdentityCode(ctx, code, returnURL, codeVerifier)
	if err != nil {
		return providers.SubjectIdentifier{}, err
	}
	return providers.SubjectIdentifier{Issuer: issuer, Subject: subject}, nil
}

// RedeemIdentity is the former name of ExchangeIdentity.
//
// Deprecated: Use ExchangeIdentity. This method will be removed in a future
// major version.
func (s *Server) RedeemIdentity(ctx context.Context, code string, returnURL *url.URL, codeVerifier string) (providers.SubjectIdentifier, error) {
	return s.ExchangeIdentity(ctx, code, returnURL, codeVerifier)
}
