package thirdparty

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/refresh"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/security"
)

var (
	// ErrGrantRevocationUnsupported indicates the provider cannot revoke an app authorization.
	ErrGrantRevocationUnsupported = errors.New("thirdparty: provider does not support grant revocation")
	// ErrGrantRevocationUnconfirmed indicates that the provider did not confirm revocation.
	ErrGrantRevocationUnconfirmed = errors.New("thirdparty: grant revocation unconfirmed")
	// ErrGrantCleanupFailed indicates that the provider confirmed revocation but local cleanup failed.
	ErrGrantCleanupFailed = errors.New("thirdparty: grant revoked at provider but local cleanup failed")
)

// Client is this server's OAuth client registration at a third-party authorization server.
type Client struct {
	Name     string
	Provider providers.Provider
}

// GrantsConfig configures the grant lifecycle for one server.
type GrantsConfig struct {
	Store   GrantStore
	KeyRing security.KeyRing
	Clients []Client
	Auditor *security.Auditor

	// AuthorizationURL builds the server's HTTPS connect URL for a verified owner.
	// Opening the URL must require the browser to prove that same identity.
	AuthorizationURL func(GrantKey) (string, error)
}

// Grants manages the credentials issued under third-party grants.
type Grants struct {
	clients          map[string]providers.Provider
	records          grantRepository
	coordinator      *refresh.Coordinator[grantKey, grantRecord]
	authorizationURL func(GrantKey) (string, error)
}

// NewGrants returns a grant manager over the supplied store and grant key ring.
func NewGrants(config GrantsConfig) (*Grants, error) {
	if config.Store == nil || config.KeyRing == nil || config.AuthorizationURL == nil || len(config.Clients) == 0 {
		return nil, errors.New("thirdparty: a store, key ring, authorization URL and clients are required")
	}
	if _, err := config.KeyRing.AEAD(config.KeyRing.ActiveKID()); err != nil {
		return nil, fmt.Errorf("thirdparty: grant key ring has no active key: %w", err)
	}
	grants := &Grants{
		clients:          make(map[string]providers.Provider, len(config.Clients)),
		records:          grantRepository{store: config.Store, ring: config.KeyRing, auditor: config.Auditor},
		authorizationURL: config.AuthorizationURL,
	}
	for _, client := range config.Clients {
		if client.Name == "" || client.Provider == nil {
			return nil, errors.New("thirdparty: client name and provider are required")
		}
		if _, exists := grants.clients[client.Name]; exists {
			return nil, fmt.Errorf("thirdparty: duplicate client %q", client.Name)
		}
		grants.clients[client.Name] = client.Provider
	}
	coordinator, err := refresh.New(refresh.Config[grantKey, grantRecord]{
		Store:   grants.records,
		Locker:  grants.records,
		Refresh: grants.refreshGrant,
		IsRetryableWriteError: func(err error) bool {
			var writeError *grantWriteError
			return errors.As(err, &writeError) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
		},
		Usable: func(_ grantKey, stored, _ grantRecord) bool {
			return stored.credentials.Token.Valid()
		},
		WaitTimeout:  10 * time.Second,
		LockTTL:      25 * time.Second,
		PollInterval: 25 * time.Millisecond,
	})
	if err != nil {
		return nil, err
	}
	grants.coordinator = coordinator
	return grants, nil
}

// AuthorizationRequiredError asks the verified resource owner to authorize this server.
type AuthorizationRequiredError struct {
	AuthorizationURL string
}

func (*AuthorizationRequiredError) Error() string { return "thirdparty: authorization required" }

// Token returns access credentials for a verified owner and registered client.
// The refresh token stays in the grant store.
func (g *Grants) Token(ctx context.Context, key GrantKey) (*oauth2.Token, error) {
	if _, err := g.provider(key); err != nil {
		return nil, err
	}
	for {
		record, err := g.usableGrant(ctx, grantKey(key))
		var rejected *rejectedGrantError
		switch {
		case err == nil:
			token := record.credentials.Token
			token.RefreshToken = ""
			return &token, nil
		case errors.As(err, &rejected):
			deleted, deleteErr := g.records.store.CompareAndDelete(ctx, key, rejected.sealed)
			if deleteErr != nil {
				return nil, deleteErr
			}
			if !deleted {
				continue
			}
			g.audit(ctx, "grant_deleted", key)
			return nil, g.authorizationRequired(key)
		case errors.Is(err, ErrGrantNotFound), errors.Is(err, errGrantHasNoRefreshToken):
			return nil, g.authorizationRequired(key)
		default:
			return nil, err
		}
	}
}

// TokenSource returns an oauth2.TokenSource scoped to ctx and key.
func (g *Grants) TokenSource(ctx context.Context, key GrantKey) oauth2.TokenSource {
	return grantTokenSource{grants: g, ctx: ctx, key: key}
}

type grantTokenSource struct {
	grants *Grants
	ctx    context.Context
	key    GrantKey
}

func (s grantTokenSource) Token() (*oauth2.Token, error) {
	return s.grants.Token(s.ctx, s.key)
}

// ExchangeCode saves the credentials issued after a third-party authorization.
// The caller must verify the browser's identity against key.Owner and validate
// the authorization response's state before calling it with its S256 verifier.
func (g *Grants) ExchangeCode(ctx context.Context, key GrantKey, code, verifier string) error {
	provider, err := g.provider(key)
	if err != nil {
		return err
	}
	if code == "" {
		return errors.New("thirdparty: authorization code is required")
	}
	if err := helpers.ValidatePKCEStringFormat("code_verifier", verifier); err != nil {
		return fmt.Errorf("thirdparty: %w", err)
	}
	var accountChanged bool
	_, err = g.coordinator.Replace(ctx, grantKey(key), func(ctx context.Context, previous grantRecord, found bool) (grantRecord, error) {
		token, err := provider.ExchangeCode(ctx, code, verifier)
		if err != nil {
			return grantRecord{}, &providerError{"exchange authorization code", err}
		}
		if !token.Valid() {
			return grantRecord{}, errors.New("thirdparty: provider returned no usable access token")
		}
		account, err := provider.ValidateToken(ctx, token.AccessToken)
		if err != nil {
			return grantRecord{}, &providerError{"identify third-party account", err}
		}
		if account == nil || account.ID == "" {
			return grantRecord{}, errors.New("thirdparty: provider returned no account identifier")
		}
		accountChanged = found && previous.credentials.AccountID != account.ID
		return g.records.seal(grantKey(key), grantCredentials{AccountID: account.ID, Token: *token})
	})
	if err == nil {
		g.audit(ctx, "grant_created", key)
		if accountChanged {
			g.audit(ctx, "account_changed", key)
		}
	}
	return err
}

type grantRevoker interface {
	RevokeGrant(context.Context, string) error
}

// Revoke revokes the app authorization at the provider and then removes the
// local credentials. A missing record reports ErrGrantNotFound.
func (g *Grants) Revoke(ctx context.Context, key GrantKey) error {
	provider, err := g.provider(key)
	if err != nil {
		return err
	}
	revoker, ok := provider.(grantRevoker)
	if !ok {
		return ErrGrantRevocationUnsupported
	}
	if _, err := g.usableGrant(ctx, grantKey(key)); err != nil {
		if errors.Is(err, ErrGrantNotFound) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrGrantRevocationUnconfirmed, err)
	}
	var confirmed bool
	err = g.coordinator.Delete(ctx, grantKey(key), func(ctx context.Context, record grantRecord) error {
		token := record.credentials.Token
		if !token.Valid() {
			return errors.New("thirdparty: current grant has no usable access token")
		}
		if err := revoker.RevokeGrant(ctx, token.AccessToken); err != nil {
			return &providerError{"revoke grant", err}
		}
		confirmed = true
		return nil
	})
	switch {
	case err != nil && confirmed:
		return fmt.Errorf("%w: %w", ErrGrantCleanupFailed, err)
	case err != nil:
		return fmt.Errorf("%w: %w", ErrGrantRevocationUnconfirmed, err)
	case !confirmed:
		return ErrGrantNotFound
	default:
		g.audit(ctx, "grant_deleted", key)
		return nil
	}
}

func (g *Grants) usableGrant(ctx context.Context, key grantKey) (grantRecord, error) {
	record, version, err := g.records.Load(ctx, key)
	if err != nil {
		return grantRecord{}, err
	}
	if version == "" {
		return grantRecord{}, ErrGrantNotFound
	}
	if record.credentials.Token.Valid() {
		return record, nil
	}
	record, err = g.coordinator.Token(ctx, key, record)
	if errors.Is(err, refresh.ErrEntryNotFound) {
		return grantRecord{}, ErrGrantNotFound
	}
	if err == nil && !record.credentials.Token.Valid() {
		return grantRecord{}, errors.New("thirdparty: current grant has no usable access token")
	}
	return record, err
}

var errGrantHasNoRefreshToken = errors.New("thirdparty: expired grant has no refresh token")

func (g *Grants) refreshGrant(ctx context.Context, key grantKey, stored grantRecord) (grantRecord, error) {
	credentials := stored.credentials
	if credentials.Token.RefreshToken == "" {
		return grantRecord{}, errGrantHasNoRefreshToken
	}
	token, err := g.clients[key.Client].RefreshToken(ctx, credentials.Token.RefreshToken)
	if err != nil {
		g.audit(ctx, "grant_refresh_failed", GrantKey(key))
		if errors.Is(err, providers.ErrRefreshTokenRejected) {
			return grantRecord{}, &rejectedGrantError{sealed: stored.sealed}
		}
		return grantRecord{}, &providerError{"refresh grant", err}
	}
	if !token.Valid() {
		g.audit(ctx, "grant_refresh_failed", GrantKey(key))
		return grantRecord{}, errors.New("thirdparty: provider returned no usable refreshed token")
	}
	previousRefreshToken := credentials.Token.RefreshToken
	credentials.Token = *token
	if credentials.Token.RefreshToken == "" {
		credentials.Token.RefreshToken = previousRefreshToken
	}
	record, err := g.records.seal(key, credentials)
	record.refreshed = err == nil
	return record, err
}

type rejectedGrantError struct{ sealed []byte }

func (*rejectedGrantError) Error() string { return providers.ErrRefreshTokenRejected.Error() }
func (*rejectedGrantError) Unwrap() error { return providers.ErrRefreshTokenRejected }

type providerError struct {
	operation string
	err       error
}

func (e *providerError) Error() string { return "thirdparty: failed to " + e.operation }
func (e *providerError) Unwrap() error { return e.err }

func (g *Grants) provider(key GrantKey) (providers.Provider, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}
	provider, ok := g.clients[key.Client]
	if !ok {
		return nil, errors.New("thirdparty: unknown client")
	}
	return provider, nil
}

func (g *Grants) authorizationRequired(key GrantKey) error {
	connectURL, err := g.authorizationURL(key)
	if err != nil {
		return &providerError{"build authorization URL", err}
	}
	parsed, err := url.Parse(connectURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("thirdparty: invalid HTTPS authorization URL")
	}
	return &AuthorizationRequiredError{AuthorizationURL: connectURL}
}

func (g *Grants) audit(ctx context.Context, event string, key GrantKey) {
	auditGrant(ctx, g.records.auditor, event, key)
}

func auditGrant(ctx context.Context, auditor *security.Auditor, event string, key GrantKey) {
	if auditor != nil {
		auditor.LogEvent(ctx, security.Event{
			Type: event, UserID: helpers.EncodeStringTuple(key.Owner.Issuer, key.Owner.Subject), ClientID: key.Client,
		})
	}
}
