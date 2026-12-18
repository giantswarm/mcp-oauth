package thirdparty

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"time"

	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/internal/helpers"
	"github.com/giantswarm/mcp-oauth/internal/refresh"
	"github.com/giantswarm/mcp-oauth/providers"
	"github.com/giantswarm/mcp-oauth/providers/oidc"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/thirdparty/internal/grantaudit"
)

// ClientRegistration identifies this server's OAuth client at a third-party authorization server.
type ClientRegistration struct {
	// Name is the configuration name used in GrantKey.Client and in the
	// connect flow's URLs, unique per authorization server. When the provider
	// reports its client_id (providers.OAuthClientProvider), a grant is bound
	// to the client_id it was issued to: after a change of client_id under
	// the same name, the grant is deleted and the owner is asked to authorize
	// again. Use a new name when the authorization server changes, or when
	// the client_id changes and the provider does not report it.
	Name string
	// Provider must identify the third-party account via ValidateToken at an
	// endpoint intended to receive the issued access token.
	Provider providers.Provider
	// DisplayName names the third party to people, such as "GitHub", for
	// example on the connect pages.
	DisplayName string
	// Issuer is the authorization server's issuer identifier its
	// authorization responses carry (RFC 9207).
	//
	// Deprecated: the provider reports its authorization server's metadata
	// through providers.AuthorizationServerMetadataProvider, as
	// providers/github does. Set, it takes the place of that metadata, as an
	// authorization server that returns iss.
	Issuer string
}

// AuthorizationServerMetadata returns the metadata (RFC 8414) of the
// authorization server the registration's provider sends requests to.
func (r ClientRegistration) AuthorizationServerMetadata() oidc.DiscoveryDocument {
	if r.Issuer != "" {
		return oidc.DiscoveryDocument{Issuer: r.Issuer, AuthorizationResponseIssParameterSupported: true}
	}
	return providers.AuthorizationServerMetadataOf(r.Provider)
}

// GrantsConfig configures the grant lifecycle for one server.
type GrantsConfig struct {
	Store               GrantStore
	KeyRing             security.KeyRing
	ClientRegistrations []ClientRegistration
	Auditor             *security.Auditor

	// ConnectURL builds the server's HTTPS connect URL for a verified owner.
	// Opening the URL must require the browser to prove that same identity:
	// package thirdparty/connect serves such a flow, and its URL method
	// builds the links.
	ConnectURL func(GrantKey) (string, error)
}

// Grants manages the credentials issued under third-party grants.
type Grants struct {
	providersByRegistration map[string]providers.Provider
	clientIDs               map[string]string
	records                 grantRepository
	registrations           map[string]ClientRegistration
	coordinator             *refresh.Coordinator[grantKey, grantRecord]
	connectURL              func(GrantKey) (string, error)
}

// NewGrants returns a grant manager over the supplied store and grant key ring.
func NewGrants(config GrantsConfig) (*Grants, error) {
	if config.Store == nil || config.KeyRing == nil || config.ConnectURL == nil || len(config.ClientRegistrations) == 0 {
		return nil, errors.New("thirdparty: a store, key ring, connect URL builder and client registrations are required")
	}
	if _, err := config.KeyRing.AEAD(config.KeyRing.ActiveKID()); err != nil {
		return nil, fmt.Errorf("thirdparty: grant key ring has no active key: %w", err)
	}
	grants := &Grants{
		providersByRegistration: make(map[string]providers.Provider, len(config.ClientRegistrations)),
		registrations:           make(map[string]ClientRegistration, len(config.ClientRegistrations)),
		clientIDs:               make(map[string]string, len(config.ClientRegistrations)),
		records:                 grantRepository{store: config.Store, ring: config.KeyRing, auditor: config.Auditor},
		connectURL:              config.ConnectURL,
	}
	for _, registration := range config.ClientRegistrations {
		if registration.Name == "" || registration.Provider == nil {
			return nil, errors.New("thirdparty: client registration name and provider are required")
		}
		if _, exists := grants.providersByRegistration[registration.Name]; exists {
			return nil, fmt.Errorf("thirdparty: duplicate client registration %q", registration.Name)
		}
		grants.providersByRegistration[registration.Name] = registration.Provider
		grants.registrations[registration.Name] = registration
		grants.clientIDs[registration.Name] = providers.OAuthClientIDOf(registration.Provider)
	}
	coordinator, err := refresh.New(refresh.Config[grantKey, grantRecord]{
		Store:   grants.records,
		Locker:  grants.records,
		Refresh: grants.refreshAccessToken,
		IsRetryableWriteError: func(err error) bool {
			var writeError *grantWriteError
			return errors.As(err, &writeError) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
		},
		Usable: func(stored, _ grantRecord) bool {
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
	ConnectURL string
}

func (*AuthorizationRequiredError) Error() string { return "thirdparty: authorization required" }

// Token returns access credentials for a verified owner and registered client.
// The returned token contains only the access token, its type and expiry.
func (g *Grants) Token(ctx context.Context, key GrantKey) (*oauth2.Token, error) {
	if _, err := g.provider(key); err != nil {
		return nil, err
	}
	for {
		record, err := g.usableGrant(ctx, grantKey(key))
		switch {
		case err == nil:
			token := record.credentials.Token
			return &oauth2.Token{AccessToken: token.AccessToken, TokenType: token.TokenType, Expiry: token.Expiry}, nil
		case errors.Is(err, refresh.ErrVersionConflict):
			continue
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
func (g *Grants) ExchangeCode(ctx context.Context, key GrantKey, code, codeVerifier string) error {
	provider, err := g.provider(key)
	if err != nil {
		return err
	}
	if code == "" {
		return errors.New("thirdparty: authorization code is required")
	}
	if err := helpers.ValidatePKCEStringFormat("code_verifier", codeVerifier); err != nil {
		return fmt.Errorf("thirdparty: %w", err)
	}
	var previousAccountID string
	current, err := g.coordinator.UpdateOnce(ctx, grantKey(key), func(ctx context.Context, previous grantRecord, _ bool) (grantRecord, error) {
		credentials, err := exchangeGrantCredentials(ctx, provider, code, codeVerifier)
		if err != nil {
			return grantRecord{}, err
		}
		credentials.ClientID = g.clientIDs[key.Client]
		previousAccountID = previous.credentials.AccountID
		return g.records.seal(grantKey(key), credentials)
	})
	if err != nil {
		return err
	}
	if previousAccountID == "" {
		g.audit(ctx, "grant_created", key)
	} else {
		g.audit(ctx, "grant_replaced", key)
		if previousAccountID != current.credentials.AccountID {
			g.audit(ctx, "account_changed", key)
		}
	}
	return nil
}

// Registration returns the client registration named name.
func (g *Grants) Registration(name string) (ClientRegistration, bool) {
	registration, ok := g.registrations[name]
	return registration, ok
}

// Revoke ends the grant of a verified owner and registered client: it asks the
// third-party authorization server to revoke the grant, then deletes the
// stored credentials. A provider that can revoke the whole grant, such as
// GitHub's RevokeGrant, does so, with an expired access token refreshed first
// since the grant is named by a valid one. Any other provider is sent the
// refresh token, whose revocation also invalidates the access tokens of the
// same grant (RFC 7009 section 2.1), or the access token when there is no
// refresh token. A grant that is already gone is not an error. The
// credentials stay stored when the provider refuses or cannot be reached, so
// the call can be retried.
func (g *Grants) Revoke(ctx context.Context, key GrantKey) error {
	provider, err := g.provider(key)
	if err != nil {
		return err
	}
	revoker, revokesGrant := provider.(grantRevoker)
	if revokesGrant {
		switch _, err := g.usableGrant(ctx, grantKey(key)); {
		case err == nil, errors.Is(err, errGrantHasNoRefreshToken), errors.Is(err, refresh.ErrVersionConflict):
		case errors.Is(err, ErrGrantNotFound):
			return nil
		default:
			return err
		}
	}
	revoked := false
	err = g.coordinator.Delete(ctx, grantKey(key), func(ctx context.Context, stored grantRecord) error {
		if g.issuedToAnotherClient(grantKey(key), stored) {
			return nil
		}
		revoked = true
		token := stored.credentials.Token
		var revokeErr error
		switch {
		case revokesGrant:
			revokeErr = revoker.RevokeGrant(ctx, token.AccessToken)
		case token.RefreshToken != "":
			revokeErr = provider.RevokeToken(ctx, token.RefreshToken)
		default:
			revokeErr = provider.RevokeToken(ctx, token.AccessToken)
		}
		if revokeErr != nil {
			return &operationError{"revoke grant", revokeErr}
		}
		return nil
	})
	switch {
	case err == nil:
		if revoked {
			g.audit(ctx, "grant_revoked", key)
		}
		return nil
	case errors.Is(err, refresh.ErrEntryNotFound), errors.Is(err, ErrGrantNotFound):
		return nil
	default:
		return err
	}
}

// DeleteInvalid deletes the grant of a verified owner and registered client
// whose access token the third-party resource server answered with
// invalid_token (RFC 6750 section 3.1: expired, revoked, malformed or
// invalid), so the next Token asks for authorization again. It deletes only
// while the stored grant still holds accessToken: a grant refreshed or
// replaced since is kept, and deleted reports false. It does not call the
// provider, which needs a valid token to revoke the grant: use Revoke to end
// a grant that still works.
func (g *Grants) DeleteInvalid(ctx context.Context, key GrantKey, accessToken string) (deleted bool, err error) {
	if _, err := g.provider(key); err != nil {
		return false, err
	}
	if accessToken == "" {
		return false, errors.New("thirdparty: the invalid access token is required")
	}
	stored, version, err := g.records.Load(ctx, grantKey(key))
	if err != nil || version == "" {
		return false, err
	}
	if subtle.ConstantTimeCompare([]byte(stored.credentials.Token.AccessToken), []byte(accessToken)) != 1 {
		return false, nil
	}
	deleted, err = g.records.CompareAndDelete(ctx, grantKey(key), version)
	if deleted {
		g.audit(ctx, "grant_deleted", key)
	}
	return deleted, err
}

// TokenRejected is the answer to the third-party resource server refusing
// accessToken of a verified owner and registered client with invalid_token
// (RFC 6750 section 3.1). It deletes the grant while it still holds
// accessToken, as DeleteInvalid does, and returns an
// *AuthorizationRequiredError with a new connect URL, so the caller asks the
// owner to authorize this server again. A grant refreshed or replaced since is
// kept: the owner is still asked, since the refused call does not retry.
func (g *Grants) TokenRejected(ctx context.Context, key GrantKey, accessToken string) error {
	if _, err := g.DeleteInvalid(ctx, key, accessToken); err != nil {
		return err
	}
	return g.authorizationRequired(key)
}

// grantRevoker is a provider that can revoke a whole grant, not only one
// token, such as providers/github.
type grantRevoker interface {
	RevokeGrant(ctx context.Context, accessToken string) error
}

func exchangeGrantCredentials(ctx context.Context, provider providers.Provider, code, codeVerifier string) (grantCredentials, error) {
	token, err := provider.ExchangeCode(ctx, code, codeVerifier)
	if err != nil {
		return grantCredentials{}, &operationError{"exchange authorization code", err}
	}
	if !token.Valid() {
		return grantCredentials{}, errors.New("thirdparty: provider returned no usable access token")
	}
	account, err := provider.ValidateToken(ctx, token.AccessToken)
	if err != nil {
		return grantCredentials{}, &operationError{"identify third-party account", err}
	}
	if account == nil || account.ID == "" {
		return grantCredentials{}, errors.New("thirdparty: provider returned no account identifier")
	}
	return grantCredentials{AccountID: account.ID, Token: *token}, nil
}

// issuedToAnotherClient reports whether record was issued to a client_id
// other than the one the registration's provider uses now. A record or
// provider without a client_id is not compared.
func (g *Grants) issuedToAnotherClient(key grantKey, record grantRecord) bool {
	current := g.clientIDs[key.Client]
	return current != "" && record.credentials.ClientID != "" && record.credentials.ClientID != current
}

func (g *Grants) usableGrant(ctx context.Context, key grantKey) (grantRecord, error) {
	record, version, err := g.records.Load(ctx, key)
	if err != nil {
		return grantRecord{}, err
	}
	if version == "" {
		return grantRecord{}, ErrGrantNotFound
	}
	if g.issuedToAnotherClient(key, record) {
		deleted, err := g.records.CompareAndDelete(ctx, key, version)
		if err != nil {
			return grantRecord{}, err
		}
		if !deleted {
			return grantRecord{}, refresh.ErrVersionConflict
		}
		g.audit(ctx, "grant_client_changed", GrantKey(key))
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

func (g *Grants) refreshAccessToken(ctx context.Context, key grantKey, stored grantRecord) (grantRecord, error) {
	credentials := stored.credentials
	if credentials.Token.RefreshToken == "" {
		return grantRecord{}, errGrantHasNoRefreshToken
	}
	token, err := g.providersByRegistration[key.Client].RefreshToken(ctx, credentials.Token.RefreshToken)
	if err != nil {
		g.audit(ctx, "grant_token_refresh_failed", GrantKey(key))
		if errors.Is(err, providers.ErrRefreshTokenRejected) {
			deleted, deleteErr := g.records.CompareAndDelete(ctx, key, string(stored.sealed))
			if deleteErr != nil {
				return grantRecord{}, deleteErr
			}
			if !deleted {
				return grantRecord{}, refresh.ErrVersionConflict
			}
			g.audit(ctx, "grant_deleted", GrantKey(key))
			return grantRecord{}, ErrGrantNotFound
		}
		return grantRecord{}, &operationError{"refresh access token", err}
	}
	if !token.Valid() {
		g.audit(ctx, "grant_token_refresh_failed", GrantKey(key))
		return grantRecord{}, errors.New("thirdparty: provider returned no usable refreshed token")
	}
	previousRefreshToken := credentials.Token.RefreshToken
	credentials.Token = *token
	credentials.ClientID = g.clientIDs[key.Client]
	if credentials.Token.RefreshToken == "" {
		credentials.Token.RefreshToken = previousRefreshToken
	}
	record, err := g.records.seal(key, credentials)
	record.refreshed = err == nil
	return record, err
}

type operationError struct {
	operation string
	err       error
}

func (e *operationError) Error() string { return "thirdparty: failed to " + e.operation }
func (e *operationError) Unwrap() error { return e.err }

func (g *Grants) provider(key GrantKey) (providers.Provider, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}
	provider, ok := g.providersByRegistration[key.Client]
	if !ok {
		return nil, errors.New("thirdparty: unknown client registration")
	}
	return provider, nil
}

func (g *Grants) authorizationRequired(key GrantKey) error {
	connectURL, err := g.connectURL(key)
	if err != nil {
		return &operationError{"build connect URL", err}
	}
	parsed, err := url.Parse(connectURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("thirdparty: invalid HTTPS connect URL")
	}
	return &AuthorizationRequiredError{ConnectURL: connectURL}
}

func (g *Grants) audit(ctx context.Context, event string, key GrantKey) {
	grantaudit.Log(ctx, g.records.auditor, event, key.Owner, key.Client)
}
