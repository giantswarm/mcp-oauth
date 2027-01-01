package thirdparty

import (
	"context"
	"errors"
	"time"

	"github.com/giantswarm/mcp-oauth/providers"
)

// ErrGrantNotFound means the store has no grant record for the key.
var ErrGrantNotFound = errors.New("thirdparty: grant not found")

// ErrNoUser means the request carries no validated user.
var ErrNoUser = errors.New("thirdparty: a grant requires a validated user")

// ErrActorRefused means an actor acts for the user (RFC 8693 section 4.1
// act): a user's grant is used only for the user, never passed to an agent
// acting for them.
var ErrActorRefused = errors.New("thirdparty: a grant is not used for an actor acting for its owner")

// ErrUnverifiedCaller is ErrNoUser.
//
// Deprecated: Use ErrNoUser.
var ErrUnverifiedCaller = ErrNoUser

// ErrDelegatedCaller is ErrActorRefused.
//
// Deprecated: Use ErrActorRefused.
var ErrDelegatedCaller = ErrActorRefused

// GrantKey identifies stored credentials for a resource owner and OAuth client.
type GrantKey struct {
	// Owner is the verified issuer and subject of the account that signed in
	// to this server.
	Owner providers.SubjectIdentifier
	// Client names the server's registration at one third-party
	// authorization server. It is configuration, unique per authorization
	// server and client_id, and unrelated to the clients registered at this
	// server.
	Client string
}

// Validate reports whether every field of k is set.
func (k GrantKey) Validate() error {
	if k.Owner.Issuer == "" || k.Owner.Subject == "" {
		return errors.New("thirdparty: grant key needs the owner's issuer and subject")
	}
	if k.Client == "" {
		return errors.New("thirdparty: grant key needs a client")
	}
	return nil
}

// GrantStore keeps sealed grants for every replica of one server. It neither
// seals nor opens a grant: callers seal, and compare the exact bytes Get
// returned, never a value sealed again.
//
// A ttl of 0 keeps a grant until it is deleted, and a write with a ttl of 0
// clears the ttl an earlier write set. Apart from ErrGrantNotFound and an
// invalid key or argument, an error means the store could not be reached
// and the call may be retried. Test for a missing grant with errors.Is and
// ErrGrantNotFound: storage.IsTransientError does not know this sentinel
// and reports it as transient.
type GrantStore interface {
	// Get returns the sealed grant for key, or ErrGrantNotFound.
	Get(ctx context.Context, key GrantKey) ([]byte, error)

	// Save stores sealed for key, replacing any grant it holds.
	Save(ctx context.Context, key GrantKey, sealed []byte, ttl time.Duration) error

	// CompareAndSwap stores next for key only while key holds old. Otherwise
	// it changes nothing and returns the grant key holds, nil when it holds
	// none. A nil old inserts only when the key is absent.
	CompareAndSwap(ctx context.Context, key GrantKey, old, next []byte, ttl time.Duration) (current []byte, swapped bool, err error)

	// CompareAndDelete deletes the grant for key only while key holds
	// expected.
	CompareAndDelete(ctx context.Context, key GrantKey, expected []byte) (deleted bool, err error)

	// Delete deletes the grant for key. Deleting a missing grant is not an
	// error.
	Delete(ctx context.Context, key GrantKey) error

	// AcquireRefreshLock takes the lock for refreshing or replacing credentials.
	// It returns a value identifying this acquisition, or
	// acquired=false while another holder has it. The lock expires after
	// ttl, so a holder that stops cannot keep it.
	AcquireRefreshLock(ctx context.Context, key GrantKey, ttl time.Duration) (lockValue string, acquired bool, err error)

	// ReleaseRefreshLock releases the lock for key only while lockValue
	// holds it. Releasing a lock that expired or that another holder took
	// is not an error and leaves it alone.
	ReleaseRefreshLock(ctx context.Context, key GrantKey, lockValue string) error
}
