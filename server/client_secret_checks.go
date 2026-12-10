package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/giantswarm/mcp-oauth/storage"
)

// A client secret check is a bcrypt comparison: tens of milliseconds of CPU,
// by design. A confidential client that authenticates on every token request
// pays it every time, and a burst of such requests, or of wrong secrets, can
// exhaust a small CPU quota. The cache and the failure budget below bound that
// cost; both are off unless enabled with their Option.

// ErrClientSecretChecksLimited is the answer to a client secret check that
// was not run: its source has used its failure budget and the secret is not
// one already checked. The caller answers 429.
var ErrClientSecretChecksLimited = errors.New("client secret checks from this source are limited after repeated failures")

const (
	// DefaultClientSecretCacheTTL is how long a checked secret is accepted
	// without bcrypt, as long as the client's stored hash is unchanged.
	DefaultClientSecretCacheTTL = 5 * time.Minute
	// DefaultClientSecretCacheEntries bounds the cache.
	DefaultClientSecretCacheEntries = 1024
	// DefaultClientSecretFailureRate is the sustained rate, per second, of
	// failed secret checks a source may cause before checks it asks for that
	// are not cached are refused.
	DefaultClientSecretFailureRate = 1.0
	// DefaultClientSecretFailureBurst is the number of failed checks a source
	// may cause at once.
	DefaultClientSecretFailureBurst = 10
	// clientSecretFailureSources bounds the sources the failure budget tracks.
	clientSecretFailureSources = 10000
	// MinCachedClientSecretLength is the shortest secret the cache keeps. A
	// shorter one may be human-chosen, and its SHA-256 in memory would be
	// cheaper to brute-force than its bcrypt hash: it is checked every time.
	// Generated secrets are 43 characters (32 random bytes, base64url).
	MinCachedClientSecretLength = 32
)

// clientSecretCache remembers secrets that passed a bcrypt check. An entry is
// keyed by a SHA-256 of client ID and secret, never the secret, and holds the
// stored hash the secret matched: a hit counts only while the client's stored
// hash is still that one, so a rotated or deleted secret is not accepted from
// the cache. Only successful checks of secrets of at least
// MinCachedClientSecretLength characters are cached.
type clientSecretCache struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	now        func() time.Time
	entries    map[[sha256.Size]byte]cachedClientSecret
}

type cachedClientSecret struct {
	hash    string
	expires time.Time
}

func newClientSecretCache(ttl time.Duration, maxEntries int) *clientSecretCache {
	if ttl <= 0 {
		ttl = DefaultClientSecretCacheTTL
	}
	if maxEntries <= 0 {
		maxEntries = DefaultClientSecretCacheEntries
	}
	return &clientSecretCache{
		ttl:        ttl,
		maxEntries: maxEntries,
		now:        time.Now,
		entries:    make(map[[sha256.Size]byte]cachedClientSecret),
	}
}

func clientSecretCacheKey(clientID, clientSecret string) [sha256.Size]byte {
	h := sha256.New()
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(clientID)))
	h.Write(length[:])
	h.Write([]byte(clientID))
	h.Write([]byte(clientSecret))
	var key [sha256.Size]byte
	copy(key[:], h.Sum(nil))
	return key
}

// matched returns the stored hash clientSecret matched, while the entry lasts.
func (c *clientSecretCache) matched(clientID, clientSecret string) (string, bool) {
	key := clientSecretCacheKey(clientID, clientSecret)
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return "", false
	}
	if !c.now().Before(entry.expires) {
		delete(c.entries, key)
		return "", false
	}
	return entry.hash, true
}

func (c *clientSecretCache) remember(clientID, clientSecret, hash string) {
	if len(clientSecret) < MinCachedClientSecretLength {
		return
	}
	key := clientSecretCacheKey(clientID, clientSecret)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[key]; !ok && len(c.entries) >= c.maxEntries {
		for k, entry := range c.entries {
			if !now.Before(entry.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxEntries {
			// Full of live entries: the secret is checked again next time.
			return
		}
	}
	c.entries[key] = cachedClientSecret{hash: hash, expires: now.Add(c.ttl)}
}

// clientSecretFailures is a token bucket of failed secret checks per source
// and client. A key whose bucket is empty gets no new bcrypt checks until it
// refills.
type clientSecretFailures struct {
	mu      sync.Mutex
	limit   rate.Limit
	burst   int
	now     func() time.Time
	sources map[string]*failureBucket
}

type failureBucket struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

func newClientSecretFailures(perSecond float64, burst int) *clientSecretFailures {
	if perSecond <= 0 {
		perSecond = DefaultClientSecretFailureRate
	}
	if burst <= 0 {
		burst = DefaultClientSecretFailureBurst
	}
	return &clientSecretFailures{
		limit:   rate.Limit(perSecond),
		burst:   burst,
		now:     time.Now,
		sources: make(map[string]*failureBucket),
	}
}

// begin reserves checks failed-check tokens of key's bucket, before the
// checks run, so concurrent requests cannot all pass an unspent budget. It is
// false, and nothing is reserved, when the bucket cannot cover them now. The
// returned done gives the tokens back unless the checks failed.
func (f *clientSecretFailures) begin(key string, checks int) (done func(failed bool), ok bool) {
	now := f.now()
	f.mu.Lock()
	bucket, found := f.sources[key]
	if !found {
		if len(f.sources) >= clientSecretFailureSources {
			f.dropIdle(now)
		}
		bucket = &failureBucket{limiter: rate.NewLimiter(f.limit, f.burst)}
		f.sources[key] = bucket
	}
	bucket.lastSeen = now
	f.mu.Unlock()

	reservation := bucket.limiter.ReserveN(now, checks)
	if !reservation.OK() || reservation.DelayFrom(now) > 0 {
		reservation.CancelAt(now)
		return nil, false
	}
	// The refund is made at the reservation's own time: a Reservation
	// cancelled after its time to act gives nothing back.
	return func(failed bool) {
		if !failed {
			reservation.CancelAt(now)
		}
	}, true
}

// dropIdle forgets sources whose bucket has refilled, or, when every source is
// still draining, the one seen longest ago.
func (f *clientSecretFailures) dropIdle(now time.Time) {
	var oldest string
	var oldestSeen time.Time
	for source, bucket := range f.sources {
		if bucket.limiter.TokensAt(now) >= float64(f.burst) {
			delete(f.sources, source)
			continue
		}
		if oldest == "" || bucket.lastSeen.Before(oldestSeen) {
			oldest, oldestSeen = source, bucket.lastSeen
		}
	}
	if len(f.sources) >= clientSecretFailureSources && oldest != "" {
		delete(f.sources, oldest)
	}
}

// BeginClientSecretChecks reserves checks bcrypt checks of clientID's secret
// from source (a rate-limit bucket of the client IP) against their budget of
// failed checks (WithClientSecretFailureLimit). It is false when that budget
// is spent: the caller refuses the request without checking. Otherwise the
// caller runs the checks and calls done with whether they failed; only failed
// checks are spent. The budget is per source and client, so failures against
// one client do not refuse another's checks. Without the option it is always
// true.
func (s *Server) BeginClientSecretChecks(source, clientID string, checks int) (done func(failed bool), ok bool) {
	if s.clientSecretFailures == nil {
		return func(bool) {}, true
	}
	return s.clientSecretFailures.begin(source+"\x00"+clientID, checks)
}

// ValidateCachedClientCredentials reports whether clientSecret is a cached,
// still current secret of clientID, without running bcrypt. It reads the
// client to compare its stored hash; a store that does not answer is
// ErrStorageUnavailable.
func (s *Server) ValidateCachedClientCredentials(ctx context.Context, clientID, clientSecret string) (bool, error) {
	if s.clientSecretCache == nil {
		return false, nil
	}
	hash, ok := s.clientSecretCache.matched(clientID, clientSecret)
	if !ok {
		return false, nil
	}
	client, err := s.clientStore.GetClient(ctx, clientID)
	if storage.IsTransientError(err) {
		return false, s.storageUnavailable(ctx, "validate cached client credentials", clientID, "", err)
	}
	if err != nil || client == nil || !client.IsConfidential() || client.ClientSecretHash == "" {
		return false, nil
	}
	return client.ClientSecretHash == hash, nil
}

// storedClientSecretHash is the client's stored hash, or "" when it has none
// or could not be read.
func (s *Server) storedClientSecretHash(ctx context.Context, clientID string) string {
	client, err := s.clientStore.GetClient(ctx, clientID)
	if err != nil || client == nil || !client.IsConfidential() {
		return ""
	}
	return client.ClientSecretHash
}
