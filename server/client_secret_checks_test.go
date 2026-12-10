package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/giantswarm/mcp-oauth/providers/mock"
	"github.com/giantswarm/mcp-oauth/storage"
	"github.com/giantswarm/mcp-oauth/storage/memory"
)

// countingClientStore counts the bcrypt checks the store runs.
type countingClientStore struct {
	*memory.Store
	checks atomic.Int32
	// afterCheck runs after each bcrypt check, before its result returns.
	afterCheck func()
	// getClientFails makes GetClient answer a transient error.
	getClientFails atomic.Bool
}

func (c *countingClientStore) ValidateClientSecret(ctx context.Context, clientID, clientSecret string) error {
	c.checks.Add(1)
	err := c.Store.ValidateClientSecret(ctx, clientID, clientSecret)
	if c.afterCheck != nil {
		c.afterCheck()
	}
	return err
}

func (c *countingClientStore) GetClient(ctx context.Context, clientID string) (*storage.Client, error) {
	if c.getClientFails.Load() {
		return nil, errors.New("store unreachable")
	}
	return c.Store.GetClient(ctx, clientID)
}

const (
	checkedClientID = "broker-client"
	checkedSecret   = "kB7rQ2xN9vLm4TzW8pYc1HdF6sJg3EaU0oRiVnXtZqM" // gitleaks:allow
	rotatedSecret   = "Pq4Lx8Wn2Rc7Vb1Ms5Ty9Kd3Hf6Jg0ZaUeNoIpXwSrE" // gitleaks:allow
)

func newCheckedServer(t *testing.T, opts ...Option) (*Server, *countingClientStore) {
	t.Helper()
	mem := memory.New()
	store := &countingClientStore{Store: mem}
	srv, err := New(mock.NewProvider(), mem, store, mem, &Config{Issuer: "https://oauth.example.com"}, nil, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	if _, err := srv.EnsureConfidentialClient(context.Background(), checkedClientID, checkedSecret, []string{"openid"}); err != nil {
		t.Fatalf("EnsureConfidentialClient: %v", err)
	}
	return srv, store
}

func TestACheckedSecretIsAcceptedAgainWithoutBcrypt(t *testing.T) {
	srv, store := newCheckedServer(t, WithClientSecretCache(0, 0))
	ctx := context.Background()

	for range 3 {
		if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
			t.Fatalf("ValidateClientCredentials: %v", err)
		}
	}
	if got := store.checks.Load(); got != 1 {
		t.Errorf("bcrypt checks = %d, want 1", got)
	}
}

func TestWithoutTheCacheEverySecretIsChecked(t *testing.T) {
	srv, store := newCheckedServer(t)
	ctx := context.Background()

	for range 3 {
		if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
			t.Fatalf("ValidateClientCredentials: %v", err)
		}
	}
	if got := store.checks.Load(); got != 3 {
		t.Errorf("bcrypt checks = %d, want 3", got)
	}
}

func TestAWrongSecretIsNeverCached(t *testing.T) {
	srv, store := newCheckedServer(t, WithClientSecretCache(0, 0))
	ctx := context.Background()

	for range 2 {
		err := srv.ValidateClientCredentials(ctx, checkedClientID, "wrong")
		if !errors.Is(err, storage.ErrInvalidClientCredentials) {
			t.Fatalf("err = %v, want ErrInvalidClientCredentials", err)
		}
	}
	if got := store.checks.Load(); got != 2 {
		t.Errorf("bcrypt checks = %d, want 2", got)
	}
}

func TestARotatedSecretIsNotAcceptedFromTheCache(t *testing.T) {
	srv, _ := newCheckedServer(t, WithClientSecretCache(0, 0))
	ctx := context.Background()
	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
		t.Fatalf("ValidateClientCredentials: %v", err)
	}

	if _, err := srv.EnsureConfidentialClient(ctx, checkedClientID, rotatedSecret, []string{"openid"}); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); !errors.Is(err, storage.ErrInvalidClientCredentials) {
		t.Errorf("old secret after rotation: err = %v, want ErrInvalidClientCredentials", err)
	}
	if err := srv.ValidateClientCredentials(ctx, checkedClientID, rotatedSecret); err != nil {
		t.Errorf("new secret after rotation: %v", err)
	}
}

func TestADeletedClientIsNotAcceptedFromTheCache(t *testing.T) {
	srv, _ := newCheckedServer(t, WithClientSecretCache(0, 0))
	ctx := context.Background()
	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
		t.Fatalf("ValidateClientCredentials: %v", err)
	}

	if err := srv.DeleteClient(ctx, checkedClientID); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}

	cached, err := srv.ValidateCachedClientCredentials(ctx, checkedClientID, checkedSecret)
	if err != nil || cached {
		t.Errorf("cached = %v, err = %v; want false, nil", cached, err)
	}
	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err == nil {
		t.Error("deleted client authenticated")
	}
}

func TestASecretRotatedDuringItsCheckIsNotCached(t *testing.T) {
	srv, store := newCheckedServer(t, WithClientSecretCache(0, 0))
	ctx := context.Background()
	store.afterCheck = func() {
		store.afterCheck = nil
		if _, err := srv.EnsureConfidentialClient(ctx, checkedClientID, rotatedSecret, []string{"openid"}); err != nil {
			t.Errorf("rotate: %v", err)
		}
	}

	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
		t.Fatalf("the check that raced the rotation: %v", err)
	}

	if cached, _ := srv.ValidateCachedClientCredentials(ctx, checkedClientID, checkedSecret); cached {
		t.Error("a secret rotated during its check was cached")
	}
	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); !errors.Is(err, storage.ErrInvalidClientCredentials) {
		t.Errorf("old secret after the rotation: err = %v, want ErrInvalidClientCredentials", err)
	}
}

func TestAClientMadePublicIsNotAcceptedFromTheCache(t *testing.T) {
	for name, change := range map[string]func(*storage.Client){
		"public with its hash kept": func(c *storage.Client) { c.ClientType = storage.ClientTypePublic },
		"hash cleared":              func(c *storage.Client) { c.ClientSecretHash = "" },
	} {
		t.Run(name, func(t *testing.T) {
			srv, store := newCheckedServer(t, WithClientSecretCache(0, 0))
			ctx := context.Background()
			if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
				t.Fatalf("ValidateClientCredentials: %v", err)
			}
			client, err := store.Store.GetClient(ctx, checkedClientID)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			changed := *client
			change(&changed)
			if err := store.SaveClient(ctx, &changed); err != nil {
				t.Fatalf("SaveClient: %v", err)
			}

			if cached, err := srv.ValidateCachedClientCredentials(ctx, checkedClientID, checkedSecret); err != nil || cached {
				t.Errorf("cached = %v, err = %v; want false, nil", cached, err)
			}
		})
	}
}

func TestACacheHitWhoseStoreFailsIsStorageUnavailable(t *testing.T) {
	srv, store := newCheckedServer(t, WithClientSecretCache(0, 0))
	ctx := context.Background()
	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
		t.Fatalf("ValidateClientCredentials: %v", err)
	}
	store.getClientFails.Store(true)

	cached, err := srv.ValidateCachedClientCredentials(ctx, checkedClientID, checkedSecret)

	if cached || !errors.Is(err, ErrStorageUnavailable) {
		t.Errorf("cached = %v, err = %v; want false, ErrStorageUnavailable", cached, err)
	}
}

func TestACachedSecretExpires(t *testing.T) {
	srv, store := newCheckedServer(t, WithClientSecretCache(time.Minute, 0))
	now := time.Now()
	srv.clientSecretCache.now = func() time.Time { return now }
	ctx := context.Background()
	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
		t.Fatalf("ValidateClientCredentials: %v", err)
	}

	now = now.Add(time.Minute)

	if err := srv.ValidateClientCredentials(ctx, checkedClientID, checkedSecret); err != nil {
		t.Fatalf("ValidateClientCredentials after expiry: %v", err)
	}
	if got := store.checks.Load(); got != 2 {
		t.Errorf("bcrypt checks = %d, want 2", got)
	}
}

func TestAFullCacheChecksNewSecretsAgain(t *testing.T) {
	cache := newClientSecretCache(time.Minute, 1)
	cache.remember("a", checkedSecret, "hash-a")
	cache.remember("b", rotatedSecret, "hash-b")

	if _, ok := cache.matched("b", rotatedSecret); ok {
		t.Error("an entry beyond maxEntries was cached")
	}
	if hash, ok := cache.matched("a", checkedSecret); !ok || hash != "hash-a" {
		t.Errorf("matched(a) = %q, %v; want hash-a, true", hash, ok)
	}
}

func failChecks(t *testing.T, srv *Server, source, clientID string, n int) {
	t.Helper()
	for i := range n {
		done, ok := srv.BeginClientSecretChecks(source, clientID, 1)
		if !ok {
			t.Fatalf("refused after %d failures, want after %d", i, n)
		}
		done(true)
	}
}

func TestAClientIsRefusedFromASourceAfterItsFailureBurstAndRecovers(t *testing.T) {
	srv, _ := newCheckedServer(t, WithClientSecretFailureLimit(1, 3))
	now := time.Now()
	srv.clientSecretFailures.now = func() time.Time { return now }

	failChecks(t, srv, "10.0.0.1", "a", 3)

	if _, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1); ok {
		t.Fatal("not refused after 3 failures")
	}
	if _, ok := srv.BeginClientSecretChecks("10.0.0.1", "b", 1); !ok {
		t.Error("another client from the same source is refused")
	}
	if _, ok := srv.BeginClientSecretChecks("10.0.0.2", "a", 1); !ok {
		t.Error("the same client from another source is refused")
	}

	now = now.Add(time.Second)

	if _, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1); !ok {
		t.Error("still refused after the budget refilled one check")
	}
}

func TestSuccessfulChecksSpendNoBudget(t *testing.T) {
	srv, _ := newCheckedServer(t, WithClientSecretFailureLimit(1, 3))
	for i := range 20 {
		done, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1)
		if !ok {
			t.Fatalf("successful check %d refused", i)
		}
		done(false)
	}
}

func TestConcurrentChecksCannotOverspendTheBudget(t *testing.T) {
	srv, _ := newCheckedServer(t, WithClientSecretFailureLimit(0.001, 3))
	var started atomic.Int32
	var wg sync.WaitGroup
	release := make(chan struct{})
	for range 50 {
		wg.Go(func() {
			done, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1)
			if !ok {
				return
			}
			started.Add(1)
			<-release
			done(true)
		})
	}
	close(release)
	wg.Wait()
	if got := started.Load(); got != 3 {
		t.Errorf("checks started = %d, want 3", got)
	}
}

func TestAChargeCoversEveryCheckOfARequest(t *testing.T) {
	srv, _ := newCheckedServer(t, WithClientSecretFailureLimit(0.001, 3))
	done, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 2)
	if !ok {
		t.Fatal("first two checks refused")
	}
	done(true)
	if _, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 2); ok {
		t.Error("two more checks passed a budget of one")
	}
	if _, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1); !ok {
		t.Error("the one check left is refused")
	}
}

func TestOverlappingRefusalsAndLateSuccessesRefundExactly(t *testing.T) {
	srv, _ := newCheckedServer(t, WithClientSecretFailureLimit(0.001, 2))
	first, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1)
	if !ok {
		t.Fatal("first check refused")
	}
	second, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1)
	if !ok {
		t.Fatal("second check refused")
	}
	for range 3 {
		if _, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1); ok {
			t.Fatal("a third check passed a budget of two in flight")
		}
	}

	second(false)
	first(false)

	for i := range 2 {
		done, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1)
		if !ok {
			t.Fatalf("check %d refused after two successes", i)
		}
		done(true)
	}
}

func TestAReservationIsCappedAtTheBurst(t *testing.T) {
	srv, _ := newCheckedServer(t, WithClientSecretFailureLimit(0.001, 1))
	done, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 2)
	if !ok {
		t.Fatal("two checks refused by a burst of one")
	}
	done(false)
	if _, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 2); !ok {
		t.Error("refused after a success refunded the burst")
	}
}

func TestWithoutTheFailureLimitNothingIsRefused(t *testing.T) {
	srv, _ := newCheckedServer(t)
	for range 100 {
		done, ok := srv.BeginClientSecretChecks("10.0.0.1", "a", 1)
		if !ok {
			t.Fatal("refused without WithClientSecretFailureLimit")
		}
		done(true)
	}
}

func TestAShortSecretIsCheckedEveryTime(t *testing.T) {
	const short = "only-twenty-chars-xx"
	srv, store := newCheckedServer(t, WithClientSecretCache(0, 0))
	ctx := context.Background()
	if _, err := srv.EnsureConfidentialClient(ctx, checkedClientID, short, []string{"openid"}); err != nil {
		t.Fatalf("EnsureConfidentialClient: %v", err)
	}
	before := store.checks.Load()

	for range 2 {
		if err := srv.ValidateClientCredentials(ctx, checkedClientID, short); err != nil {
			t.Fatalf("ValidateClientCredentials: %v", err)
		}
	}
	if got := store.checks.Load() - before; got != 2 {
		t.Errorf("bcrypt checks = %d, want 2", got)
	}
}
