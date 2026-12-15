package server

import (
	"crypto/sha256"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

// proactiveRefreshRetryInterval is how long validation skips the proactive
// refresh of a provider token after an attempt failed. The token still works
// until it expires, so the refresh can wait; without the pause every request
// within TokenRefreshThreshold of expiry sent another refresh to a provider
// that had just failed one.
const proactiveRefreshRetryInterval = 30 * time.Second

// proactiveRefreshBackoff remembers, per replica, the provider tokens whose
// proactive refresh failed and when the next attempt is due. Tokens are told
// apart by their refresh token, the credential a refresh sends, so a token
// rotated or replaced by a sign-in since then is due at once. The zero value
// is ready to use.
type proactiveRefreshBackoff struct {
	mu    sync.Mutex
	until map[[sha256.Size]byte]time.Time
}

// due reports whether a proactive refresh of token may be sent at now.
func (b *proactiveRefreshBackoff) due(token *oauth2.Token, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	until, waiting := b.until[proactiveRefreshKey(token)]
	return !waiting || !now.Before(until)
}

// failed defers the next proactive refresh of token by
// proactiveRefreshRetryInterval from now, and forgets every token whose pause
// is over, so the map holds only the tokens that failed in the last interval.
func (b *proactiveRefreshBackoff) failed(token *oauth2.Token, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for key, until := range b.until {
		if !now.Before(until) {
			delete(b.until, key)
		}
	}
	if b.until == nil {
		b.until = make(map[[sha256.Size]byte]time.Time)
	}
	b.until[proactiveRefreshKey(token)] = now.Add(proactiveRefreshRetryInterval)
}

// succeeded forgets a pause recorded for token.
func (b *proactiveRefreshBackoff) succeeded(token *oauth2.Token) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.until, proactiveRefreshKey(token))
}

func proactiveRefreshKey(token *oauth2.Token) [sha256.Size]byte {
	return sha256.Sum256([]byte(token.RefreshToken))
}
