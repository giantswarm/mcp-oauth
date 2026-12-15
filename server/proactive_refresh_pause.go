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

// proactiveRefreshPause remembers, per replica, the provider tokens whose
// proactive refresh failed and when the next attempt is due. Tokens are told
// apart by their refresh token, the credential a refresh sends, so a token
// rotated or replaced by a sign-in since then is due at once. The zero value
// is ready to use.
type proactiveRefreshPause struct {
	mu    sync.Mutex
	until map[[sha256.Size]byte]time.Time
}

// due reports whether a proactive refresh of token may be sent at now.
func (p *proactiveRefreshPause) due(token *oauth2.Token, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, waiting := p.until[proactiveRefreshKey(token)]
	return !waiting || !now.Before(until)
}

// failed defers the next proactive refresh of token by
// proactiveRefreshRetryInterval from now, and forgets every token whose pause
// is over, so the map holds only the tokens that failed in the last interval.
func (p *proactiveRefreshPause) failed(token *oauth2.Token, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, until := range p.until {
		if !now.Before(until) {
			delete(p.until, key)
		}
	}
	if p.until == nil {
		p.until = make(map[[sha256.Size]byte]time.Time)
	}
	p.until[proactiveRefreshKey(token)] = now.Add(proactiveRefreshRetryInterval)
}

// succeeded forgets a pause recorded for token.
func (p *proactiveRefreshPause) succeeded(token *oauth2.Token) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.until, proactiveRefreshKey(token))
}

func proactiveRefreshKey(token *oauth2.Token) [sha256.Size]byte {
	return sha256.Sum256([]byte(token.RefreshToken))
}
