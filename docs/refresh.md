# Coordinated refresh

The `refresh` package returns a usable token for a key while sending at most
one refresh request ([RFC 6749 §6](https://www.rfc-editor.org/rfc/rfc6749#section-6))
per refresh token, across every caller and replica that shares its store and
lock. mcp-oauth uses it for the provider token of each user; a server holding
other tokens as an OAuth client, such as a third-party grant, can use it too.

## Why

An authorization server that rotates refresh tokens accepts each one once.
The client must replace the old refresh token with the new one
(RFC 6749 §6), and an authorization server that detects reuse revokes the
grant ([RFC 9700 §4.14.2](https://www.rfc-editor.org/rfc/rfc9700#section-4.14.2)).
All sessions and replicas of a server are one client, so they must not send
the same refresh token twice, and a new refresh token must be stored before
anyone uses it: a refresh response nobody stored leaves the client holding
only an invalidated refresh token (OAuth 2.1 §4.3.3). GitHub App user tokens
work this way, and so does Dex unless `expiry.refreshTokens.reuseInterval`
is set.

## Use

```go
coordinator, err := refresh.New(refresh.Config[grantKey, *oauth2.Token]{
    Store:        store,  // Load and Save the token held for a key
    Locker:       locker, // expiring lock per key, shared by the replicas
    Refresh:      func(ctx context.Context, key grantKey, stored *oauth2.Token) (*oauth2.Token, error) {
        // A token without an access token makes x/oauth2 send the refresh request.
        return conf.TokenSource(ctx, &oauth2.Token{RefreshToken: stored.RefreshToken}).Token()
    },
    Usable:       func(stored, observed *oauth2.Token) bool {
        return stored != nil && (observed == nil || stored.RefreshToken != observed.RefreshToken)
    },
    WaitTimeout:  10 * time.Second,
    LockTTL:      25 * time.Second,
    PollInterval: 25 * time.Millisecond,
})
if err != nil {
    return err
}
token, err := coordinator.Token(ctx, key, observed)
```

`observed` is the value the caller saw when it decided it needs a new token.
`Usable` decides whether the stored value can be returned as it is: because
another caller stored a newer one since, or because it does not expire soon.

## What it guarantees

- **One refresh request per stored value.** Callers in one process share one
  run per key. Across processes, the replica holding the `Locker` sends the
  request; the others read the `Store` every `PollInterval` and return the
  stored value once `Usable` accepts it.
- **The result is stored before it is returned.** The refresh request and the
  `Save` that follows run detached from the caller, so a caller that goes away
  cannot lose a rotated refresh token.
- **They end before the lock does:** `WaitTimeout` after the request starts,
  or earlier, at `LockTTL` less a tenth after the lock was taken. Only a
  process that stops for longer than that lets two replicas send a refresh
  request for one key. `New` refuses a `LockTTL` that does not exceed
  `WaitTimeout`.
- **A cancelled caller does not fail the others.** When the caller running the
  shared run goes away before the request is sent, every other caller starts
  a new run.
- **`Save` decides what callers get.** A store that compares the old value
  before writing returns the value another replica stored first, and every
  caller gets that one.

Without a `Locker`, callers in one process still share one run, but replicas
do not coordinate.

Keys are logged under `key`. Give the key type a `LogValue` method when its
`String` exposes personal data.
