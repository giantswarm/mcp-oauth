// Package refresh coordinates refresh requests (RFC 6749 section 6) for
// tokens a server holds as the OAuth client of another authorization server,
// such as a provider token or a third-party grant.
//
// When the authorization server rotates refresh tokens, a refresh token works
// once: the client must replace it with the new one (RFC 6749 section 6), and
// an authorization server that detects reuse revokes the grant (RFC 9700
// section 4.14.2). Every session and every replica of a server is the same
// client, so a [Coordinator] makes them act as one: for each key, at most one
// refresh request per refresh token, its result stored before anyone uses it,
// and every other caller adopting the stored result.
//
// Callers in one process share one run per key. Across processes, the
// [Locker] decides which replica sends the refresh request; the others poll
// the [Store] until the stored value is usable. The refresh request and the
// write that stores its result run detached from the caller, and end before
// the lock expires, so a cancelled caller cannot lose a rotated refresh token
// and a live holder cannot outlast its lock.
package refresh
