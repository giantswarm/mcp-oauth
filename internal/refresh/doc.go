// Package refresh coordinates refresh requests (RFC 6749 section 6) for
// tokens held by an OAuth client, including provider tokens and third-party
// tokens held by an MCP server acting as an OAuth client.
//
// Coordinator, Store and Locker name internal implementation components;
// OAuth and MCP do not define these interfaces. Concurrent callers share
// work per stored token entry. Replicas use the same expiring lock and
// re-read the stored entry before refreshing.
//
// Refresh and save use a bounded context detached from caller cancellation.
// Their deadline accounts for acquisition latency and precedes lock expiry.
// Callbacks must honor context. A process pause, a lost refresh response or
// a failed save can still lose rotated credentials. Coordination provides
// neither exactly-once refresh nor atomicity with the authorization server.
package refresh
