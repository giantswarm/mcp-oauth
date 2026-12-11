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
// The coordinator can retry a conditional write with the original version.
// Callbacks must honor context. A process pause, a lost refresh response or
// an exhausted write deadline can still lose rotated credentials.
package refresh
