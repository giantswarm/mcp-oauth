// Package traced sends the HTTP requests of the clients mcp-oauth builds as
// OpenTelemetry client spans, children of the span in the request's context,
// and counts them in the http.client.request.duration histogram. Spans and
// metrics go to the global providers, or to the provider of the caller's
// span: a service that installs an SDK gets them with no configuration, and
// one that does not pays nothing.
//
// Clients a caller hands to mcp-oauth are the caller's and are not wrapped.
package traced
