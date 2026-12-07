package traced_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/giantswarm/mcp-oauth/internal/traced"
)

// A request is a client span, child of the caller's span, recorded by the
// caller's provider, and the destination receives it as its parent.
func TestTransport_RequestIsAChildClientSpan(t *testing.T) {
	prevProp := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTextMapPropagator(prevProp) })
	rec := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))

	var traceparent string
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		traceparent = r.Header.Get("Traceparent")
	}))
	t.Cleanup(ts.Close)

	for name, rt := range map[string]http.RoundTripper{
		"New":     traced.New(http.DefaultTransport.(*http.Transport).Clone()),
		"Default": traced.Default(),
	} {
		t.Run(name, func(t *testing.T) {
			ctx, parent := provider.Tracer("test").Start(t.Context(), "validate")
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/keys", nil)
			require.NoError(t, err)
			resp, err := (&http.Client{Transport: rt}).Do(req)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			parent.End()

			var client sdktrace.ReadOnlySpan
			for _, span := range rec.Ended() {
				if span.SpanKind() == trace.SpanKindClient && span.Parent().SpanID() == parent.SpanContext().SpanID() {
					client = span
				}
			}
			require.NotNil(t, client, "no client span under the caller's span")
			require.Contains(t, traceparent, client.SpanContext().SpanID().String())
		})
	}
}
