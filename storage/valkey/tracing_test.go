package valkey

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/giantswarm/mcp-oauth/instrumentation"
)

func TestStorageOperationOwnsOnlyItsChildSpan(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { require.NoError(t, provider.Shutdown(context.WithoutCancel(t.Context()))) })
	tracer := provider.Tracer("test")
	ctx, parent := tracer.Start(t.Context(), "request")

	store := &Store{}
	var operationErr error
	store.startTracedOp(ctx, "get").end(&operationErr)
	require.True(t, parent.IsRecording())
	require.Empty(t, recorder.Ended())

	inst, err := instrumentation.New(instrumentation.Config{Enabled: true, TracerProvider: provider})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, inst.Shutdown(context.WithoutCancel(t.Context()))) })
	store.inst = inst
	store.tracer = inst.Tracer("test")
	operationErr = errors.New("operation failed")
	store.startTracedOp(ctx, "get").end(&operationErr)
	require.True(t, parent.IsRecording())
	require.Len(t, recorder.Ended(), 1)
	child := recorder.Ended()[0]
	require.Equal(t, parent.SpanContext().SpanID(), child.Parent().SpanID())
	require.Equal(t, codes.Error, child.Status().Code)
	require.NotEmpty(t, child.Events())
	parent.End()
}
