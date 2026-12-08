package valkey

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	valkeygo "github.com/valkey-io/valkey-go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/oauth2"

	"github.com/giantswarm/mcp-oauth/instrumentation"
	"github.com/giantswarm/mcp-oauth/security"
	"github.com/giantswarm/mcp-oauth/storage"
)

const (
	// DefaultKeyPrefix is the default prefix for all Valkey keys
	DefaultKeyPrefix = "mcp:"

	// DefaultRevokedFamilyRetentionDays is the default retention period for revoked token families
	DefaultRevokedFamilyRetentionDays = 90

	// DefaultRefreshTokenTTL is the default TTL for provider tokens that have
	// a refresh token. This prevents orphaned keys from living indefinitely
	// when the refresh token is consumed or expires without explicit cleanup.
	DefaultRefreshTokenTTL = 90 * 24 * time.Hour

	// tokenIDLogLength is the number of characters to include when logging token IDs
	tokenIDLogLength = 8

	// scanBatchSize is the number of keys to fetch per SCAN iteration
	scanBatchSize = 100

	// connectionVerifyTimeout is the timeout for initial connection verification
	connectionVerifyTimeout = 5 * time.Second

	// DefaultStartupTimeout is how long [New] waits by default for a Valkey
	// that is not accepting connections yet, e.g. one that starts together
	// with the server.
	DefaultStartupTimeout = 60 * time.Second

	// startupBackoffInitial and startupBackoffMax bound the wait between two
	// connection attempts in [New]; the wait doubles from the first to the
	// second.
	startupBackoffInitial = 250 * time.Millisecond
	startupBackoffMax     = 5 * time.Second

	// maxInputValueLength is the upper bound on any single caller-supplied string
	// (userID, clientID, tokenID, refreshToken, familyID). This allows realistic
	// JWTs (~900 B) and Dex base64-protobuf subjects (~400 B) while preventing
	// unbounded allocations in stored values and set members.
	maxInputValueLength = 16 * 1024

	// MaxInputLength is the maximum allowed length for any caller-supplied string
	// (tokenID, userID, clientID, refreshToken, familyID). Key components are
	// separately bounded by hashing (see hashKeyComponent).
	MaxInputLength = maxInputValueLength

	// MaxTokenLength and MaxIDLength are retained for API compatibility.
	// Deprecated: use MaxInputLength. These values no longer reflect the enforced
	// limit (MaxInputLength = 16 KiB); callers or downstream consumers using them
	// for pre-validation must remove that check — it will falsely reject valid JWTs
	// and long IdP subjects (e.g. Dex Kubernetes-connector base64-protobuf subjects).
	MaxTokenLength = 512
	MaxIDLength    = 256

	// luaResultNotFound and luaResultExpired are sentinels returned by Lua
	// atomic scripts to indicate key state.
	luaResultNotFound = "NOT_FOUND"
	luaResultExpired  = "EXPIRED"

	// nsRefresh is the Valkey key namespace for refresh token entries.
	nsRefresh = "refresh"

	// DefaultMaxTokenDataSize is the default ceiling on the serialized token
	// written to Valkey, applied after AES-256-GCM + base64 expansion of the
	// encrypted-at-rest fields (AccessToken, RefreshToken, id_token). 600 KiB
	// admits raw id_tokens up to ~440 KiB once encrypted, covering enterprise
	// OIDC populations whose JWTs embed a full `groups` claim. Override per
	// store via [Config.MaxTokenDataSize].
	DefaultMaxTokenDataSize = 600 * 1024

	// MinMaxTokenDataSize is the lower bound accepted for
	// [Config.MaxTokenDataSize]. A smaller ceiling cannot fit an encrypted
	// minimal OIDC id_token with even a short groups claim.
	MinMaxTokenDataSize = 64 * 1024

	// MaxMaxTokenDataSize is the upper bound accepted for
	// [Config.MaxTokenDataSize]. Values larger than this are rejected to
	// preserve a DoS budget at the SaveToken boundary.
	MaxMaxTokenDataSize = 8 * 1024 * 1024
)

// Validation error messages (generic to prevent information leakage)
var (
	errInvalidCredentials = storage.ErrInvalidClientCredentials
	// ErrInputTooLarge is returned when a caller-supplied value exceeds maxInputValueLength.
	// Callers can use errors.Is to distinguish this from storage-layer errors.
	ErrInputTooLarge = fmt.Errorf("input exceeds maximum allowed size")
)

// Config holds configuration for the Valkey storage backend.
type Config struct {
	// Address is the Valkey server address (required), e.g., "localhost:6379"
	Address string

	// Username is the optional ACL user (empty uses the default user).
	Username string

	// Password is the optional password for Valkey authentication
	Password string

	// DB is the optional database number (default 0)
	DB int

	// KeyPrefix is the prefix for all keys (default "mcp:")
	KeyPrefix string

	// TLS is the optional TLS configuration for encrypted connections
	TLS *tls.Config

	// Logger is the optional structured logger (default: slog.Default())
	Logger *slog.Logger

	// RevokedFamilyRetentionDays is the retention period for revoked token family metadata
	// Used for security forensics and auditing. Default: 90 days
	RevokedFamilyRetentionDays int

	// RefreshTokenTTL is the TTL applied to provider tokens that have a refresh
	// token. This should match the MCP server's refresh token lifetime so that
	// Valkey automatically evicts orphaned provider tokens. Default: 90 days
	RefreshTokenTTL time.Duration

	// MaxTokenDataSize bounds the serialized token written by [Store.SaveToken],
	// applied after encryption and JSON framing. Zero selects
	// [DefaultMaxTokenDataSize]. Values outside [[MinMaxTokenDataSize],
	// [MaxMaxTokenDataSize]] cause [New] to return an error.
	MaxTokenDataSize int

	// OperationTimeout is the deadline applied to every store operation, layered
	// on the caller's context (the shorter of the two wins). It also bounds the
	// client's TCP dial and per-connection write/response wait, so a Valkey
	// endpoint that is down, unreachable or not answering fails an operation
	// within this budget — valkey-go otherwise retries read commands with
	// backoff for as long as the caller's context lives, which on a request
	// context is the whole request. Zero selects
	// [storage.DefaultOperationTimeout]; a negative value causes [New] to
	// return an error.
	OperationTimeout time.Duration

	// StartupTimeout bounds how long [New] waits for Valkey to accept
	// connections, retrying with backoff while it is still starting (connection
	// refused or reset, DNS not resolvable yet, dial timeout, LOADING). Errors
	// that waiting cannot resolve (authentication, TLS, an invalid address)
	// fail at once. Zero selects [DefaultStartupTimeout]; a negative value
	// causes [New] to return an error.
	StartupTimeout time.Duration

	// MigrateFamilyRevocationIndex backfills an unindexed namespace on standalone
	// Valkey while the store serves traffic. With Valkey Cluster or Sentinel, an
	// unindexed namespace keeps compatibility lookups and logs an error; migrate
	// it with the stopped-traffic MigrateFamilyRevocations method. The migrating
	// replica needs the INFO command, which ACLs place in @dangerous.
	// Replicas sharing the key prefix take turns through a lease. Every replica
	// adopts a completed index, whether this setting is enabled or not.
	// Enable it only when no binary built from a release older than v1.17.2
	// writes to the key prefix: those releases revoke families without the
	// shared marker, and indexed lookups do not see such revocations. An existing
	// completion key is trusted; recovery after incompatible writers requires
	// the stopped-traffic MigrateFamilyRevocations method instead.
	// A walk exceeding the ten-minute lease disables automatic migration on
	// this replica; use the stopped-traffic command with a larger timeout.
	MigrateFamilyRevocationIndex bool
}

// Store is a Valkey-backed implementation of all storage interfaces.
// It implements TokenStore, ClientStore, FlowStore, RefreshTokenFamilyStore, and TokenRevocationStore.
type Store struct {
	familyRevocationsIndexed   atomic.Bool
	checkLegacyFamilyMarkers   atomic.Bool
	client                     valkeygo.Client
	prefix                     string
	logger                     *slog.Logger
	revokedFamilyRetentionDays int
	refreshTokenTTL            time.Duration
	maxTokenDataSize           int
	operationTimeout           time.Duration

	familyIndexPollInterval time.Duration
	familyMigrationLease    time.Duration
	migrateFamilyIndex      bool

	// familyIndexingMu guards the family revocation index worker's lifecycle.
	familyIndexingMu     sync.Mutex
	familyIndexingClosed bool
	stopFamilyIndexing   context.CancelFunc
	familyIndexingDone   chan struct{}

	// encryptor provides optional token encryption at rest; immutable after New.
	encryptor *security.Encryptor

	// Instrumentation fields; immutable after New.
	inst   *instrumentation.Instrumentation
	tracer trace.Tracer
	meter  metric.Meter
}

// Compile-time interface checks to ensure Store implements all storage interfaces
var (
	_ storage.TokenStore                      = (*Store)(nil)
	_ storage.ClientStore                     = (*Store)(nil)
	_ storage.FlowStore                       = (*Store)(nil)
	_ storage.Combined                        = (*Store)(nil)
	_ storage.RefreshTokenFamilyStore         = (*Store)(nil)
	_ storage.TokenRevocationStore            = (*Store)(nil)
	_ storage.TokenFamilyRevocationStore      = (*Store)(nil)
	_ storage.TokenMetadataStore              = (*Store)(nil)
	_ storage.RevokedTokenStore               = (*Store)(nil)
	_ storage.ActiveRefreshTokenByFamilyStore = (*Store)(nil)
	_ storage.ClientIPTracker                 = (*Store)(nil)
	_ storage.UserProviderTokenStore          = (*Store)(nil)
	_ storage.ProviderRefreshLockStore        = (*Store)(nil)
)

// New creates a new Valkey-backed storage instance. All dependencies
// (encryptor, instrumentation) are supplied at construction via options and
// are immutable afterward. A Valkey that is still starting is waited for up to
// [Config.StartupTimeout]; New returns an error if the connection cannot be
// established within it, or at once if waiting cannot help.
func New(cfg Config, opts ...Option) (*Store, error) {
	if cfg.Address == "" {
		return nil, fmt.Errorf("valkey address is required")
	}

	prefix := cfg.KeyPrefix
	if prefix == "" {
		prefix = DefaultKeyPrefix
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	retentionDays := cfg.RevokedFamilyRetentionDays
	if retentionDays <= 0 {
		retentionDays = DefaultRevokedFamilyRetentionDays
	}

	refreshTokenTTL := cfg.RefreshTokenTTL
	if refreshTokenTTL <= 0 {
		refreshTokenTTL = DefaultRefreshTokenTTL
	}

	maxTokenDataSize := cfg.MaxTokenDataSize
	if maxTokenDataSize == 0 {
		maxTokenDataSize = DefaultMaxTokenDataSize
	}
	if maxTokenDataSize < MinMaxTokenDataSize || maxTokenDataSize > MaxMaxTokenDataSize {
		return nil, fmt.Errorf("MaxTokenDataSize=%d out of range [%d,%d]", maxTokenDataSize, MinMaxTokenDataSize, MaxMaxTokenDataSize)
	}

	operationTimeout := cfg.OperationTimeout
	if operationTimeout == 0 {
		operationTimeout = storage.DefaultOperationTimeout
	}
	if operationTimeout < 0 {
		return nil, fmt.Errorf("OperationTimeout=%v must not be negative", cfg.OperationTimeout)
	}

	startupTimeout := cfg.StartupTimeout
	if startupTimeout == 0 {
		startupTimeout = DefaultStartupTimeout
	}
	if startupTimeout < 0 {
		return nil, fmt.Errorf("StartupTimeout=%v must not be negative", cfg.StartupTimeout)
	}

	client, err := connect(buildClientOpts(cfg, operationTimeout), startupTimeout, logger)
	if err != nil {
		return nil, err
	}

	s := &Store{
		client:                     client,
		prefix:                     prefix,
		logger:                     logger,
		revokedFamilyRetentionDays: retentionDays,
		refreshTokenTTL:            refreshTokenTTL,
		maxTokenDataSize:           maxTokenDataSize,
		operationTimeout:           operationTimeout,
		familyIndexPollInterval:    defaultFamilyIndexPollInterval,
		familyMigrationLease:       defaultFamilyMigrationLease,
		migrateFamilyIndex:         cfg.MigrateFamilyRevocationIndex,
	}

	for _, opt := range opts {
		opt(s)
	}
	indexContext, cancelIndex := context.WithTimeout(context.Background(), startupTimeout)
	defer cancelIndex()
	if err := s.initializeFamilyRevocationIndex(indexContext); err != nil {
		client.Close()
		return nil, fmt.Errorf("initialize family revocation index: %w", err)
	}

	s.wireInstrumentation(logger)
	s.startFamilyRevocationIndexing()

	logger.Debug("storage connected", "store", s)
	return s, nil
}

// Close closes the Valkey client connection.
func (s *Store) Close() {
	s.stopFamilyRevocationIndexing(true)
	s.client.Close()
	s.logger.Debug("storage connection closed", "store", s)
}

// Option configures a Store at construction time.
type Option func(*Store)

// WithEncryptor enables AES-256-GCM encryption at rest for all stored tokens.
// Encryption is optional; omit to store tokens in plaintext.
func WithEncryptor(enc *security.Encryptor) Option {
	return func(s *Store) { s.encryptor = enc }
}

// WithInstrumentation wires OpenTelemetry tracing and metrics into the store.
func WithInstrumentation(inst *instrumentation.Instrumentation) Option {
	return func(s *Store) { s.inst = inst }
}

// connect creates the client and verifies it with a PING. While Valkey is not
// accepting connections yet it retries with a doubling backoff until
// startupTimeout has passed, so a server that starts together with its Valkey
// waits for it instead of exiting.
func connect(opts valkeygo.ClientOption, startupTimeout time.Duration, logger *slog.Logger) (valkeygo.Client, error) {
	deadline := time.Now().Add(startupTimeout)
	backoff := startupBackoffInitial
	for attempt := 1; ; attempt++ {
		client, err := dialAndPing(opts)
		if err == nil {
			if attempt > 1 {
				logger.Info("valkey reachable", "address", opts.InitAddress, "attempts", attempt)
			}
			return client, nil
		}
		if !isStartupRetryable(err) {
			return nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("valkey not reachable within the startup timeout of %v (%d attempts): %w", startupTimeout, attempt, err)
		}
		wait := min(backoff, remaining)
		logger.Warn("valkey not reachable yet, retrying",
			"address", opts.InitAddress, "attempt", attempt, "retry_in", wait, "error", err)
		time.Sleep(wait)
		backoff = min(2*backoff, startupBackoffMax)
	}
}

// dialAndPing makes one connection attempt: create the client, then PING.
func dialAndPing(opts valkeygo.ClientOption) (valkeygo.Client, error) {
	client, err := valkeygo.NewClient(opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create valkey client: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectionVerifyTimeout)
	defer cancel()
	if err := client.Do(ctx, client.B().Ping().Build()).Error(); err != nil {
		client.Close()
		return nil, fmt.Errorf("failed to connect to valkey: %w", err)
	}
	return client, nil
}

// isStartupRetryable reports whether a failed connection attempt can succeed
// by waiting: the network is not ready yet, or Valkey is still loading its
// dataset. Server replies (WRONGPASS, NOAUTH, ...), TLS failures and invalid
// addresses are final.
func isStartupRetryable(err error) bool {
	if valkeyErr, ok := errors.AsType[*valkeygo.ValkeyError](err); ok {
		return valkeyErr.IsLoading() || valkeyErr.IsTryAgain() || valkeyErr.IsClusterDown()
	}
	var addrErr *net.AddrError
	var certErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	if errors.As(err, &addrErr) || errors.As(err, &certErr) || errors.As(err, &recordErr) {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded)
}

// buildClientOpts converts a Config into the valkey-go client option struct.
// operationTimeout is the resolved per-operation deadline; it bounds the TCP
// dial and each connection's write/response wait so that no single network
// step can outlive the budget an operation runs under.
func buildClientOpts(cfg Config, operationTimeout time.Duration) valkeygo.ClientOption {
	opts := valkeygo.ClientOption{
		InitAddress: []string{cfg.Address},
		Username:    cfg.Username,
		SelectDB:    cfg.DB,
		// No read path uses Client.DoCache, so client-side caching buys nothing
		// here. Leaving it on makes valkey-go send CLIENT TRACKING at connect
		// and abort with ErrNoCache on servers that reject it (RESP2-only
		// servers, and proxies that accept HELLO 3 without CLIENT TRACKING).
		DisableCache: true,
		Dialer: net.Dialer{
			Timeout:   operationTimeout,
			KeepAlive: valkeygo.DefaultTCPKeepAlive,
		},
		ConnWriteTimeout: operationTimeout,
	}
	if cfg.Password != "" {
		opts.Password = cfg.Password
	}
	if cfg.TLS != nil {
		opts.TLSConfig = cfg.TLS
	}
	return opts
}

// wireInstrumentation activates OTel tracing/metrics and logs initial state.
// Called once at the end of New after all options have been applied.
func (s *Store) wireInstrumentation(logger *slog.Logger) {
	if s.inst != nil {
		s.tracer = s.inst.Tracer("storage")
		s.meter = s.inst.Meter("storage")
		if err := s.inst.RegisterStorageSizeCallbacks(
			func() int64 { return s.countKeysByPattern(s.prefix + "token:*") },
			func() int64 { return s.countKeysByPattern(s.prefix + "client:*") },
			func() int64 { return s.countKeysByPattern(s.prefix + "state:*") },
			func() int64 { return s.countKeysByPattern(s.prefix + "family:*") },
			func() int64 { return s.countKeysByPattern(s.prefix + "refresh:*") },
		); err != nil {
			logger.Warn("Failed to register storage size callbacks", "error", err)
		}
		logger.Debug("storage instrumentation enabled", "store", s)
	}
	if s.encryptor != nil && s.encryptor.IsEnabled() {
		logger.Debug("token encryption at rest enabled", "store", s)
	}
}

// countKeysByPattern counts keys matching a glob pattern using SCAN.
// This is used for storage size metrics and is designed for periodic scraping.
func (s *Store) countKeysByPattern(pattern string) int64 {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var count int64
	var cursor uint64

	for {
		result, err := s.client.Do(
			ctx,
			s.client.B().Scan().Cursor(cursor).Match(pattern).Count(scanBatchSize).Build(),
		).AsScanEntry()
		if err != nil {
			s.logger.Debug("Failed to scan keys for metrics",
				"pattern", pattern,
				"error", err)
			return count
		}

		count += int64(len(result.Elements))
		cursor = result.Cursor

		if cursor == 0 {
			break
		}
	}

	return count
}

// tracedOp holds the context for a traced storage operation.
// It encapsulates the span and timing information to avoid repetitive boilerplate.
type tracedOp struct {
	ctx       context.Context
	cancel    context.CancelFunc
	span      trace.Span
	operation string
	startTime time.Time
	store     *Store
}

// Values of the storage.operation.total `result` attribute.
const (
	resultSuccess = "success"
	resultError   = "error"
	resultTimeout = "timeout" // the operation's deadline passed before Valkey answered
)

// end completes the traced operation: it releases the operation's deadline,
// records metrics and sets the span status. Call this with defer:
// defer op.end(&err)
func (t *tracedOp) end(errPtr *error) {
	t.cancel()
	if t.span != nil {
		t.span.End()
	}

	if t.store.inst == nil {
		return
	}

	durationMs := float64(time.Since(t.startTime).Milliseconds())
	result := resultSuccess
	err := *errPtr
	switch {
	case err == nil:
		if t.span != nil {
			t.span.SetStatus(codes.Ok, "")
		}
	case isTimeout(err, t.ctx):
		result = resultTimeout
	default:
		result = resultError
	}
	if err != nil && t.span != nil {
		t.span.RecordError(err)
		t.span.SetStatus(codes.Error, err.Error())
	}

	t.store.inst.Metrics().RecordStorageOperation(t.ctx, t.operation, result, durationMs)
}

// isTimeout reports whether a failed operation ran out of time: its context's
// deadline passed (the store's own or one inherited from the caller), or the
// client surfaced a network timeout while waiting on the connection.
func isTimeout(err error, ctx context.Context) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// startTracedOp starts a traced storage operation with span and timing, and
// places the operation under the store's per-operation deadline layered on
// ctx (see Config.OperationTimeout). Every Valkey command of the operation
// must run on op.ctx so the deadline applies to it. Returns a tracedOp that
// should be completed with defer op.end(&err).
//
// Usage:
//
//	func (s *Store) SomeOperation(ctx context.Context) (err error) {
//	    op := s.startTracedOp(ctx, "some_operation")
//	    defer op.end(&err)
//	    // ... operation logic on op.ctx ...
//	    return nil
//	}
func (s *Store) startTracedOp(ctx context.Context, operation string) *tracedOp {
	ctx, cancel := context.WithTimeout(ctx, s.operationTimeout)
	op := &tracedOp{
		ctx:       ctx,
		cancel:    cancel,
		operation: operation,
		startTime: time.Now(),
		store:     s,
	}

	if s.tracer == nil {
		op.span = trace.SpanFromContext(ctx)
		return op
	}

	ctx, span := s.tracer.Start(ctx, "storage."+operation,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("operation", operation),
			attribute.String("storage.backend", storage.BackendValkey),
		))
	op.ctx = ctx
	op.span = span

	return op
}

// getUserIDByKey resolves a storage key holding a userID value, mapping a
// missing key to storage.ErrTokenNotFound. Shared by the refresh-token and
// provider-token-reference lookups, which are the same GET-key-to-userID
// operation on different key namespaces. errContext names the operation in
// the wrapped error ("failed to <errContext>: ...").
func (s *Store) getUserIDByKey(ctx context.Context, opName, key, errContext string) (userID string, err error) {
	op := s.startTracedOp(ctx, opName)
	defer op.end(&err)

	userID, err = s.client.Do(op.ctx, s.client.B().Get().Key(key).Build()).ToString()
	if err != nil {
		if isNilError(err) {
			return "", storage.ErrTokenNotFound
		}
		return "", fmt.Errorf("failed to %s: %w", errContext, err)
	}
	// TTL is managed by Valkey, so if the key exists it's not expired.
	return userID, nil
}

// tokenTransformFuncs contains the functions used to transform token fields.
type tokenTransformFuncs struct {
	transformString func(string) (string, error)
	transformExtra  func(map[string]any, *security.Encryptor) (map[string]any, error)
	accessErrFmt    string
	refreshErrFmt   string
}

// transformTokenFields applies transformation functions to a token's sensitive fields.
// Returns a new token with transformed fields, leaving the original unchanged.
// IMPORTANT: Preserves the Extra field (id_token, scope) which is critical for OIDC flows.
func (s *Store) transformTokenFields(token *oauth2.Token, funcs tokenTransformFuncs) (*oauth2.Token, error) {
	enc := s.encryptor
	if enc == nil || !enc.IsEnabled() {
		return token, nil
	}

	extra := storage.ExtractTokenExtra(token)
	result := &oauth2.Token{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		Expiry:       token.Expiry,
		TokenType:    token.TokenType,
	}

	if result.AccessToken != "" {
		val, err := funcs.transformString(result.AccessToken)
		if err != nil {
			return nil, fmt.Errorf(funcs.accessErrFmt, err)
		}
		result.AccessToken = val
	}

	if result.RefreshToken != "" {
		val, err := funcs.transformString(result.RefreshToken)
		if err != nil {
			return nil, fmt.Errorf(funcs.refreshErrFmt, err)
		}
		result.RefreshToken = val
	}

	if extra != nil {
		transformedExtra, err := funcs.transformExtra(extra, enc)
		if err != nil {
			return nil, err
		}
		result = result.WithExtra(transformedExtra)
	}

	return result, nil
}

// encryptToken encrypts sensitive fields in an oauth2.Token.
// Returns a new token with encrypted fields, leaving the original unchanged.
func (s *Store) encryptToken(token *oauth2.Token) (*oauth2.Token, error) {
	return s.transformTokenFields(token, tokenTransformFuncs{
		transformString: s.encryptor.Encrypt,
		transformExtra:  storage.EncryptExtraFields,
		accessErrFmt:    "failed to encrypt access token: %w",
		refreshErrFmt:   "failed to encrypt refresh token: %w",
	})
}

// decryptToken decrypts sensitive fields in an oauth2.Token.
// Returns a new token with decrypted fields, leaving the original unchanged.
func (s *Store) decryptToken(token *oauth2.Token) (*oauth2.Token, error) {
	return s.transformTokenFields(token, tokenTransformFuncs{
		transformString: s.encryptor.Decrypt,
		transformExtra:  storage.DecryptExtraFields,
		accessErrFmt:    "failed to decrypt access token: %w",
		refreshErrFmt:   "failed to decrypt refresh token: %w",
	})
}

// hashKeyComponent returns the hex-encoded SHA-256 of s for use as a Valkey key
// component. This bounds key length to 64 bytes regardless of input length, which
// prevents DoS via oversized keys (long JWTs, Dex base64-protobuf subjects, etc.)
// while keeping the guard one-way and symmetric across every read/write/delete path.
func hashKeyComponent(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ============================================================
// Key Helpers
// ============================================================

// keyOf returns "{prefix}{namespace}:{parts...}" — the schema every per-row
// key helper in this file produces. Centralising the shape stops drift
// (e.g. one helper omitting the trailing colon) and makes the namespace
// taxonomy auditable at a glance.
func (s *Store) keyOf(namespace string, parts ...string) string {
	var b strings.Builder
	b.Grow(len(s.prefix) + len(namespace) + 1 + len(parts)*16)
	b.WriteString(s.prefix)
	b.WriteString(namespace)
	for _, p := range parts {
		b.WriteByte(':')
		b.WriteString(p)
	}
	return b.String()
}

// Keys for server-generated, length-bounded values (codes, states, client IDs) remain
// unhashed so SCAN patterns stay human-readable.
func (s *Store) clientKey(clientID string) string     { return s.keyOf("client", clientID) }
func (s *Store) clientIPKey(ip string) string         { return s.keyOf("client", "ip", ip) }
func (s *Store) stateKey(stateID string) string       { return s.keyOf("state", stateID) }
func (s *Store) providerStateKey(state string) string { return s.keyOf("state", "provider", state) }
func (s *Store) codeKey(code string) string           { return s.keyOf("code", code) }

// Keys for caller-supplied values that may be unbounded (JWTs, IdP subjects, refresh
// tokens) are hashed to a fixed 64-byte hex string. This prevents oversized-key DoS
// without any caller-side length constraint. Raw values are stored as Valkey values,
// not keys, so retrieval is unaffected.
func (s *Store) tokenKey(userID string) string { return s.keyOf("token", hashKeyComponent(userID)) }

func (s *Store) userInfoKey(userID string) string {
	return s.keyOf("userinfo", hashKeyComponent(userID))
}

func (s *Store) refreshTokenKey(token string) string {
	return s.keyOf(nsRefresh, hashKeyComponent(token))
}

func (s *Store) refreshTokenMetaKey(token string) string {
	return s.keyOf(nsRefresh, "meta", hashKeyComponent(token))
}

func (s *Store) tokenMetaKey(tokenID string) string {
	return s.keyOf("meta", hashKeyComponent(tokenID))
}

// userClientKey is the bulk-revocation index of one user + client: a sorted
// set of token IDs scored by each member's expiry, so expired members are
// pruned on the next add (see luaAtomicZaddPruneExtendOnlyTTL).
func (s *Store) userClientKey(userID, clientID string) string {
	return s.keyOf("userclientz", hashKeyComponent(userID), hashKeyComponent(clientID))
}

// setUserClientKey is the plain SET that indexed a user + client before the
// sorted set replaced it. It is no longer written: revocation still reads and
// deletes it until its extend-only TTL (at most the refresh-token TTL) runs out.
func (s *Store) setUserClientKey(userID, clientID string) string {
	return s.keyOf("userclient", hashKeyComponent(userID), hashKeyComponent(clientID))
}

func (s *Store) familyKey(familyID string) string {
	return s.keyOf("family", hashKeyComponent(familyID))
}

// Legacy (pre-hash) key helpers. Keys written by old pods used the raw input
// as the key component; new pods write hashed keys.
//
// Since the v1.1.0 unified-layout hard cutover these helpers are NOT read
// fallbacks for anything that gates an authorization decision:
// GetRefreshTokenInfo, the atomic refresh-token consume, GetRefreshTokenFamily,
// and GetTokenMetadata read hashed keys ONLY, so a leftover pre-migration
// refresh token uniformly classifies as not-found/family-less (plain
// invalid_grant → re-login) instead of tripping reuse detection as a false
// theft. Remaining uses are confined to delete/revocation sweeps (so
// revocation still covers keys written by old pods), the legacy-layout
// AtomicGetAndDeleteRefreshToken, and non-accusing reads
// (GetToken/GetUserInfo and the family-ID-indexed lookups, where seeing a
// legacy revoked family is fail-closed). Once all pre-migration keys have
// expired (at most DefaultRefreshTokenTTL = 90 days after the migration)
// these helpers can be removed.
func (s *Store) legacyTokenKey(userID string) string { return s.keyOf("token", userID) }

func (s *Store) legacyUserInfoKey(userID string) string {
	return s.keyOf("userinfo", userID)
}

func (s *Store) legacyRefreshTokenKey(token string) string {
	return s.keyOf(nsRefresh, token)
}

func (s *Store) legacyRefreshTokenMetaKey(token string) string {
	return s.keyOf(nsRefresh, "meta", token)
}
func (s *Store) legacyTokenMetaKey(tokenID string) string { return s.keyOf("meta", tokenID) }
func (s *Store) legacyUserClientKey(userID, clientID string) string {
	return s.keyOf("userclient", userID, clientID)
}
func (s *Store) legacyFamilyKey(familyID string) string { return s.keyOf("family", familyID) }

// ============================================================
// Lua Scripts for Atomic Operations
// ============================================================
//
// These Lua scripts provide atomic operations for security-critical OAuth flows.
// Using Lua scripts ensures atomicity in Valkey/Redis, preventing race conditions
// that could lead to security vulnerabilities like code replay or token reuse attacks.

// luaAtomicCheckAndMarkCodeUsed is a Lua script that atomically checks if an
// authorization code is unused and marks it as used. This prevents authorization
// code replay attacks where an attacker might try to use a code multiple times.
//
// Security: This operation MUST be atomic - only ONE concurrent request can succeed.
// Any concurrent attempts to use the same code will receive "ALREADY_USED" error.
//
// KEYS[1] = code key (e.g., "mcp:code:abc123")
// ARGV[1] = current Unix timestamp in seconds (for expiry check)
// ARGV[2] = clock-skew grace in seconds added to code.expires_at
// ARGV[3] = used-code retention in milliseconds
//
// Returns:
//   - Original JSON data if code was unused and successfully marked as used
//   - "NOT_FOUND" if the key doesn't exist in Valkey
//   - "ALREADY_USED:<json>" if code was already used, expired or not (returns
//     original data for forensics)
//   - "EXPIRED" if the unused code has expired (ARGV[1] > code.expires_at + ARGV[2])
//
// The key of an unused code expires at code.expires_at plus the grace (see
// SaveAuthorizationCode); marking it used extends it by the retention. A key
// without expiry keeps none.
//
// Edge cases:
//   - If cjson.decode fails, Lua will raise an error (handled by caller)
const luaAtomicCheckAndMarkCodeUsed = `
local data = redis.call('GET', KEYS[1])
if not data then
    return 'NOT_FOUND'
end

local code = cjson.decode(data)

if code.used then
    return 'ALREADY_USED:' .. data
end

local now = tonumber(ARGV[1])
local expiresAt = tonumber(code.expires_at)
if expiresAt and now > expiresAt + tonumber(ARGV[2]) then
    return 'EXPIRED'
end

code.used = true
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
    redis.call('SET', KEYS[1], cjson.encode(code), 'KEEPTTL')
else
    redis.call('SET', KEYS[1], cjson.encode(code), 'PX', ttl + tonumber(ARGV[3]))
end

return data
`

// luaScriptAtomicGetAndDeleteRefresh is a Lua script that atomically retrieves
// and deletes a refresh token and its associated data. This implements the
// OAuth 2.1 requirement for refresh token rotation with reuse detection.
//
// Security: This operation MUST be atomic - only ONE concurrent request can succeed.
// Once a refresh token is used, it is immediately deleted. Any subsequent attempts
// to use the same token will receive "NOT_FOUND" error, which may indicate token theft.
// Security: Returns clientID for client binding validation per OAuth 2.1 Section 6.
//
// KEYS[1] = refresh token key - maps refresh token to userID (e.g., "mcp:refresh:xyz789")
// KEYS[2] = token key - stores the provider token (e.g., "mcp:token:xyz789")
// KEYS[3] = token meta key - stores token metadata (e.g., "mcp:meta:xyz789")
// ARGV[1] = current Unix timestamp in seconds (for expiry check)
// ARGV[2] = expiry time in Unix seconds, or -1 if TTL should be relied upon
//
// Returns:
//   - JSON object {"user_id": "...", "client_id": "...", "token": {...}} on success
//   - "NOT_FOUND" if refresh token key doesn't exist (may indicate already rotated)
//   - "EXPIRED" if token has expired (when ARGV[2] > 0 and now > expiry)
//   - "TOKEN_NOT_FOUND" if provider token doesn't exist
//
// Edge cases:
//   - If any key is missing, appropriate error is returned
//   - All three keys are deleted atomically on success
//   - If cjson operations fail, Lua will raise an error (handled by caller)
const luaScriptAtomicGetAndDeleteRefresh = `
-- Get user ID from refresh token
local userID = redis.call('GET', KEYS[1])
if not userID then
    return 'NOT_FOUND'
end

-- Check expiry if we have stored expiry info
local expiry = tonumber(ARGV[2])
if expiry and expiry > 0 then
    local now = tonumber(ARGV[1])
    if now > expiry then
        return 'EXPIRED'
    end
end

-- Get provider token
local tokenData = redis.call('GET', KEYS[2])
if not tokenData then
    return 'TOKEN_NOT_FOUND'
end

-- Get token metadata for client binding validation (OAuth 2.1 Section 6)
local clientID = ""
local metaData = redis.call('GET', KEYS[3])
if metaData then
    local meta = cjson.decode(metaData)
    if meta and meta.client_id then
        clientID = meta.client_id
    end
end

-- Atomically delete all keys
redis.call('DEL', KEYS[1])
redis.call('DEL', KEYS[2])
redis.call('DEL', KEYS[3])

-- Return result as JSON
return cjson.encode({user_id = userID, client_id = clientID, token = cjson.decode(tokenData)})
`

// luaAtomicSaddExtendOnlyTTL atomically adds a member to a revocation set and
// keeps the set bounded with an extend-only TTL, in a single round-trip. It
// backs the family set (family-wide revocation); the user+client index uses
// luaAtomicZaddPruneExtendOnlyTTL.
//
// The sets have no per-member removal (there is no SREM anywhere; access tokens
// expire purely by their own key TTL, which fires no set-membership cleanup), so
// without a TTL they grow without bound. Members are heterogeneous: short-lived
// access tokens alongside long-lived refresh tokens, and, in a family set,
// rotated-away members whose family metadata keeps its original issuance
// horizon. The set TTL must therefore extend to the longest member horizon and
// must never shrink below a still-live member.
//
// KEYS[1] = revocation set key
// ARGV[1] = member (token ID)
// ARGV[2] = member horizon in whole seconds, or 0 when unknown/expired
// ARGV[3] = fallback bound in whole seconds (always >= 1), used only to
//
//	initialize the TTL when the horizon is unknown and the set has none
//
// TTL(KEYS[1]) returns -2 (missing — impossible right after SADD), -1 (present,
// no expiry) or >= 0 (seconds remaining). The rules yield TTL = max(existing,
// horizon) and never leave the set unbounded:
//   - no current expiry -> set the member horizon, or the fallback when the
//     horizon is unknown;
//   - existing expiry    -> extend only when the member horizon is strictly
//     longer (a short-lived add never shrinks the set, and an unknown horizon
//     leaves the existing bound untouched).
//
// Doing all of this in one script is what makes it correct under concurrency:
// two grants racing to create the same set cannot interleave a short-lived
// member's horizon ahead of a long-lived one, which a separate SADD followed by
// a conditional EXPIRE round-trip could.
//
// The comparison lives in the script rather than in EXPIRE's GT/NX options
// because those options need a 7.0+ server, and the store supports older,
// RESP2-only servers. EVAL, TTL and plain EXPIRE are available everywhere.
const luaAtomicSaddExtendOnlyTTL = `
redis.call('SADD', KEYS[1], ARGV[1])
local horizon = tonumber(ARGV[2]) * 1000
local cur = redis.call('PTTL', KEYS[1])
if cur == -1 then
    local init = horizon
    if init <= 0 then
        init = tonumber(ARGV[3]) * 1000
    end
    if init > 0 then
        redis.call('PEXPIRE', KEYS[1], init)
    end
elseif cur >= 0 and horizon > cur then
    redis.call('PEXPIRE', KEYS[1], horizon)
end
return redis.status_reply('OK')
`

// luaAtomicZaddPruneExtendOnlyTTL adds a member to the user+client sorted set,
// drops the members that have expired, and keeps the set bounded with the same
// extend-only TTL rule as luaAtomicSaddExtendOnlyTTL, in a single round-trip.
//
// Each member is scored by its expiry in unix seconds, or +inf when its horizon
// is unknown (a token whose metadata key carries no expiry stays revocable for
// as long as the set lives). Pruning on every add keeps the set at the live
// tokens of the user + client instead of every token issued within the set's
// TTL, which an active user keeps extending.
//
// KEYS[1] = user+client sorted set key
// ARGV[1] = member (token ID or id_token digest)
// ARGV[2] = member horizon in whole seconds, or 0 when unknown/expired
// ARGV[3] = fallback bound in whole seconds (always >= 1)
// ARGV[4] = now in unix seconds; members scored below it are removed
// ARGV[5] = member score: its expiry in unix seconds, or "+inf"
const luaAtomicZaddPruneExtendOnlyTTL = `
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', '(' .. ARGV[4])
redis.call('ZADD', KEYS[1], ARGV[5], ARGV[1])
local horizon = tonumber(ARGV[2]) * 1000
local cur = redis.call('PTTL', KEYS[1])
if cur == -1 then
    local init = horizon
    if init <= 0 then
        init = tonumber(ARGV[3]) * 1000
    end
    if init > 0 then
        redis.call('PEXPIRE', KEYS[1], init)
    end
elseif cur >= 0 and horizon > cur then
    redis.call('PEXPIRE', KEYS[1], horizon)
end
return redis.status_reply('OK')
`

// luaExtendOnlyTTL extends the TTL of an existing key, and never shortens it.
//
// KEYS[1] = key to extend
// ARGV[1] = new bound in whole seconds (always >= 1)
//
// PTTL(KEYS[1]) returns -2 (missing), -1 (present, no expiry) or >= 0 (milliseconds
// remaining), so the rules are:
//   - missing key      -> no-op, the key is not created;
//   - no current expiry -> no-op, an unbounded key is already longer-lived than
//     any finite bound;
//   - existing expiry   -> extend only when the new bound is strictly longer.
//
// This is EXPIRE ... GT semantics, written as a script because the GT option
// needs a 7.0+ server and the store supports older, RESP2-only servers.
const luaExtendOnlyTTL = `
local cur = redis.call('PTTL', KEYS[1])
local horizon = tonumber(ARGV[1]) * 1000
if cur >= 0 and horizon > cur then
    redis.call('PEXPIRE', KEYS[1], horizon)
end
return redis.status_reply('OK')
`

// ============================================================
// JSON Serialization Helpers
// ============================================================

// authorizationCodeJSON is the JSON representation of an authorization code
// NOTE: ProviderToken uses *serializableToken instead of *oauth2.Token because
// oauth2.Token stores Extra fields (like id_token) in a private 'raw' field
// that is not included in standard JSON marshaling. Using serializableToken
// ensures these critical fields are preserved during Valkey serialization.
type authorizationCodeJSON struct {
	Code                string             `json:"code"`
	ClientID            string             `json:"client_id"`
	RedirectURI         string             `json:"redirect_uri"`
	Scope               string             `json:"scope"`
	Resource            string             `json:"resource,omitempty"`
	Audience            string             `json:"audience,omitempty"`
	CodeChallenge       string             `json:"code_challenge,omitempty"`
	CodeChallengeMethod string             `json:"code_challenge_method,omitempty"`
	UserID              string             `json:"user_id"`
	ProviderToken       *serializableToken `json:"provider_token,omitempty"`
	IdentityOnly        bool               `json:"identity_only,omitempty"`
	CreatedAt           int64              `json:"created_at"`
	ExpiresAt           int64              `json:"expires_at"`
	Used                bool               `json:"used"`
}

func toAuthorizationCodeJSON(code *storage.AuthorizationCode) *authorizationCodeJSON {
	j := &authorizationCodeJSON{
		Code:                code.Code,
		ClientID:            code.ClientID,
		RedirectURI:         code.RedirectURI,
		Scope:               code.Scope,
		Resource:            code.Resource,
		Audience:            code.Audience,
		CodeChallenge:       code.CodeChallenge,
		CodeChallengeMethod: code.CodeChallengeMethod,
		UserID:              code.UserID,
		IdentityOnly:        code.IdentityOnly,
		CreatedAt:           code.CreatedAt.Unix(),
		ExpiresAt:           code.ExpiresAt.Unix(),
		Used:                code.Used,
	}

	// Convert ProviderToken to serializable format to preserve Extra fields (id_token, etc.)
	if code.ProviderToken != nil {
		st := toSerializable(code.ProviderToken)
		j.ProviderToken = &st
	}

	return j
}

func fromAuthorizationCodeJSON(j *authorizationCodeJSON) *storage.AuthorizationCode {
	if j == nil {
		return nil
	}

	authCode := &storage.AuthorizationCode{
		Code:                j.Code,
		ClientID:            j.ClientID,
		RedirectURI:         j.RedirectURI,
		Scope:               j.Scope,
		Resource:            j.Resource,
		Audience:            j.Audience,
		CodeChallenge:       j.CodeChallenge,
		CodeChallengeMethod: j.CodeChallengeMethod,
		UserID:              j.UserID,
		IdentityOnly:        j.IdentityOnly,
		CreatedAt:           time.Unix(j.CreatedAt, 0),
		ExpiresAt:           time.Unix(j.ExpiresAt, 0),
		Used:                j.Used,
	}

	// Convert ProviderToken from serializable format to restore Extra fields (id_token, etc.)
	if j.ProviderToken != nil {
		authCode.ProviderToken = j.ProviderToken.toOAuth2Token()
	}

	return authCode
}

// authorizationStateJSON is the JSON representation of an authorization state
type authorizationStateJSON struct {
	StateID              string   `json:"state_id"`
	OriginalClientState  string   `json:"original_client_state,omitempty"`
	ClientID             string   `json:"client_id"`
	RedirectURI          string   `json:"redirect_uri"`
	Scope                string   `json:"scope"`
	Resource             string   `json:"resource,omitempty"`
	CodeChallenge        string   `json:"code_challenge,omitempty"`
	CodeChallengeMethod  string   `json:"code_challenge_method,omitempty"`
	ProviderState        string   `json:"provider_state"`
	ProviderCodeVerifier string   `json:"provider_code_verifier,omitempty"`
	BrowserBinding       string   `json:"browser_binding,omitempty"`
	ConsentApproved      bool     `json:"consent_approved,omitempty"`
	UpstreamScopes       []string `json:"upstream_scopes,omitempty"`
	Prompt               string   `json:"prompt,omitempty"`
	Nonce                string   `json:"nonce,omitempty"`
	IdentityOnly         bool     `json:"identity_only,omitempty"`
	CreatedAt            int64    `json:"created_at"`
	ExpiresAt            int64    `json:"expires_at"`
}

func toAuthorizationStateJSON(state *storage.AuthorizationState) *authorizationStateJSON {
	return &authorizationStateJSON{
		StateID:              state.StateID,
		OriginalClientState:  state.OriginalClientState,
		ClientID:             state.ClientID,
		RedirectURI:          state.RedirectURI,
		Scope:                state.Scope,
		Resource:             state.Resource,
		CodeChallenge:        state.CodeChallenge,
		CodeChallengeMethod:  state.CodeChallengeMethod,
		ProviderState:        state.ProviderState,
		ProviderCodeVerifier: state.ProviderCodeVerifier,
		BrowserBinding:       state.BrowserBinding,
		ConsentApproved:      state.ConsentApproved,
		UpstreamScopes:       state.UpstreamScopes,
		Prompt:               state.Prompt,
		Nonce:                state.Nonce,
		IdentityOnly:         state.IdentityOnly,
		CreatedAt:            state.CreatedAt.Unix(),
		ExpiresAt:            state.ExpiresAt.Unix(),
	}
}

func fromAuthorizationStateJSON(j *authorizationStateJSON) *storage.AuthorizationState {
	if j == nil {
		return nil
	}
	return &storage.AuthorizationState{
		StateID:              j.StateID,
		OriginalClientState:  j.OriginalClientState,
		ClientID:             j.ClientID,
		RedirectURI:          j.RedirectURI,
		Scope:                j.Scope,
		Resource:             j.Resource,
		CodeChallenge:        j.CodeChallenge,
		CodeChallengeMethod:  j.CodeChallengeMethod,
		ProviderState:        j.ProviderState,
		ProviderCodeVerifier: j.ProviderCodeVerifier,
		BrowserBinding:       j.BrowserBinding,
		ConsentApproved:      j.ConsentApproved,
		UpstreamScopes:       j.UpstreamScopes,
		Prompt:               j.Prompt,
		Nonce:                j.Nonce,
		IdentityOnly:         j.IdentityOnly,
		CreatedAt:            time.Unix(j.CreatedAt, 0),
		ExpiresAt:            time.Unix(j.ExpiresAt, 0),
	}
}

// clientJSON is the JSON representation of an OAuth client
type clientJSON struct {
	Revoked                     bool            `json:"revoked,omitempty"`
	JWKS                        json.RawMessage `json:"jwks,omitempty"`
	TokenEndpointAuthSigningAlg string          `json:"token_endpoint_auth_signing_alg,omitempty"`
	ClientID                    string          `json:"client_id"`
	ClientSecretHash            string          `json:"client_secret_hash,omitempty"`
	ClientSecretEncrypted       string          `json:"client_secret_encrypted,omitempty"`
	ClientType                  string          `json:"client_type"`
	RedirectURIs                []string        `json:"redirect_uris"`
	TokenEndpointAuthMethod     string          `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes                  []string        `json:"grant_types,omitempty"`
	ResponseTypes               []string        `json:"response_types,omitempty"`
	ClientName                  string          `json:"client_name,omitempty"`
	Scopes                      []string        `json:"scopes,omitempty"`
	CreatedAt                   int64           `json:"created_at"`
	UpdatedAt                   int64           `json:"updated_at,omitempty"`
	RegistrationAccessTokenHash string          `json:"registration_access_token_hash,omitempty"`
}

func toClientJSON(client *storage.Client) *clientJSON {
	j := &clientJSON{
		JWKS: client.JWKS, TokenEndpointAuthSigningAlg: client.TokenEndpointAuthSigningAlg,
		ClientID:                    client.ClientID,
		ClientSecretHash:            client.ClientSecretHash,
		ClientSecretEncrypted:       client.ClientSecretEncrypted,
		ClientType:                  client.ClientType,
		RedirectURIs:                client.RedirectURIs,
		TokenEndpointAuthMethod:     client.TokenEndpointAuthMethod,
		GrantTypes:                  client.GrantTypes,
		ResponseTypes:               client.ResponseTypes,
		ClientName:                  client.ClientName,
		Scopes:                      client.Scopes,
		CreatedAt:                   client.CreatedAt.Unix(),
		RegistrationAccessTokenHash: client.RegistrationAccessTokenHash,
	}
	if !client.UpdatedAt.IsZero() {
		j.UpdatedAt = client.UpdatedAt.Unix()
	}
	return j
}

func fromClientJSON(j *clientJSON) *storage.Client {
	if j == nil || j.Revoked {
		return nil
	}
	c := &storage.Client{
		JWKS: j.JWKS, TokenEndpointAuthSigningAlg: j.TokenEndpointAuthSigningAlg,
		ClientID:                    j.ClientID,
		ClientSecretHash:            j.ClientSecretHash,
		ClientSecretEncrypted:       j.ClientSecretEncrypted,
		ClientType:                  j.ClientType,
		RedirectURIs:                j.RedirectURIs,
		TokenEndpointAuthMethod:     j.TokenEndpointAuthMethod,
		GrantTypes:                  j.GrantTypes,
		ResponseTypes:               j.ResponseTypes,
		ClientName:                  j.ClientName,
		Scopes:                      j.Scopes,
		CreatedAt:                   time.Unix(j.CreatedAt, 0),
		RegistrationAccessTokenHash: j.RegistrationAccessTokenHash,
	}
	if j.UpdatedAt != 0 {
		c.UpdatedAt = time.Unix(j.UpdatedAt, 0)
	}
	return c
}

// refreshTokenFamilyJSON is the JSON representation of refresh token family metadata
type refreshTokenFamilyJSON struct {
	FamilyID   string `json:"family_id"`
	UserID     string `json:"user_id"`
	ClientID   string `json:"client_id"`
	Generation int    `json:"generation"`
	IssuedAt   int64  `json:"issued_at"`
	Revoked    bool   `json:"revoked"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
}

func toRefreshTokenFamilyJSON(meta *storage.RefreshTokenFamilyMetadata) *refreshTokenFamilyJSON {
	j := &refreshTokenFamilyJSON{
		FamilyID:   meta.FamilyID,
		UserID:     meta.UserID,
		ClientID:   meta.ClientID,
		Generation: meta.Generation,
		IssuedAt:   meta.IssuedAt.Unix(),
		Revoked:    meta.Revoked,
	}
	if !meta.RevokedAt.IsZero() {
		j.RevokedAt = meta.RevokedAt.Unix()
	}
	return j
}

func fromRefreshTokenFamilyJSON(j *refreshTokenFamilyJSON) *storage.RefreshTokenFamilyMetadata {
	if j == nil {
		return nil
	}
	meta := &storage.RefreshTokenFamilyMetadata{
		FamilyID:   j.FamilyID,
		UserID:     j.UserID,
		ClientID:   j.ClientID,
		Generation: j.Generation,
		IssuedAt:   time.Unix(j.IssuedAt, 0),
		Revoked:    j.Revoked,
	}
	if j.RevokedAt > 0 {
		meta.RevokedAt = time.Unix(j.RevokedAt, 0)
	}
	return meta
}

// tokenMetadataJSON is the JSON representation of token metadata
type tokenMetadataJSON struct {
	UserID      string         `json:"user_id"`
	ClientID    string         `json:"client_id"`
	IssuedAt    int64          `json:"issued_at,omitempty"`
	ExpiresAt   int64          `json:"expires_at,omitempty"`
	RetainUntil int64          `json:"retain_until,omitempty"`
	TokenType   string         `json:"token_type"`
	Audience    string         `json:"audience,omitempty"`
	Scopes      []string       `json:"scopes,omitempty"`
	FamilyID    string         `json:"family_id,omitempty"`
	JKT         string         `json:"jkt,omitempty"`
	ExtraClaims map[string]any `json:"extra_claims,omitempty"`
}

func toTokenMetadataJSON(meta *storage.TokenMetadata) *tokenMetadataJSON {
	j := &tokenMetadataJSON{
		UserID:      meta.UserID,
		ClientID:    meta.ClientID,
		TokenType:   meta.TokenType,
		Audience:    meta.Audience,
		Scopes:      meta.Scopes,
		FamilyID:    meta.FamilyID,
		JKT:         meta.JKT,
		ExtraClaims: meta.ExtraClaims,
	}
	if !meta.IssuedAt.IsZero() {
		j.IssuedAt = meta.IssuedAt.Unix()
	}
	if !meta.ExpiresAt.IsZero() {
		j.ExpiresAt = meta.ExpiresAt.Unix()
	}
	if !meta.RetainUntil.IsZero() {
		j.RetainUntil = meta.RetainUntil.Unix()
	}
	return j
}

func fromTokenMetadataJSON(j *tokenMetadataJSON) *storage.TokenMetadata {
	if j == nil {
		return nil
	}
	meta := &storage.TokenMetadata{
		UserID:      j.UserID,
		ClientID:    j.ClientID,
		TokenType:   j.TokenType,
		Audience:    j.Audience,
		Scopes:      j.Scopes,
		FamilyID:    j.FamilyID,
		JKT:         j.JKT,
		ExtraClaims: j.ExtraClaims,
	}
	if j.IssuedAt > 0 {
		meta.IssuedAt = time.Unix(j.IssuedAt, 0)
	}
	if j.ExpiresAt > 0 {
		meta.ExpiresAt = time.Unix(j.ExpiresAt, 0)
	}
	if j.RetainUntil > 0 {
		meta.RetainUntil = time.Unix(j.RetainUntil, 0)
	}
	return meta
}

// ============================================================
// Helper methods
// ============================================================

// getAndUnmarshal is a generic helper for fetching a key from Valkey,
// unmarshalling the JSON data, and converting to the target type.
// This reduces code duplication across GetClient, GetRefreshTokenFamily, etc.
func getAndUnmarshal[J any, T any](
	ctx context.Context,
	s *Store,
	key string,
	notFoundErr error,
	fromJSON func(*J) *T,
) (*T, error) {
	return decodeResult(s.client.Do(ctx, s.client.B().Get().Key(key).Build()), notFoundErr, fromJSON)
}

// decodeResult unmarshals the JSON reply of one GET into the target type. It
// maps a missing key to notFoundErr; any other reply error and a value that
// does not decode are returned as errors.
func decodeResult[J any, T any](result valkeygo.ValkeyResult, notFoundErr error, fromJSON func(*J) *T) (*T, error) {
	data, err := result.ToString()
	if err != nil {
		if isNilError(err) {
			return nil, notFoundErr
		}
		return nil, fmt.Errorf("failed to get data: %w", err)
	}

	var j J
	if err := json.Unmarshal([]byte(data), &j); err != nil {
		return nil, fmt.Errorf("failed to unmarshal data: %w", err)
	}

	return fromJSON(&j), nil
}

// validateInputLength returns ErrInputTooLarge when s exceeds maxInputValueLength.
// Applied to caller-supplied values before they are stored as Valkey values or
// set members. Key components are separately bounded by hashKeyComponent.
func validateInputLength(s string) error {
	if len(s) > maxInputValueLength {
		return ErrInputTooLarge
	}
	return nil
}

// runAtomicGetAndDelete executes luaScriptAtomicGetAndDeleteRefresh with the
// given keys and returns the raw Lua result string.
func (s *Store) runAtomicGetAndDelete(ctx context.Context, refreshKey, tokenKey, metaKey string) (string, error) {
	return s.client.Do(
		ctx,
		s.client.B().Eval().Script(luaScriptAtomicGetAndDeleteRefresh).
			Numkeys(3).
			Key(refreshKey, tokenKey, metaKey).
			Arg(fmt.Sprintf("%d", time.Now().Unix())).
			Arg("-1").
			Build(),
	).ToString()
}

// safeTruncate safely truncates a string to n characters.
// Note: This is a local copy of helpers.SafeTruncate to avoid import cycles
// and keep the valkey package self-contained. The function is simple enough
// that duplication is preferable to adding an internal package dependency.
func safeTruncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// calculateTTL returns the TTL to apply for a key expiring at expiresAt.
//
// Returns 0 when the key has already expired; callers treat 0 as "expired".
// For a still-valid expiry it never returns a positive duration below one
// second: valkey-go's Ex() builds SET with a whole-second EX argument, so any
// sub-second duration would truncate to "EX 0", which Valkey rejects with
// "invalid expire time in 'set' command". Clamping to a one-second floor keeps
// near-expiry saves valid while preserving the "expired -> 0" semantics.
func calculateTTL(expiresAt time.Time) time.Duration {
	ttl := time.Until(expiresAt)
	if ttl <= 0 {
		return 0
	}
	if ttl < time.Second {
		return time.Second
	}
	return ttl
}

// userInfoJSON is the JSON representation of user info
type userInfoJSON struct {
	ID            string `json:"id"`
	Email         string `json:"email,omitempty"`
	Name          string `json:"name,omitempty"`
	Picture       string `json:"picture,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
}

func toUserInfoJSON(info *storage.UserInfo) *userInfoJSON {
	return &userInfoJSON{
		ID:            info.ID,
		Email:         info.Email,
		Name:          info.Name,
		Picture:       info.Picture,
		EmailVerified: info.EmailVerified,
	}
}

func fromUserInfoJSON(j *userInfoJSON) *storage.UserInfo {
	if j == nil {
		return nil
	}
	return &storage.UserInfo{
		ID:            j.ID,
		Email:         j.Email,
		Name:          j.Name,
		Picture:       j.Picture,
		EmailVerified: j.EmailVerified,
	}
}
