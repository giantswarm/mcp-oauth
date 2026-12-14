package security

import (
	"crypto"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strconv"
	"time"
)

const keySize = 32

func validateKeySize(key []byte) error {
	if len(key) != keySize {
		return fmt.Errorf("key must be %d bytes for AES-256, got %d", keySize, len(key))
	}
	return nil
}

// MinKeyDistinctBytes is the minimum number of distinct byte values an
// AES-256 key must contain. 16 bounds the effective keyspace from a key
// drawn over this many symbols at ≥ 2^128 (the NIST minimum for AES). A
// uniformly random 32-byte key averages ~30 distinct bytes (σ ≈ 1.5), so
// the false-positive rate on genuine keys is negligible.
const MinKeyDistinctBytes = 16

// ValidateKeyEntropy rejects obvious placeholder keys (all-zero, repeated
// bytes, low-distinct-symbol patterns) that pass length checks but leave
// encrypted tokens trivially recoverable. Empty input is accepted — the
// caller has opted out of encryption entirely (see NewEncryptor).
//
// This is a backstop against operator mistakes only. It cannot detect
// derived-but-weak keys (e.g. SHA-256 of a dictionary word averages ~27
// distinct bytes). Generate real keys via [GenerateKey] or
// `openssl rand -hex 32`.
func ValidateKeyEntropy(key []byte) error {
	if len(key) == 0 {
		return nil
	}
	if n := distinctBytes(key); n < MinKeyDistinctBytes {
		return fmt.Errorf("encryption key has only %d distinct byte values (want >= %d) — check that the key is not all zeros, a repeated byte, or a placeholder; generate with crypto/rand or `openssl rand -hex 32`", n, MinKeyDistinctBytes)
	}
	return nil
}

func distinctBytes(b []byte) int {
	var seen [256]bool
	n := 0
	for _, c := range b {
		if !seen[c] {
			seen[c] = true
			n++
		}
	}
	return n
}

// Ciphertext envelope versions.
//
//	v0: base64( nonce || ciphertext )                 — produced by previous releases.
//	v1: base64( 0x01 || kid || nonce || ciphertext )  — produced by this and later releases.
//
// Decrypt accepts both. v0 rows remain readable so a rolling upgrade across
// a multi-replica deployment does not require operator action; v0 rows
// decay naturally as tokens expire and rotate.
const (
	envelopeV1Tag byte = 0x01
)

// KeyRing resolves AES-256 keys keyed by a 1-byte `kid`. `ActiveKID` returns
// the id stamped into every new ciphertext; `AEAD(kid)` resolves any
// historical id present in stored rows. [NewKeyRing] builds one from fixed
// keys; [NewEncryptor] wires one with kid = 0 because in-tree consumers need
// exactly one key today.
//
// Consumers whose keys change at runtime (external KMS, scheduled rotation)
// supply their own implementation. Notes for those implementations:
//
//   - `ActiveKID` is invoked on every Encrypt; implementations that want
//     to change the active id at runtime MUST make this call goroutine-safe.
//     The ring [NewKeyRing] returns is fixed and trivially safe.
//   - The Encryptor does not yet expose which kid authenticated a given
//     decrypted row, so re-encrypt-on-read rotation is not implementable
//     against today's [Encryptor.Decrypt]. Tracked in #335.
type KeyRing interface {
	// ActiveKID returns the kid byte stamped into newly-emitted ciphertexts.
	ActiveKID() byte

	// AEAD returns the AEAD primitive bound to the given kid. The returned
	// AEAD's NonceSize() and Overhead() must be stable across calls.
	AEAD(kid byte) (cipher.AEAD, error)
}

// Encryptor handles token encryption at rest using AES-256-GCM. Emits v1
// envelopes; decrypts v0 (legacy) and v1. It derives separate keys for
// consent cookies ([Encryptor.ConsentCookieKey]), MCP requestState
// ([Encryptor.RequestStateKey]), the JWT access token signing key
// ([Encryptor.AccessTokenSigningKey]) and the client assertion signing keys
// ([Encryptor.ClientAssertionSigningKey]) from the same encryption key.
type Encryptor struct {
	ring                   KeyRing
	enabled                bool
	consentCookieRootKey   []byte
	requestStateKey        Key
	accessTokenSigningKey  *ecdsa.PrivateKey
	clientAssertionRootKey []byte
}

// The HKDF info (RFC 5869) of every key this package derives. Each names its
// purpose, so no two purposes share a key; changing one invalidates what its
// key sealed.
const (
	infoConsentCookieRoot   = "mcp-oauth consent root v1"
	infoConsentCookie       = "mcp-oauth consent cookies v1"
	infoRequestState        = "mcp-oauth requestState v1"
	infoThirdPartyGrant     = "mcp-oauth third-party grant v1"
	infoConnectLink         = "mcp-oauth third-party connect link v1"
	infoIdentityCookie      = "mcp-oauth third-party identity cookie v1"
	infoAuthorizationCookie = "mcp-oauth third-party authorization cookie v1"
	infoAccessTokenSigning  = "mcp-oauth access token signing key P-256 v1" //nolint:gosec // G101: an HKDF info label, not a credential
	infoClientSecretPrefix  = "mcp-oauth client secret v1:"                 //nolint:gosec // G101: an HKDF info label, not a credential
	infoClientAssertionRoot = "mcp-oauth client assertion root v1"
	// infoClientAssertionSigningPrefix is followed by the key version.
	infoClientAssertionSigningPrefix = "mcp-oauth client assertion signing key P-256 v1:" //nolint:gosec // G101: an HKDF info label, not a credential
)

func deriveKey(secret, salt []byte, info string) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, salt, info, keySize)
}

// ThirdPartyGrantKey derives the key for third-party grants with HKDF-SHA256.
func ThirdPartyGrantKey(encryptionKey []byte) (Key, error) {
	return derivePurposeKey(encryptionKey, infoThirdPartyGrant, "third-party grant")
}

// ThirdPartyConnectLinkKey derives the key that seals third-party connect
// links with HKDF-SHA256.
func ThirdPartyConnectLinkKey(encryptionKey []byte) (Key, error) {
	return derivePurposeKey(encryptionKey, infoConnectLink, "third-party connect link")
}

// ThirdPartyIdentityCookieKey derives the key that seals the cookie of a
// connect flow's identity sign-in with HKDF-SHA256.
func ThirdPartyIdentityCookieKey(encryptionKey []byte) (Key, error) {
	return derivePurposeKey(encryptionKey, infoIdentityCookie, "third-party identity cookie")
}

// ThirdPartyAuthorizationCookieKey derives the key that seals the cookie of a
// connect flow's third-party authorization with HKDF-SHA256.
func ThirdPartyAuthorizationCookieKey(encryptionKey []byte) (Key, error) {
	return derivePurposeKey(encryptionKey, infoAuthorizationCookie, "third-party authorization cookie")
}

func derivePurposeKey(encryptionKey []byte, info, purpose string) (Key, error) {
	if err := validateKeySize(encryptionKey); err != nil {
		return Key{}, fmt.Errorf("encryption key: %w", err)
	}
	if err := ValidateKeyEntropy(encryptionKey); err != nil {
		return Key{}, err
	}
	secret, err := deriveKey(encryptionKey, nil, info)
	if err != nil {
		return Key{}, fmt.Errorf("derive %s key: %w", purpose, err)
	}
	return Key{ID: KeyID(secret), Secret: secret}, nil
}

// deriveP256Key derives a P-256 private key from secret: 40 bytes of HKDF
// output, reduced to a scalar in [1, n-1] as in FIPS 186-5 Appendix A.2.1,
// which keeps the bias negligible.
func deriveP256Key(secret []byte, info string) (*ecdsa.PrivateKey, error) {
	const seedSize = 40
	seed, err := hkdf.Key(sha256.New, secret, nil, info, seedSize)
	if err != nil {
		return nil, err
	}
	one := big.NewInt(1)
	nMinusOne := new(big.Int).Sub(elliptic.P256().Params().N, one)
	d := new(big.Int).SetBytes(seed)
	d.Mod(d, nMinusOne).Add(d, one)
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
}

// NewEncryptor creates a new encryptor.
// If key is nil or empty, encryption is disabled.
// The key must be exactly 32 bytes for AES-256 and must pass
// ValidateKeyEntropy — a low-entropy key is rejected rather than silently
// encrypting all tokens under a trivially-known secret.
func NewEncryptor(key []byte) (*Encryptor, error) {
	if len(key) == 0 {
		return &Encryptor{enabled: false}, nil
	}

	if err := validateKeySize(key); err != nil {
		return nil, fmt.Errorf("encryption key: %w", err)
	}
	if err := ValidateKeyEntropy(key); err != nil {
		return nil, err
	}

	ring, err := NewKeyRing(Key{ID: 0, Secret: key})
	if err != nil {
		return nil, err
	}
	consentCookieRootKey, err := deriveKey(key, nil, infoConsentCookieRoot)
	if err != nil {
		return nil, fmt.Errorf("derive consent cookie root key: %w", err)
	}
	requestStateSecret, err := deriveKey(key, nil, infoRequestState)
	if err != nil {
		return nil, fmt.Errorf("derive requestState key: %w", err)
	}
	accessTokenSigningKey, err := deriveP256Key(key, infoAccessTokenSigning)
	if err != nil {
		return nil, fmt.Errorf("derive access token signing key: %w", err)
	}
	clientAssertionRootKey, err := deriveKey(key, nil, infoClientAssertionRoot)
	if err != nil {
		return nil, fmt.Errorf("derive client assertion root key: %w", err)
	}
	return &Encryptor{
		ring:                   ring,
		enabled:                true,
		consentCookieRootKey:   consentCookieRootKey,
		requestStateKey:        Key{ID: KeyID(requestStateSecret), Secret: requestStateSecret},
		accessTokenSigningKey:  accessTokenSigningKey,
		clientAssertionRootKey: clientAssertionRootKey,
	}, nil
}

// ConsentCookieKey returns the key that encrypts the consent cookies of
// issuer, derived from the token encryption key with HKDF-SHA256 so the
// token encryption key itself encrypts no cookie. It returns no key when
// encryption is disabled.
func (e *Encryptor) ConsentCookieKey(issuer string) ([]byte, error) {
	if e == nil || len(e.consentCookieRootKey) == 0 {
		return nil, nil
	}
	return deriveKey(e.consentCookieRootKey, []byte(issuer), infoConsentCookie)
}

// RequestStateKey returns the key that seals the requestState an MCP server
// returns in an InputRequiredResult (see package requeststate). It is derived
// from the token encryption key with HKDF-SHA256, so every replica sharing
// that key opens what another sealed, and the token encryption key itself
// seals nothing a client sees. The returned secret is an independent copy.
// ok is false when encryption is disabled.
func (e *Encryptor) RequestStateKey() (key Key, ok bool) {
	if e == nil || !e.enabled {
		return Key{}, false
	}
	return Key{ID: e.requestStateKey.ID, Secret: slices.Clone(e.requestStateKey.Secret)}, true
}

// AccessTokenSigningKey returns the P-256 key that signs JWT access tokens
// when no other key is configured. It is derived from the token encryption key
// with HKDF-SHA256, so every replica sharing that key signs with the same key,
// and replacing the encryption key replaces it. ok is false when encryption is
// disabled.
func (e *Encryptor) AccessTokenSigningKey() (key *ecdsa.PrivateKey, ok bool) {
	if e == nil || !e.enabled {
		return nil, false
	}
	return e.accessTokenSigningKey, true
}

// ClientAssertionSigningKey returns the P-256 key of the given version that
// signs this server's client assertions when it authenticates to another
// authorization server with private_key_jwt (RFC 7523 section 2.2). It is
// derived from the token encryption key with HKDF-SHA256, so every replica
// sharing that key signs with the same key and no private key is provisioned.
// Each version is an independent key; a client publishes the next version
// before it signs with it (OpenID Connect Core 1.0 section 10.1.1).
func (e *Encryptor) ClientAssertionSigningKey(version uint) (crypto.Signer, error) {
	if e == nil || !e.enabled {
		return nil, errors.New("client assertion signing key requires an encryption key")
	}
	if version == 0 {
		return nil, errors.New("client assertion signing key version starts at 1")
	}
	key, err := deriveP256Key(e.clientAssertionRootKey, infoClientAssertionSigningPrefix+strconv.FormatUint(uint64(version), 10))
	if err != nil {
		return nil, fmt.Errorf("derive client assertion signing key: %w", err)
	}
	return key, nil
}

// ClientSecretEncryptionKey returns the key that encrypts a client's stored
// client_secret for client configuration responses (RFC 7592), derived with
// HKDF-SHA256 from the client's registration access token and bound to the
// issuer and the client_id.
func ClientSecretEncryptionKey(registrationAccessToken, issuer, clientID string) ([]byte, error) {
	if registrationAccessToken == "" {
		return nil, errors.New("registration access token required")
	}
	return deriveKey([]byte(registrationAccessToken), []byte(issuer), infoClientSecretPrefix+clientID)
}

// Encrypt encrypts plaintext using AES-256-GCM. The output is a base64-encoded
// v1 envelope: 0x01 || kid || nonce || ciphertext.
func (e *Encryptor) Encrypt(plaintext string) (out string, err error) {
	if !e.enabled {
		return plaintext, nil
	}
	start := time.Now()
	defer func() { recordEncryption("encrypt", err, start) }()

	kid := e.ring.ActiveKID()
	aead, err := e.ring.AEAD(kid)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	envelope := []byte{envelopeV1Tag, kid}
	envelope = append(envelope, nonce...)
	envelope = aead.Seal(envelope, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(envelope), nil
}

// Decrypt decrypts a base64-encoded envelope. Accepts both v1
// (0x01 || kid || nonce || ct) and legacy v0 (nonce || ct).
func (e *Encryptor) Decrypt(encoded string) (out string, err error) {
	if !e.enabled {
		return encoded, nil
	}
	start := time.Now()
	defer func() { recordEncryption("decrypt", err, start) }()

	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("failed to decode base64: %w", err)
	}

	aead, err := e.ring.AEAD(e.ring.ActiveKID())
	if err != nil {
		return "", err
	}
	nonceSize := aead.NonceSize()

	// v1 envelope is identified by a leading 0x01 byte. The tag alone is
	// ambiguous: any v0 ciphertext whose first nonce byte happens to be
	// 0x01 (~1/256 of legacy rows) looks structurally identical. Treat
	// AEAD verification as the disambiguator — on v1 Open failure fall
	// through to v0 instead of returning an error. The cost is one extra
	// AEAD Open on the colliding fraction; the alternative would silently
	// break ~0.4% of legacy ciphertexts on first decrypt after upgrade.
	if len(raw) >= 2+nonceSize+aead.Overhead() && raw[0] == envelopeV1Tag {
		kid := raw[1]
		if kidAEAD, kidErr := e.ring.AEAD(kid); kidErr == nil {
			nonce := raw[2 : 2+nonceSize]
			ct := raw[2+nonceSize:]
			if pt, openErr := kidAEAD.Open(nil, nonce, ct, nil); openErr == nil {
				return string(pt), nil
			}
		}
		// fall through to v0 — leading 0x01 collided with a v0 nonce byte.
	}

	// v0 fallback for ciphertexts written by previous releases.
	if len(raw) < nonceSize+aead.Overhead() {
		return "", fmt.Errorf("ciphertext too short")
	}
	nonce, ct := raw[:nonceSize], raw[nonceSize:]
	pt, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt: %w", err)
	}
	return string(pt), nil
}

// IsEnabled returns true if encryption is enabled
func (e *Encryptor) IsEnabled() bool {
	return e.enabled
}

// GenerateKey generates a new 32-byte encryption key for AES-256
func GenerateKey() ([]byte, error) {
	key := make([]byte, keySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("failed to generate key: %w", err)
	}
	return key, nil
}

// KeyFromBase64 decodes a base64-encoded encryption key
func KeyFromBase64(s string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64 key: %w", err)
	}
	if err := validateKeySize(key); err != nil {
		return nil, err
	}
	return key, nil
}

// KeyToBase64 encodes an encryption key to base64
func KeyToBase64(key []byte) string {
	return base64.StdEncoding.EncodeToString(key)
}

// KeyFromHex decodes a hex-encoded 32-byte encryption key. 64-char input is
// the canonical form produced by `openssl rand -hex 32`. Paired with
// KeyFromBase64 for operators who prefer one encoding over the other.
func KeyFromHex(s string) ([]byte, error) {
	key, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("failed to decode hex key: %w", err)
	}
	if err := validateKeySize(key); err != nil {
		return nil, err
	}
	return key, nil
}

// KeyToHex encodes an encryption key to lowercase hex.
func KeyToHex(key []byte) string {
	return hex.EncodeToString(key)
}

// DecodeKey decodes an AES-256 token-encryption key from either base64
// (what `openssl rand -base64 32` produces) or hex (`openssl rand -hex 32`).
// Detection tries base64 first and falls back to hex. The returned key
// is guaranteed to be 32 bytes.
//
// DecodeKey is a convenience over [KeyFromBase64] and [KeyFromHex] for
// operators who configure the same secret across tools that emit different
// encodings.
func DecodeKey(s string) ([]byte, error) {
	if key, err := KeyFromBase64(s); err == nil {
		return key, nil
	}
	key, err := KeyFromHex(s)
	if err != nil {
		return nil, fmt.Errorf("encryption key is neither valid base64 nor hex: %w", err)
	}
	return key, nil
}
