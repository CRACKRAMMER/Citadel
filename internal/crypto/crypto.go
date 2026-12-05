package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemoryKiB    uint32 = 64 * 1024
	argonTime         uint32 = 3
	argonThreads      uint8  = 4
	argonKeyLen       uint32 = 32
	argonSaltLen             = 16
	maxArgonMemoryKiB uint32 = 256 * 1024
	maxArgonTime      uint32 = 16
	maxArgonThreads   uint8  = 8
	maxArgonKeyLen           = 128
)

// argonSem serializes Argon2id allocations (64 MiB per call) so concurrent login
// requests cannot trigger cgroup OOM kills on memory-constrained hosts.
var argonSem = make(chan struct{}, 1)

// dummyArgon2Hash is a syntactically valid Argon2id PHC string with identical cost
// parameters, used to equalize password-verification timing for unknown/disabled accounts.
const dummyArgon2Hash = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_=+"

func deriveArgon2IDCtx(ctx context.Context, plain, salt []byte, timeCost, memoryKiB uint32, threads uint8, keyLen uint32) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case argonSem <- struct{}{}:
		defer func() { <-argonSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return argon2.IDKey(plain, salt, timeCost, memoryKiB, threads, keyLen), nil
}

// HashPassword hashes plain using Argon2id and encodes a standard PHC string.
func HashPassword(plain string) (string, error) {
	return HashPasswordCtx(context.Background(), plain)
}

// HashPasswordCtx hashes plain using Argon2id while respecting context cancellation while waiting for the semaphore.
func HashPasswordCtx(ctx context.Context, plain string) (string, error) {
	if len(plain) < 8 {
		return "", fmt.Errorf("password must be at least 8 characters")
	}
	if len(plain) > 128 {
		return "", fmt.Errorf("password must be at most 128 characters")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash, err := deriveArgon2IDCtx(ctx, []byte(plain), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLen)
	if err != nil {
		return "", err
	}
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemoryKiB, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// DummyVerifyPassword runs a constant-cost Argon2id derivation to mitigate account
// enumeration via login timing side-channels.
func DummyVerifyPassword(plain string) {
	_ = DummyVerifyPasswordCtx(context.Background(), plain)
}

// DummyVerifyPasswordCtx runs a context-aware constant-cost Argon2id derivation.
// It returns early for empty or >128-byte inputs to mirror VerifyPasswordCtx timing exactly.
func DummyVerifyPasswordCtx(ctx context.Context, plain string) error {
	if len(plain) == 0 || len(plain) > 128 {
		return nil
	}
	_, err := VerifyPasswordCtx(ctx, plain, dummyArgon2Hash)
	return err
}

// VerifyPassword verifies a plaintext password against a stored Argon2id PHC string in constant time.
func VerifyPassword(plain, encoded string) (bool, error) {
	return VerifyPasswordCtx(context.Background(), plain, encoded)
}

// VerifyPasswordCtx verifies a plaintext password against a stored Argon2id PHC string while honoring ctx cancellation.
func VerifyPasswordCtx(ctx context.Context, plain, encoded string) (bool, error) {
	if len(plain) == 0 || len(plain) > 128 {
		return false, nil
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errors.New("unsupported argon2id version")
	}
	var mem uint32
	var iter uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		p := strings.SplitN(kv, "=", 2)
		if len(p) != 2 {
			continue
		}
		v, err := strconv.ParseUint(p[1], 10, 32)
		if err != nil {
			return false, errors.New("invalid argon2id params")
		}
		switch p[0] {
		case "m":
			mem = uint32(v)
		case "t":
			iter = uint32(v)
		case "p":
			if v > 255 {
				return false, errors.New("argon2id threads out of range")
			}
			threads = uint8(v)
		}
	}
	if mem == 0 || iter == 0 || threads == 0 || mem > maxArgonMemoryKiB || iter > maxArgonTime || threads > maxArgonThreads {
		return false, errors.New("argon2id params out of bounds")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	if len(expectedHash) == 0 || len(expectedHash) > maxArgonKeyLen {
		return false, errors.New("invalid argon2id digest length")
	}
	candidate, err := deriveArgon2IDCtx(ctx, []byte(plain), salt, iter, mem, threads, uint32(len(expectedHash)))
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(candidate, expectedHash) == 1, nil
}

// DeriveSubkey derives a 32-byte domain-separated subkey using HMAC-SHA256.
func DeriveSubkey(secret []byte, domain string) [32]byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("citadel-kdf-v1\x00"))
	mac.Write([]byte(domain))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// DeriveMasterKey derives a 32-byte AES-256-GCM key from a 64-char hex key or passphrase.
func DeriveMasterKey(raw string) ([32]byte, error) {
	trimmed := strings.TrimSpace(raw)
	var key [32]byte
	if trimmed == "" {
		return key, errors.New("master key is empty")
	}
	if len(trimmed) == 64 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == 32 {
			copy(key[:], decoded)
			return key, nil
		}
	}
	if len(trimmed) < 16 {
		return key, errors.New("master key must be 64 hex chars or at least 16 characters")
	}
	return sha256.Sum256([]byte(trimmed)), nil
}

// EncryptBytes encrypts plain using AES-256-GCM with a random 12-byte nonce prepended.
func EncryptBytes(key32, plain []byte) ([]byte, error) {
	return EncryptBytesWithAAD(key32, plain, nil)
}

// EncryptBytesWithAAD encrypts plain using AES-256-GCM bound to optional AAD.
func EncryptBytesWithAAD(key32, plain, aad []byte) ([]byte, error) {
	if len(key32) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, len(nonce))
	copy(out, nonce)
	return gcm.Seal(out, nonce, plain, aad), nil
}

// DecryptBytes decrypts a payload produced by EncryptBytes.
func DecryptBytes(key32, cipherData []byte) ([]byte, error) {
	return DecryptBytesWithAAD(key32, cipherData, nil)
}

// DecryptBytesWithAAD decrypts a payload produced by EncryptBytesWithAAD.
func DecryptBytesWithAAD(key32, cipherData, aad []byte) ([]byte, error) {
	if len(key32) != 32 {
		return nil, fmt.Errorf("decryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(cipherData) < ns+gcm.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, cipherData[:ns], cipherData[ns:], aad)
}

// GenerateRandomToken generates a prefixed URL-safe token along with its SHA-256 hex digest and visible prefix.
func GenerateRandomToken(prefix string, nBytes int) (plainToken string, sha256Hex string, visiblePrefix string, err error) {
	if nBytes < 16 {
		nBytes = 24
	}
	buf := make([]byte, nBytes)
	if _, err = io.ReadFull(rand.Reader, buf); err != nil {
		return "", "", "", err
	}
	plainToken = prefix + base64.RawURLEncoding.EncodeToString(buf)
	sha256Hex = HashToken(plainToken)
	visibleLen := 12
	if len(plainToken) < visibleLen {
		visibleLen = len(plainToken)
	}
	visiblePrefix = plainToken[:visibleLen]
	return plainToken, sha256Hex, visiblePrefix, nil
}

// HashToken computes lowercase SHA-256 hex digest of an opaque token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NormalizeRecoveryCode canonicalizes recovery codes before hashing or comparison.
func NormalizeRecoveryCode(code string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
}

// GenerateRecoveryCodes generates count 10-char human-readable recovery codes (XXXXX-XXXXX) and SHA-256 hashes.
func GenerateRecoveryCodes(count int) ([]string, []string, error) {
	if count <= 0 {
		count = 10
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	maxIdx := big.NewInt(int64(len(alphabet)))
	plain := make([]string, count)
	hashes := make([]string, count)
	for i := 0; i < count; i++ {
		var b strings.Builder
		for j := 0; j < 10; j++ {
			if j == 5 {
				b.WriteByte('-')
			}
			n, err := rand.Int(rand.Reader, maxIdx)
			if err != nil {
				return nil, nil, err
			}
			b.WriteByte(alphabet[n.Int64()])
		}
		code := b.String()
		plain[i] = code
		hashes[i] = HashToken(NormalizeRecoveryCode(code))
	}
	return plain, hashes, nil
}

// GenerateHighEntropyPassword creates a 24-char CSPRNG password for admin resets.
func GenerateHighEntropyPassword() (string, error) {
	const length = 24
	maxIdx := big.NewInt(int64(len(passwordAlphabet)))
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", err
		}
		out[i] = passwordAlphabet[n.Int64()]
	}
	return string(out), nil
}

// DailyRotatingHash computes a daily rotating HMAC-SHA256 pseudonym for privacy-preserving IP logging/rate limits.
func DailyRotatingHash(secretKey []byte, namespace, value string, now time.Time) string {
	mac := hmac.New(sha256.New, secretKey)
	mac.Write([]byte(now.UTC().Format("2006-01-02")))
	mac.Write([]byte{':'})
	mac.Write([]byte(namespace))
	mac.Write([]byte{':'})
	mac.Write([]byte(strings.TrimSpace(value)))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyPKCES256 verifies an RFC 7636 S256 code_verifier against code_challenge.
func VerifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	expected := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(challenge)) == 1
}

// ForwardAuthClaims defines the X-Citadel-* identity headers returned to Nginx auth_request.
type ForwardAuthClaims struct {
	Timestamp   string
	AppID       string
	UserID      string
	Email       string
	Name        string
	GlobalRole  string
	AppRole     string
	AllowAdmin  bool
	Permissions string
}

// SanitizeHeaderLine removes control characters (including CR/LF/NUL) so header values stay safe single-line.
func SanitizeHeaderLine(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		if r == '\r' || r == '\n' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// ForwardAuthCanonicalPayload builds the v2 canonical string binding Name and AllowAdmin under HMAC.
func ForwardAuthCanonicalPayload(c ForwardAuthClaims) string {
	allowAdminStr := "false"
	if c.AllowAdmin {
		allowAdminStr = "true"
	}
	return strings.Join([]string{
		"v2",
		SanitizeHeaderLine(c.Timestamp),
		SanitizeHeaderLine(c.AppID),
		SanitizeHeaderLine(c.UserID),
		SanitizeHeaderLine(c.Email),
		SanitizeHeaderLine(c.Name),
		SanitizeHeaderLine(c.GlobalRole),
		SanitizeHeaderLine(c.AppRole),
		allowAdminStr,
		SanitizeHeaderLine(c.Permissions),
	}, "\n")
}

// SignForwardAuth signs ForwardAuthClaims using HMAC-SHA256 and returns "v2=<hex>".
func SignForwardAuth(secret string, claims ForwardAuthClaims) string {
	if strings.TrimSpace(secret) == "" {
		return ""
	}
	payload := ForwardAuthCanonicalPayload(claims)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return "v2=" + hex.EncodeToString(mac.Sum(nil))
}

func hasLineBreak(v string) bool {
	return strings.ContainsAny(v, "\r\n")
}

// VerifyForwardAuth validates timestamp freshness and HMAC-SHA256 v2 signature for ForwardAuthClaims.
func VerifyForwardAuth(secret string, claims ForwardAuthClaims, signature string, now time.Time, maxSkew time.Duration) error {
	if strings.TrimSpace(secret) == "" {
		return errors.New("forward auth HMAC secret is empty")
	}
	if maxSkew <= 0 {
		return errors.New("invalid maxSkew")
	}
	if claims.UserID == "" || claims.Timestamp == "" || signature == "" || claims.AppID == "" {
		return errors.New("missing required forward auth headers")
	}
	for _, f := range []string{
		claims.Timestamp, claims.AppID, claims.UserID, claims.Email,
		claims.Name, claims.GlobalRole, claims.AppRole, claims.Permissions,
	} {
		if hasLineBreak(f) {
			return errors.New("invalid line break in forward auth header")
		}
	}
	ts, err := strconv.ParseInt(claims.Timestamp, 10, 64)
	if err != nil {
		return errors.New("invalid X-Citadel-Timestamp")
	}
	skewSec := int64(maxSkew.Seconds())
	nowSec := now.UTC().Unix()
	if (ts > nowSec && ts-nowSec > skewSec) || (nowSec > ts && nowSec-ts > skewSec) {
		return errors.New("stale X-Citadel-Timestamp")
	}
	expected := SignForwardAuth(secret, claims)
	if expected == "" || !hmac.Equal([]byte(expected), []byte(strings.TrimSpace(signature))) {
		return errors.New("invalid X-Citadel-Signature")
	}
	return nil
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// GenerateNumericOTP generates a cryptographically random N-digit decimal code (zero-padded).
func GenerateNumericOTP(digits int) (string, error) {
	if digits < 4 || digits > 10 {
		return "", fmt.Errorf("digits must be between 4 and 10")
	}
	var b strings.Builder
	b.Grow(digits)
	ten := big.NewInt(10)
	for i := 0; i < digits; i++ {
		n, err := rand.Int(rand.Reader, ten)
		if err != nil {
			return "", fmt.Errorf("read random digit: %w", err)
		}
		b.WriteByte(byte('0' + n.Int64()))
	}
	return b.String(), nil
}

// HashEmailOTP computes an HMAC-SHA256 digest binding the email, purpose, and OTP code.
func HashEmailOTP(secret []byte, email, purpose, code string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("citadel-otp-v1\n"))
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(email))))
	mac.Write([]byte("\n"))
	mac.Write([]byte(strings.TrimSpace(purpose)))
	mac.Write([]byte("\n"))
	mac.Write([]byte(strings.TrimSpace(code)))
	return hex.EncodeToString(mac.Sum(nil))
}
