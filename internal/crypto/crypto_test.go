package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestArgon2idPHCCompatibility(t *testing.T) {
	hash, err := HashPassword("InkbranchSecret!2026")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("unexpected PHC prefix: %s", hash)
	}
	ok, err := VerifyPassword("InkbranchSecret!2026", hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword expected true, got ok=%v err=%v", ok, err)
	}
	bad, err := VerifyPassword("WrongPassword", hash)
	if err != nil || bad {
		t.Fatalf("VerifyPassword expected false for wrong password, got ok=%v err=%v", bad, err)
	}
}

func TestForwardAuthCanonicalHMACAndReplay(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	now := time.Unix(1794800000, 0).UTC()
	claims := ForwardAuthClaims{
		Timestamp:   "1794800000",
		AppID:       "inkplay",
		UserID:      "550e8400-e29b-41d4-a716-446655440000",
		Email:       "admin@example.com",
		Name:        "CRACKRAMMER\r\nInjected",
		GlobalRole:  "super_admin",
		AppRole:     "admin",
		AllowAdmin:  true,
		Permissions: "admin:*,games:read,games:write",
	}

	if sanitized := SanitizeHeaderLine(claims.Name); strings.ContainsAny(sanitized, "\r\n") {
		t.Fatalf("expected header line sanitization, got %q", sanitized)
	}
	claims.Name = SanitizeHeaderLine(claims.Name)

	sig := SignForwardAuth(secret, claims)
	if !strings.HasPrefix(sig, "v2=") || len(sig) != 67 {
		t.Fatalf("unexpected signature format: %s", sig)
	}
	if emptySig := SignForwardAuth("", claims); emptySig != "" {
		t.Fatalf("expected empty signature for empty secret, got %q", emptySig)
	}

	if err := VerifyForwardAuth(secret, claims, sig, now.Add(30*time.Second), 60*time.Second); err != nil {
		t.Fatalf("expected valid signature within 60s window, got %v", err)
	}

	// Replay >60s should fail
	if err := VerifyForwardAuth(secret, claims, sig, now.Add(61*time.Second), 60*time.Second); err == nil {
		t.Fatal("expected replay error when timestamp exceeds 60s skew")
	}

	// Tampering any field in canonical string (including Name and AllowAdmin) must fail
	tampered := claims
	tampered.AppRole = "viewer"
	if err := VerifyForwardAuth(secret, tampered, sig, now, 60*time.Second); err == nil {
		t.Fatal("expected signature verification failure on tampered app_role")
	}
	tamperedName := claims
	tamperedName.Name = "Imposter"
	if err := VerifyForwardAuth(secret, tamperedName, sig, now, 60*time.Second); err == nil {
		t.Fatal("expected signature verification failure on tampered name")
	}
	tamperedAdmin := claims
	tamperedAdmin.AllowAdmin = false
	if err := VerifyForwardAuth(secret, tamperedAdmin, sig, now, 60*time.Second); err == nil {
		t.Fatal("expected signature verification failure on tampered allow_admin")
	}
	// Embedded newline injection must be rejected
	injected := claims
	injected.Name = "A\nB"
	if err := VerifyForwardAuth(secret, injected, SignForwardAuth(secret, injected), now, 60*time.Second); err == nil {
		t.Fatal("expected newline injection in claim to fail verification")
	}
}

func TestPKCES256AndRecoveryCodeNormalization(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk_extra_entropy"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if !VerifyPKCES256(verifier, challenge) {
		t.Fatal("expected valid PKCE S256 verification")
	}
	if VerifyPKCES256(verifier+"x", challenge) {
		t.Fatal("expected PKCE mismatch to fail")
	}
	if VerifyPKCES256("short", challenge) {
		t.Fatal("expected short PKCE verifier to fail")
	}

	codes, hashes, err := GenerateRecoveryCodes(4)
	if err != nil || len(codes) != 4 || len(hashes) != 4 {
		t.Fatalf("GenerateRecoveryCodes failed: err=%v", err)
	}
	raw := strings.ToLower(strings.ReplaceAll(codes[0], "-", ""))
	if HashToken(NormalizeRecoveryCode(raw)) != hashes[0] {
		t.Fatalf("expected normalized recovery code hash to match %s", hashes[0])
	}

	master, err := DeriveMasterKey(hex.EncodeToString(sum[:]))
	if err != nil || master != sum {
		t.Fatalf("expected exact 32-byte hex decode for DeriveMasterKey")
	}
}

func TestNumericOTPAndHashBinding(t *testing.T) {
	code, err := GenerateNumericOTP(6)
	if err != nil {
		t.Fatalf("GenerateNumericOTP failed: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("expected 6-digit OTP, got %q", code)
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			t.Fatalf("expected ASCII digit in %q", code)
		}
	}

	secret := []byte("0123456789abcdef0123456789abcdef")
	hReg := HashEmailOTP(secret, "User@Example.COM ", "register", code)
	hRegNorm := HashEmailOTP(secret, "user@example.com", "register", code)
	hReset := HashEmailOTP(secret, "user@example.com", "reset_password", code)
	if hReg != hRegNorm {
		t.Fatalf("expected email normalization to produce matching hash")
	}
	if hReg == hReset {
		t.Fatalf("expected different purposes to produce distinct OTP hashes")
	}
}
