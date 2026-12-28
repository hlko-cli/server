package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$") {
		t.Fatalf("unexpected format: %s", h)
	}
	if !VerifyPassword("correct horse battery", h) {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword("wrong", h) {
		t.Fatal("wrong password accepted")
	}
	if VerifyPassword("x", "garbage") || VerifyPassword("x", "$argon2id$v=19$m=99999999,t=3,p=4$AAAA$AAAA") {
		t.Fatal("malformed or hostile hashes must be rejected")
	}
}

// RFC 6238 test vector: secret "12345678901234567890", time 59 -> ...287082 (6 digits).
func TestTOTPRFCVector(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	got, err := TOTPCode(secret, 59/30)
	if err != nil || got != "287082" {
		t.Fatalf("got %q %v, want 287082", got, err)
	}
	now := time.Unix(59, 0)
	if step, ok := VerifyTOTP(secret, "287082", now); !ok || step != 1 {
		t.Fatalf("verify: %d %v", step, ok)
	}
	if _, ok := VerifyTOTP(secret, "000000", now); ok {
		t.Fatal("wrong code accepted")
	}
	// one step of clock drift is tolerated, two are not
	if _, ok := VerifyTOTP(secret, "287082", now.Add(30*time.Second)); !ok {
		t.Fatal("one step of drift should be accepted")
	}
	if _, ok := VerifyTOTP(secret, "287082", now.Add(90*time.Second)); ok {
		t.Fatal("three steps of drift must be rejected")
	}
}

func TestBackupCodes(t *testing.T) {
	codes, err := NewBackupCodes(8)
	if err != nil || len(codes) != 8 {
		t.Fatal(err)
	}
	c := codes[0]
	if len(c) != 11 || c[5] != '-' {
		t.Fatalf("unexpected code format %q", c)
	}
	if HashBackupCode(c) != HashBackupCode(strings.ToUpper(strings.ReplaceAll(c, "-", " "))) {
		t.Fatal("hash must ignore case, dashes and spaces")
	}
	u := TOTPURI("HLKO", "alice", "ABC")
	if !strings.HasPrefix(u, "otpauth://totp/HLKO:alice?secret=ABC&issuer=HLKO") {
		t.Fatalf("bad uri %s", u)
	}
}
