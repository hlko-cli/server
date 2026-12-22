package app

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTOTP(t *testing.T) {
	secret, err := generateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_700_000_000, 0)
	code, err := generateTOTPCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 6 {
		t.Fatalf("code length = %d, want 6", len(code))
	}

	if !verifyTOTPCode(secret, code, at) {
		t.Fatal("current code must verify")
	}
	if !verifyTOTPCode(secret, code, at.Add(30*time.Second)) {
		t.Fatal("previous code must verify within the skew window")
	}
	if verifyTOTPCode(secret, code, at.Add(90*time.Second)) {
		t.Fatal("code must not verify far outside the window")
	}
	if verifyTOTPCode(secret, "abcdef", at) || verifyTOTPCode(secret, "12345", at) {
		t.Fatal("malformed codes must be rejected")
	}
	if verifyTOTPCode(secret, code, at) == false {
		t.Fatal("current code must verify")
	}

	// Changing one digit must not verify.
	bad := []byte(code)
	if bad[0] == '9' {
		bad[0] = '0'
	} else {
		bad[0]++
	}
	if verifyTOTPCode(secret, string(bad), at) {
		t.Fatal("tampered code must be rejected")
	}
}

func TestTOTPURI(t *testing.T) {
	uri := totpURI("HLKO", "alice", "JBSWY3DPEHPK3PXP")
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/HLKO:alice" {
		t.Fatalf("unexpected URI: %s", uri)
	}
	q := u.Query()
	if q.Get("secret") != "JBSWY3DPEHPK3PXP" || q.Get("issuer") != "HLKO" {
		t.Fatalf("unexpected query: %v", q)
	}
}

func TestBackupCodes(t *testing.T) {
	codes, err := generateBackupCodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != backupCodeCount {
		t.Fatalf("got %d backup codes, want %d", len(codes), backupCodeCount)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if seen[c] {
			t.Fatalf("duplicate backup code %q", c)
		}
		seen[c] = true
		parts := strings.Split(c, "-")
		if len(parts) != 2 || len(parts[0]) != backupCodeHalves || len(parts[1]) != backupCodeHalves {
			t.Fatalf("bad backup code format %q", c)
		}
		if got := hashBackupCode("  " + strings.ToUpper(c) + " "); len(got) != 64 {
			t.Fatalf("bad hash length %d", len(got))
		}
	}
	if hashBackupCode(codes[0]) == hashBackupCode(codes[1]) {
		t.Fatal("distinct codes must have distinct hashes")
	}
}

func TestPasswordHashing(t *testing.T) {
	old := passwordKDF
	passwordKDF = argonParams{time: 1, memory: 8 * 1024, threads: 1}
	t.Cleanup(func() { passwordKDF = old })

	encoded, err := hashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "argon2id$v=19$") {
		t.Fatalf("unexpected encoding: %s", encoded)
	}
	if !verifyPassword("correct horse battery staple", encoded) {
		t.Fatal("correct password must verify")
	}
	if verifyPassword("wrong password", encoded) {
		t.Fatal("wrong password must be rejected")
	}
	for _, bad := range []string{
		"",
		"plaintext",
		"argon2id$v=19$m=8,t=1,p=1$bad$bad",
		"argon2id$v=19$m=999999999,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
	} {
		if verifyPassword("whatever", bad) {
			t.Fatalf("malformed hash %q must not verify", bad)
		}
	}
}

func TestTokensAndValidation(t *testing.T) {
	a, err := newSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	b, err := newSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if a == b || len(a) < 32 {
		t.Fatalf("unexpected tokens: %q %q", a, b)
	}
	if len(hashSessionToken(a)) != 64 {
		t.Fatal("unexpected token hash length")
	}

	for _, good := range []string{"abc", "Alice.01", "a-b_c", strings.Repeat("a", 32)} {
		if !validUsername(good) {
			t.Errorf("validUsername(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "ab", "has space", "semi;colon", "üser", strings.Repeat("a", 33)} {
		if validUsername(bad) {
			t.Errorf("validUsername(%q) = true, want false", bad)
		}
	}
	if err := validPassword("short"); err == nil {
		t.Error("short password must be rejected")
	}
	if err := validPassword("long enough password"); err != nil {
		t.Errorf("valid password rejected: %v", err)
	}
	for _, good := range []string{"0123456789abcdef", "srv-1", "A_b"} {
		if !validServerID(good) {
			t.Errorf("validServerID(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "a/b", "a b", "a.b", strings.Repeat("a", 65)} {
		if validServerID(bad) {
			t.Errorf("validServerID(%q) = true, want false", bad)
		}
	}
}
