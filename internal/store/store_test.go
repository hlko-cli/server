package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestAccountLifecycle(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if a, err := s.Account(ctx); err != nil || a != nil {
		t.Fatalf("fresh db must have no account: %v %v", a, err)
	}
	if err := s.CreateAccount(ctx, "alice", "hash", "SECRET", []string{"b1", "b2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccount(ctx, "bob", "h", "S", nil); !errors.Is(err, ErrExists) {
		t.Fatalf("second account must be refused: %v", err)
	}

	// TOTP replay protection
	if ok, _ := s.ConsumeTOTPStep(ctx, 100); !ok {
		t.Fatal("first use of a step must succeed")
	}
	if ok, _ := s.ConsumeTOTPStep(ctx, 100); ok {
		t.Fatal("the same step must not be accepted twice")
	}
	if ok, _ := s.ConsumeTOTPStep(ctx, 99); ok {
		t.Fatal("an older step must not be accepted")
	}

	// backup codes are single use
	if ok, _ := s.UseBackupCode(ctx, "b1"); !ok {
		t.Fatal("backup code must work once")
	}
	if ok, _ := s.UseBackupCode(ctx, "b1"); ok {
		t.Fatal("backup code must not work twice")
	}
	if ok, _ := s.UseBackupCode(ctx, "nope"); ok {
		t.Fatal("unknown backup code accepted")
	}

	if err := s.RemoveAccount(ctx); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Account(ctx); a != nil {
		t.Fatal("account must be gone")
	}
	if err := s.CreateAccount(ctx, "bob", "h", "S", nil); err != nil {
		t.Fatalf("a new account is allowed after removal: %v", err)
	}
}

func TestSessionsVaultAndServers(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	_ = s.CreateAccount(ctx, "alice", "old", "S", nil)

	if err := s.CreateSession(ctx, "tok", KindSession, time.Hour); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.SessionValid(ctx, "tok", KindSession); !ok {
		t.Fatal("session must be valid")
	}
	if ok, _ := s.SessionValid(ctx, "tok", KindPending); ok {
		t.Fatal("kind must match")
	}
	_ = s.CreateSession(ctx, "old", KindSession, -time.Minute)
	if ok, _ := s.SessionValid(ctx, "old", KindSession); ok {
		t.Fatal("expired session must be invalid")
	}

	if _, ok, _ := s.Vault(ctx); ok {
		t.Fatal("no vault yet")
	}
	_ = s.PutVault(ctx, `{"v":1}`)
	if raw, ok, _ := s.Vault(ctx); !ok || raw != `{"v":1}` {
		t.Fatal("vault round trip")
	}

	r := Record{ID: "0123456789abcdef", Name: "web", Host: "h", Port: 22, Username: "u", Auth: "key", SecretEnc: []byte{1, 2, 3}}
	if err := s.SaveServer(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.Fingerprint = "SHA256:x"
	_ = s.SaveServer(ctx, r)
	if l, _ := s.Servers(ctx); len(l) != 1 || l[0].Fingerprint != "SHA256:x" {
		t.Fatalf("servers: %+v", l)
	}

	// forgot password: everything encrypted is gone, new hash is in place, sessions ended
	if err := s.ResetCredentials(ctx, "new"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.Servers(ctx); len(l) != 0 {
		t.Fatal("servers must be deleted")
	}
	if _, ok, _ := s.Vault(ctx); ok {
		t.Fatal("vault must be deleted")
	}
	if ok, _ := s.SessionValid(ctx, "tok", KindSession); ok {
		t.Fatal("sessions must be ended")
	}
	if a, _ := s.Account(ctx); a == nil || a.PasswordHash != "new" || a.TOTPSecret != "S" {
		t.Fatalf("account after reset: %+v", a)
	}

	// local password change re-wraps the vault and ends sessions
	_ = s.PutVault(ctx, `{"v":1}`)
	_ = s.CreateSession(ctx, "t2", KindSession, time.Hour)
	nv := `{"v":2}`
	if err := s.ChangePassword(ctx, "newer", &nv); err != nil {
		t.Fatal(err)
	}
	if raw, _, _ := s.Vault(ctx); raw != nv {
		t.Fatal("vault must be replaced")
	}
	if ok, _ := s.SessionValid(ctx, "t2", KindSession); ok {
		t.Fatal("sessions must be ended")
	}
}
